// Live target-memory helpers that combine an agent read with host-side analysis.
// They deliberately live in the daemon: the agent only reads bytes.
import { CAPSTONE_VERSION, disasmBytes } from './capstone.ts';
import {modulesFromMaps} from "./dump_service.ts";
import {sendCmd} from "./runtime_commands.ts";
import {fetchAllMaps} from "./maps_query.ts";
import {type MapsRegion} from "./host_types.ts";

export interface LiveDisasmOptions {
  addr?: string | number;
  size?: number;
  module?: string;
  offset?: string | number;
}

function parseAddress(value: string | number | bigint, assumeHex = false): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) throw new Error(`invalid address: ${value}`);
    return BigInt(value);
  }
  const text = String(value).trim();
  if (!text) throw new Error('empty address');
  if (/^0x[0-9a-f]+$/i.test(text)) return BigInt(text);
  if (/^[0-9a-f]+$/i.test(text)) {
    return assumeHex || /[a-f]/i.test(text) ? BigInt(`0x${text}`) : BigInt(text);
  }
  throw new Error(`invalid address: ${value}`);
}

function hexAddress(value: bigint): string {
  return `0x${value.toString(16)}`;
}

/**
 * Canonical form of a caller-supplied address for the agent. The agent parses addresses with
 * strtoull(...,0), so the text the daemon validated and the text the agent acts on must be the
 * same string - this is the single place that decides how a bare address is read.
 */
export function normalizeAddressForAgent(addr: string): string {
  return hexAddress(parseAddress(addr));
}

/** Thrown when a module name matches more than one loaded module. */
/**
 * Classify an absolute address against the live maps: is it mapped at all, and is that mapping
 * executable? Used before an arbitrary native call so a stale address (unloaded module, typo) fails
 * here instead of jumping into unmapped memory inside the target.
 */
export interface AddressClass {
  mapped: boolean; executable: boolean; path?: string;
  /**
   * Module-relative offset when the address sits inside a file-backed mapping, as `0x…`.
   * Reported by the guard so a caller can SEE that it asked for `libjdg+0xb1f8` when it meant
   * `libjdg+0x8c1f8`: a wrong-but-mapped address installs happily and then never fires, which reads
   * exactly like "this code is not on the path" (that cost two runs during the jdgs analysis).
   */
  moduleOffset?: string;
}

/**
 * Host-side guard shared by every native_call entry point (MCP tool and REST route): a raw address
 * must be mapped AND executable before the agent is asked to call it. Kept here so the two paths
 * cannot drift - the REST route used to skip the check the MCP tool performed.
 */
// Shape note: optional fields instead of a `{ok:true}|{ok:false}` discriminated union. With
// `strictNullChecks` off (tsconfig), TypeScript does not narrow a boolean-literal discriminant, so
// the union form produced a false "property 'error' does not exist" at every caller. The runtime
// shape is unchanged; re-tighten this once strictNullChecks is enabled.
export async function assertCallableAddress(
  sid: string, addr: unknown,
): Promise<{ ok: boolean; addr?: string; error?: string; module?: string; moduleOffset?: string }> {
  // A missing address (undefined / null / '' / 0) means "use module+symbol"; anything else is text.
  // JSON callers that send addr:0 with module+symbol used to have it stringified into "0" and
  // rejected as unmapped instead of falling back to the symbol path.
  const given = addr === undefined || addr === null || addr === '' || addr === 0;
  const trimmed = given ? '' : String(addr).trim();
  if (!trimmed) return { ok: true, addr: '' };            // module+symbol path; the agent resolves it
  const regions = await fetchAllMaps(sid);
  const cls = classifyAddress(regions as any, trimmed);
  if (!cls.mapped) return { ok: false, error: `addr ${trimmed} is not in any mapped region of the target (stale or wrong)` };
  if (!cls.executable) return { ok: false, error: `addr ${trimmed} is mapped${cls.path ? ' (' + cls.path + ')' : ''} but not executable - refusing to use it as a call or hook target` };
  // Hand back the address that was actually checked (v4.99). The agent parses with strtoull(...,0),
  // where a bare digit string is decimal - or octal with a leading zero - so forwarding the caller's
  // original text could reach a different address than the one validated here ("010000000000" is
  // 10_000_000_000 to this guard and 0x40000000 to strtoull). The normalized 0x form is
  // unambiguous for both sides, and it also drops the surrounding whitespace that used to send a
  // padded string into the agent's addr branch instead of the module+symbol path.
  const normalized = normalizeAddressForAgent(trimmed);
  if (BigInt(normalized) % 4n !== 0n) {
    return { ok: false, error: `addr ${normalized} is not 4-byte aligned for AArch64 instructions` };
  }
  return {
    ok: true,
    addr: normalized,
    ...(cls.path ? { module: cls.path.split('/').pop() || cls.path } : {}),
    ...(cls.moduleOffset ? { moduleOffset: cls.moduleOffset } : {}),
  };
}

export function classifyAddress(regions: MapsRegion[], addr: string | bigint | number): AddressClass {
  let value: bigint;
  try {
    value = typeof addr === 'bigint' ? addr : BigInt(parseAddress(addr));
  } catch {
    return { mapped: false, executable: false };
  }
  for (const r of regions) {
    const start = BigInt('0x' + String(r.start).replace(/^0x/i, ''));
    const end = BigInt('0x' + String(r.end).replace(/^0x/i, ''));
    if (value >= start && value < end) {
      const out: AddressClass = { mapped: true, executable: String(r.perms ?? '').includes('x'), path: r.path || undefined };
      // Module offset = distance from the base of the FIRST mapping of this same file. Using the
      // containing mapping's own start would report the offset inside a segment instead, which is
      // not what any caller means by "libfoo.so+0x1234".
      if (out.path) {
        let base: bigint | null = null;
        for (const b of regions) {
          if ((b.path || '') !== out.path) continue;
          const bs = BigInt('0x' + String(b.start).replace(/^0x/i, ''));
          if (base === null || bs < base) base = bs;
        }
        if (base !== null && value >= base) out.moduleOffset = '0x' + (value - base).toString(16);
      }
      return out;
    }
  }
  return { mapped: false, executable: false };
}

export class ModuleAmbiguousError extends Error {
  candidates: string[];
  constructor(name: string, candidates: string[]) {
    super(`ambiguous module '${name}': ${candidates.join(', ')}`);
    this.candidates = candidates;
  }
}

/**
 * Resolve a module name against the live maps: exact basename/path first, then a unique suffix
 * match, and only then a unique substring match. `libc` used to silently pick whichever of
 * libc.so / libc++.so / libcutils.so the map order happened to hit first; ambiguity is an error.
 */
export function resolveModule(modules: any[], name: string): any {
  const exact = modules.find((m) => m.name === name || m.path === name);
  if (exact) return exact;
  const suffix = modules.filter((m) => String(m.path ?? '').endsWith(`/${name}`));
  if (suffix.length === 1) return suffix[0];
  if (suffix.length > 1) throw new ModuleAmbiguousError(name, suffix.map((m) => m.name));
  const loose = modules.filter((m) => String(m.path ?? '').includes(name));
  if (loose.length === 1) return loose[0];
  if (loose.length > 1) throw new ModuleAmbiguousError(name, loose.map((m) => m.name));
  return undefined;
}

const findModule = resolveModule;   // kept for the existing call sites in this module

export interface ResolvedTargetAddress {
  addr: string;
  resolvedFrom?: string;
  module?: string;
  path?: string;
  moduleBase?: string;
  moduleOffset?: string;
}

/**
 * Resolve either an absolute hex address, a `"module+offset"` string in `addr`, or separate
 * `{ module, offset }` arguments against the session's live `/proc/self/maps`.
 */
export async function resolveTargetAddress(
  sid: string,
  opts: { addr?: string | number | null; module?: string | null; offset?: string | number | null },
  cmdFn?: (op: string, args?: Record<string, unknown>, timeoutMs?: number) => Promise<any>,
): Promise<ResolvedTargetAddress | null> {
  const addrText = opts.addr === undefined || opts.addr === null ? '' : String(opts.addr).trim();
  const plusMatch = addrText ? /^([^+\s]+)\s*\+\s*([+-]?(?:0x[0-9a-f]+|[0-9]+))$/i.exec(addrText) : null;
  const hasModOff = Boolean(opts.module && opts.offset !== undefined && opts.offset !== null && String(opts.offset).trim() !== '');
  if (plusMatch || hasModOff) {
    const modName = plusMatch ? plusMatch[1] : String(opts.module).trim();
    const relOff = parseSignedOffset(plusMatch ? plusMatch[2] : opts.offset!, 'offset');
    const regions = await fetchAllMaps(sid, { timeoutMs: 15_000 }, cmdFn);
    const mod = findModule(modulesFromMaps(regions as any), modName);
    if (!mod) throw new Error(`module not found: ${modName}`);
    const base = BigInt(`0x${String(mod.base).replace(/^0x/i, '')}`);
    const resolved = base + relOff;
    if (resolved <= 0n) throw new Error(`resolved address out of range: ${resolved}`);
    const offStr = relOff < 0n ? `-0x${(-relOff).toString(16)}` : hexAddress(relOff);
    return {
      addr: hexAddress(resolved),
      resolvedFrom: `${mod.name}+${offStr}`,
      module: mod.name,
      path: mod.path,
      moduleBase: hexAddress(base),
      moduleOffset: offStr,
    };
  }
  if (addrText) {
    const parsed = parseAddress(addrText, true);
    if (parsed <= 0n) throw new Error(`address must be positive: ${addrText}`);
    return { addr: hexAddress(parsed) };
  }
  return null;
}

/**
 * Read target memory and disassemble it with Capstone on the host.
 * `addr` is an absolute address; alternatively `module` + `offset` resolves the module
 * base from the agent's live /proc/self/maps before reading.
 */
export async function liveDisasm(sid: string, opts: LiveDisasmOptions): Promise<any> {
  let address: bigint | null = null;
  let resolvedFrom: string | null = null;
  if (opts.addr !== undefined && opts.addr !== null && String(opts.addr).trim() !== '') {
    address = parseAddress(opts.addr, true);
  } else if (opts.module && opts.offset !== undefined && opts.offset !== null) {
    const regions = await fetchAllMaps(sid);
    const mod = findModule(modulesFromMaps(regions as any), String(opts.module));
    if (!mod) throw new Error(`module not found: ${opts.module}`);
    const moduleOffset = parseAddress(opts.offset);
    if (!(Number(mod.size) > 0) || moduleOffset >= BigInt(mod.size)) {
      throw new Error(`offset 0x${moduleOffset.toString(16)} is outside ${mod.name} (size ${mod.size} bytes)`);
    }
    address = BigInt(`0x${String(mod.base).replace(/^0x/i, '')}`) + moduleOffset;
    resolvedFrom = `${opts.module}+${hexAddress(moduleOffset)}`;
  }
  if (address === null) throw new Error('need addr or module+offset');
  if (address % 4n !== 0n) throw new Error(`address must be 4-byte aligned for AArch64: ${hexAddress(address)}`);

  // Number(undefined)/NaN used to become 4 through Math.max, so a typo disassembled four bytes and
  // looked like an answer. The size has to be a positive number now; the ceiling still clamps.
  const rawSize = Number(opts.size ?? 256);
  if (!Number.isFinite(rawSize) || rawSize <= 0) throw new Error(`size must be a positive number (got ${opts.size})`);
  const requested = Math.max(4, Math.min(65536, Math.trunc(rawSize)));
  const aligned = requested - (requested % 4) || 4;
  const r = await sendCmd(sid, 'read', { addr: hexAddress(address), size: aligned }, 20_000);
  if (!r.ok) throw new Error(r.error ?? 'memory read failed');
  const raw = Buffer.from(String(r.b64 ?? ''), 'base64');
  if (!raw.length) throw new Error('memory read returned no bytes');
  const usableLength = raw.length - (raw.length % 4);
  if (usableLength < 4) throw new Error(`memory read returned too few bytes: ${raw.length}`);
  const instructions = await disasmBytes(
    raw.subarray(0, usableLength),
    address,
    Math.min(4096, Math.floor(usableLength / 4)),
  );
  const decodedBytes = instructions.reduce((n, i) => n + Math.floor(i.bytes.length / 2), 0);
  const out: any = {
    addr: hexAddress(address),
    resolvedFrom,
    requestedSize: aligned,
    readSize: raw.length,
    shortRead: raw.length < aligned,
    trailingBytes: raw.length - usableLength,
    engine: 'capstone-wasm',
    capstone: CAPSTONE_VERSION,
    count: instructions.length,
    decodedBytes,
    undecodedBytes: raw.length - decodedBytes,
    instructions,
  };
  if (!instructions.length) {
    // An empty list is a real answer, not a failure: the address holds no AArch64 instruction
    // (alignment padding between functions, a literal pool, a data page). Say that, so nobody
    // reads "0 instructions" as "the tool is broken" and re-runs it forever.
    out.note = 'no instruction decoded at this address: the bytes are not AArch64 code (padding, literal pool or data)';
  }
  return out;
}

export interface MemoryReadChainOptions {
  addr?: string | number;
  module?: string;
  offset?: string | number;
  offsets?: Array<string | number>;
  size?: number;
  via?: 'auto' | 'direct';
  stripTbi?: boolean;
}

function parseSignedOffset(value: string | number, label: string): bigint {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error(`${label} must be an integer`);
    return BigInt(value);
  }
  const text = String(value ?? '').trim();
  if (!text) throw new Error(`${label} cannot be empty`);
  const neg = text.startsWith('-');
  const body = neg || text.startsWith('+') ? text.slice(1).trim() : text;
  const parsed = /^0x[0-9a-f]+$/i.test(body) ? BigInt(body) : /^[0-9]+$/.test(body) ? BigInt(body) : null;
  if (parsed === null) throw new Error(`${label} must be an integer or hex offset: ${value}`);
  return neg ? -parsed : parsed;
}

/**
 * Follow an ARM64 64-bit pointer dereference chain (up to 8 hops) starting from an absolute
 * address or `module+offset` (resolved from live /proc/self/maps), then read and decode the
 * final window into hex, ASCII preview, u32/u64, and optional C string.
 */
export async function readMemoryChain(
  sid: string,
  opts: MemoryReadChainOptions,
  cmd: (op: string, args?: Record<string, unknown>, timeoutMs?: number) => Promise<any> = (op, args, timeoutMs) => sendCmd(sid, op, args, timeoutMs),
): Promise<any> {
  const rawSize = opts.size === undefined ? 64 : Number(opts.size);
  if (!Number.isSafeInteger(rawSize) || rawSize < 1 || rawSize > 4096) {
    throw new Error('size must be an integer between 1 and 4096');
  }
  const rawOffsets = Array.isArray(opts.offsets) ? opts.offsets : [];
  if (rawOffsets.length > 8) throw new Error('offsets supports at most 8 pointer hops');
  const parsedOffsets = rawOffsets.map((v, i) => parseSignedOffset(v, `offsets[${i}]`));
  const via = opts.via === 'direct' ? 'direct' : undefined;
  const stripTbi = opts.stripTbi !== false;

  let current: bigint | null = null;
  let moduleResolution: Record<string, unknown> | undefined;
  const addrText = opts.addr === undefined || opts.addr === null ? '' : String(opts.addr).trim();
  const plusMatch = addrText ? /^([^+\s]+)\s*\+\s*([+-]?(?:0x[0-9a-f]+|[0-9]+))$/i.exec(addrText) : null;

  if (plusMatch || (opts.module && opts.offset !== undefined && opts.offset !== null)) {
    const modName = plusMatch ? plusMatch[1] : String(opts.module);
    const relOff = parseSignedOffset(plusMatch ? plusMatch[2] : opts.offset!, 'offset');
    const regions = await fetchAllMaps(sid, { timeoutMs: 15_000 }, cmd);
    const mod = findModule(modulesFromMaps(regions as any), modName);
    if (!mod) throw new Error(`module not found: ${modName}`);
    const base = BigInt(`0x${String(mod.base).replace(/^0x/i, '')}`);
    const resolved = base + relOff;
    if (resolved <= 0n) throw new Error(`resolved address out of range: ${resolved}`);
    current = resolved;
    moduleResolution = {
      module: mod.name,
      path: mod.path,
      base: hexAddress(base),
      offset: relOff < 0n ? `-0x${(-relOff).toString(16)}` : hexAddress(relOff),
      resolvedAddress: hexAddress(resolved),
    };
  } else if (addrText) {
    current = parseAddress(addrText, true);
    if (current <= 0n) throw new Error(`address must be positive: ${addrText}`);
  } else {
    throw new Error('memory_read_chain requires addr (hex or module+offset) or module+offset');
  }

  const hops: Array<Record<string, unknown>> = [];
  for (let i = 0; i < parsedOffsets.length; i++) {
    const off = parsedOffsets[i];
    const hopAddr = current + off;
    if (hopAddr <= 0n) {
      return {
        ok: false,
        code: 'INVALID_POINTER',
        error: `hop ${i} computed non-positive address`,
        stoppedAtHop: i,
        ...(moduleResolution ? { moduleResolution } : {}),
        hops,
      };
    }
    const r = await cmd('read', { addr: hexAddress(hopAddr), size: 8, ...(via ? { via } : {}) }, 10_000);
    if (!r || r.ok === false || typeof r.b64 !== 'string') {
      return {
        ok: false,
        code: 'READ_FAILED',
        error: `hop ${i} read failed at ${hexAddress(hopAddr)}: ${r?.error ?? 'unreadable'}`,
        stoppedAtHop: i,
        ...(moduleResolution ? { moduleResolution } : {}),
        hops,
      };
    }
    const ptrBuf = Buffer.from(r.b64, 'base64');
    if (ptrBuf.length < 8) {
      return {
        ok: false,
        code: 'SHORT_POINTER_READ',
        error: `hop ${i} at ${hexAddress(hopAddr)} returned only ${ptrBuf.length} bytes`,
        stoppedAtHop: i,
        ...(moduleResolution ? { moduleResolution } : {}),
        hops,
      };
    }
    const rawPtr = ptrBuf.readBigUInt64LE(0);
    let resolvedPtr = rawPtr;
    let tbiStripped = false;
    // Android arm64 TBI / MTE places pointer tags in bits 56..63 while valid user addresses sit in low 48 bits.
    const topByte = rawPtr >> 56n;
    if (stripTbi && rawPtr !== 0n && topByte !== 0n && topByte !== 0xffn) {
      const low = rawPtr & 0x00ffffffffffffffn;
      if (low !== 0n && (low >> 48n) === 0n) {
        resolvedPtr = low;
        tbiStripped = true;
      }
    }
    hops.push({
      hop: i,
      offset: off < 0n ? `-0x${(-off).toString(16)}` : hexAddress(off),
      readAddress: hexAddress(hopAddr),
      rawPtr: hexAddress(rawPtr),
      resolvedPtr: hexAddress(resolvedPtr),
      tbiStripped,
    });
    if (resolvedPtr === 0n) {
      return {
        ok: false,
        code: 'NULL_POINTER',
        error: `hop ${i} at ${hexAddress(hopAddr)} dereferenced NULL pointer`,
        stoppedAtHop: i,
        ...(moduleResolution ? { moduleResolution } : {}),
        hops,
      };
    }
    current = resolvedPtr;
  }

  const finalRes = await cmd('read', { addr: hexAddress(current), size: rawSize, ...(via ? { via } : {}) }, 15_000);
  if (!finalRes || finalRes.ok === false || typeof finalRes.b64 !== 'string') {
    return {
      ok: false,
      code: 'READ_FAILED',
      error: `final read failed at ${hexAddress(current)}: ${finalRes?.error ?? 'unreadable'}`,
      finalAddress: hexAddress(current),
      ...(moduleResolution ? { moduleResolution } : {}),
      hops,
    };
  }
  const finalBuf = Buffer.from(finalRes.b64, 'base64');
  let asciiPreview = '';
  for (let k = 0; k < finalBuf.length; k++) {
    const b = finalBuf[k];
    asciiPreview += b >= 32 && b < 127 ? String.fromCharCode(b) : '.';
  }
  const nul = finalBuf.indexOf(0);
  const head = finalBuf.subarray(0, Math.min(128, nul === -1 ? finalBuf.length : nul));
  const isPrintableCString = head.length > 0 && [...head].every((b) => b >= 32 && b < 127);
  const decoded: Record<string, unknown> = {};
  if (finalBuf.length >= 4) decoded.u32 = finalBuf.readUInt32LE(0);
  if (finalBuf.length >= 8) {
    const v64 = finalBuf.readBigUInt64LE(0);
    decoded.u64 = v64.toString(10);
    decoded.u64Hex = hexAddress(v64);
  }
  if (isPrintableCString) decoded.cString = head.toString('ascii');

  return {
    ok: true,
    ...(moduleResolution ? { moduleResolution } : {}),
    hops,
    finalAddress: hexAddress(current),
    requestedSize: rawSize,
    bytesRead: finalBuf.length,
    shortRead: finalBuf.length < rawSize || finalRes.short === true,
    ...(finalRes.via ? { via: finalRes.via } : {}),
    hex: finalBuf.toString('hex'),
    asciiPreview,
    decoded,
  };
}
