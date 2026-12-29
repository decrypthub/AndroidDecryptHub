// Shared shaping for native-hook installs (host side).
//
// Two host tools resolve addresses themselves and then install inline hooks on each one
// (native_hook_all for exported-symbol batches, syscall_watch for svc #0 sites). Both need the same
// payload rules - in particular the per-hook event throttle, which is what keeps a hot site
// (read/write/futex) from overflowing the capture ring and making the digest look quiet. Keeping the
// shaping in one pure place is also what makes "throttleMs really reaches the agent" a host-testable
// fact instead of a hand-checked one.
export const NATIVE_THROTTLE_MAX_MS = 60_000;

/**
 * 0 (or missing) = no throttling; out-of-range windows clamp to 0..60000 ms and the effective value
 * comes back in the response/status. Non-numeric input is refused: silently treating a typo as "off"
 * would look exactly like a quiet target.
 */
export function normalizeThrottleMs(value: unknown): number {
  if (value === undefined || value === null || value === '') return 0;
  const n = Number(value);
  if (!Number.isFinite(n)) throw new Error(`throttleMs must be a number of milliseconds, got ${JSON.stringify(value)}`);
  const ms = Math.trunc(n);
  if (ms <= 0) return 0;
  return ms > NATIVE_THROTTLE_MAX_MS ? NATIVE_THROTTLE_MAX_MS : ms;
}

// Hit-time memory windows. The agent copies these bytes on the hitting thread, before the
// original function runs, and emits them as a separate NATIVE_HOOK_MEM record. "auto" lets
// the agent keep the argument registers that are readable pointers (64 bytes, up to 4) so a
// caller does not have to name x0 first. The numbers are the same constants as ADH_MEM_WIN_*
// in agent/src/hook/native_hooks.h.
export const NATIVE_MEM_WIN_MAX = 6;
export const NATIVE_MEM_WIN_LEN = 1024;
export const NATIVE_MEM_WIN_TOTAL = 4096;
export const NATIVE_MEM_WIN_OFF_MAX = 65535;

export interface MemWindow {
  /** -1 for an absolute window (see addr). */
  reg: number;
  offset: number;
  len: number;
  /** `@x2+32:512`: read the u64 at (reg+offset) and copy the window from THAT address. */
  deref?: boolean;
  /** `@#2+8:256`: read the u64 at +8 inside window 2's copy and copy from THAT address. */
  fromWindow?: number;
  /** `0x7443113690:32`: the window names memory, not a register ("what does this hold NOW"). */
  addr?: string;
}

/**
 * Parse a memory-window spec. Empty means "do not copy". "auto" copies pointer-like
 * argument registers at the hit. Anything else must be `x0:64`, `x2+16:32` or `@x2+32:512`,
 * comma-separated, registers x0-x8 only. The returned `spec` is the canonical string
 * the agent stores and echoes. A typo throws: installing the hook without the window
 * would look like a quiet read.
 */
export function parseMemWindows(value: unknown): { windows: MemWindow[]; spec: string } {
  if (value === undefined || value === null || value === '') return { windows: [], spec: '' };
  if (typeof value !== 'string') {
    throw new Error(`mem must be a string like "auto" or "x0:64", got ${JSON.stringify(value)}`);
  }
  const text = value.trim();
  if (!text) return { windows: [], spec: '' };
  if (text.toLowerCase() === 'auto') return { windows: [], spec: 'auto' };
  const parts = text.split(',');
  if (parts.length > NATIVE_MEM_WIN_MAX) {
    throw new Error(`mem allows at most ${NATIVE_MEM_WIN_MAX} windows, got ${parts.length}`);
  }
  const windows: MemWindow[] = [];
  let total = 0;
  for (const raw of parts) {
    const part = raw.trim();
    // Absolute form first: "0x7443113690:32". A value learned from an earlier hit IS an address, and at
    // the next hit no register necessarily still points at it - that is the whole use case.
    const abs = /^(?:0x)?([0-9a-f]+):([0-9]+)$/i.exec(part);
    if (abs) {
      const address = BigInt(`0x${abs[1]}`);
      const absLen = Number(abs[2]);
      if (address === 0n) throw new Error('mem absolute address must not be 0');
      if (!Number.isSafeInteger(absLen) || absLen < 1 || absLen > NATIVE_MEM_WIN_LEN) {
        throw new Error(`mem length ${absLen} must be 1..${NATIVE_MEM_WIN_LEN}`);
      }
      total += absLen;
      if (total > NATIVE_MEM_WIN_TOTAL) throw new Error(`mem total ${total} exceeds ${NATIVE_MEM_WIN_TOTAL}`);
      windows.push({ reg: -1, offset: 0, len: absLen, addr: `0x${address.toString(16)}` });
      continue;
    }
    // Two shapes. "@#<n>[+<off>]:<len>" follows a pointer that an EARLIER window already copied - the
    // second hop of a pointer chain, which is the shape of a formatter's argument vector (descriptor ->
    // vector -> value). "<@>x<reg>[+<off>]:<len>" reads from a register, optionally following one
    // pointer first.
    const wm = /^@#([1-9][0-9]*)(?:\+([0-9]+))?:([0-9]+)$/.exec(part);
    if (wm) {
      const fromWindow = Number(wm[1]);
      const offset = wm[2] === undefined ? 0 : Number(wm[2]);
      const len = Number(wm[3]);
      if (fromWindow > windows.length) {
        throw new Error(`mem window @#${fromWindow} must reference an earlier window (1..${windows.length})`);
      }
      const prev = windows[fromWindow - 1];
      if (!Number.isSafeInteger(offset) || offset < 0 || offset + 8 > prev.len) {
        throw new Error(`mem window @#${fromWindow}+${offset} needs 8 bytes inside window ${fromWindow} (length ${prev.len})`);
      }
      if (!Number.isSafeInteger(len) || len < 1 || len > NATIVE_MEM_WIN_LEN) {
        throw new Error(`mem length ${len} must be 1..${NATIVE_MEM_WIN_LEN}`);
      }
      total += len;
      if (total > NATIVE_MEM_WIN_TOTAL) throw new Error(`mem total ${total} exceeds ${NATIVE_MEM_WIN_TOTAL}`);
      windows.push({ reg: -1, offset, len, deref: true, fromWindow });
      continue;
    }
    // "<@>x<reg>[+-<off>]:<len>" reads from a register, optionally following one pointer first. A
    // NEGATIVE offset reads BEFORE the register: a template interpreter keeps its instruction records in
    // one contiguous array, so the record that produced a value sits at `pc - 10`, i.e. before the pointer
    // the handler was handed. Without it a hit-time window can only look forward.
    const m = /^(@?)x([0-8])(?:([+-])([0-9]+))?:([0-9]+)$/.exec(part);
    if (!m) throw new Error(`mem window must look like x0:64, x2+16:32, x2-8:8, @x2+32:512 or @#2+8:256, got ${JSON.stringify(part)}`);
    const deref = m[1] === '@';
    const reg = Number(m[2]);
    const offset = m[4] === undefined ? 0 : (m[3] === '-' ? -1 : 1) * Number(m[4]);
    const len = Number(m[5]);
    if (!Number.isSafeInteger(offset) || Math.abs(offset) > NATIVE_MEM_WIN_OFF_MAX) {
      throw new Error(`mem offset ${offset} exceeds ±${NATIVE_MEM_WIN_OFF_MAX}`);
    }
    if (!Number.isSafeInteger(len) || len < 1 || len > NATIVE_MEM_WIN_LEN) {
      throw new Error(`mem length ${len} must be 1..${NATIVE_MEM_WIN_LEN}`);
    }
    total += len;
    if (total > NATIVE_MEM_WIN_TOTAL) throw new Error(`mem total ${total} exceeds ${NATIVE_MEM_WIN_TOTAL}`);
    windows.push(deref ? { reg, offset, len, deref } : { reg, offset, len });
  }
  const spec = windows
    .map((w) => (w.addr
      ? `${w.addr}:${w.len}`
      : w.fromWindow
        ? `@#${w.fromWindow}${w.offset ? `+${w.offset}` : ''}:${w.len}`
        : `${w.deref ? '@' : ''}x${w.reg}${w.offset > 0 ? `+${w.offset}` : w.offset < 0 ? `-${-w.offset}` : ''}:${w.len}`))
    .join(',');
  return { windows, spec };
}

/** One line a person can read from a NATIVE_HOOK_MEM payload (the JSON text, not hex). */
export function memCapturePreview(jsonText: string): string {
  let obj: { auto?: boolean; mem?: Array<{ reg?: string; offset?: number; got?: number; hex?: string; error?: string }> };
  try { obj = JSON.parse(jsonText); } catch { return ''; }
  const wins = Array.isArray(obj.mem) ? obj.mem : [];
  if (wins.length === 0) return obj.auto ? '没有读到像指针的参数' : '';
  return wins.map((w) => {
    const where = `${w.reg ?? '?'}${w.offset ? '+' + w.offset : ''}`;
    if (w.error) return `${where} ${w.error}`;
    const hex = typeof w.hex === 'string' ? w.hex : '';
    const bytes = Buffer.from(hex, 'hex');
    let text = '';
    const shown = bytes.subarray(0, 48);
    for (const b of shown) text += b >= 32 && b < 127 ? String.fromCharCode(b) : '.';
    return `${where} ${w.got ?? bytes.length}字节 ${text}`;
  }).join(' | ');
}

export interface NativeObservationOptions {
  maxEvents?: number;
  sampleEvery?: number;
  tid?: number;
  excludeMainThread?: boolean;
  threadName?: string;
  excludeThreadName?: string;
  returnAddress?: string;
  returnAddressRange?: string;
  callerModule?: string;
  memFilter?: string;
}

export const NATIVE_EVENT_LIMIT_MAX = 1_000_000;
export const NATIVE_THREAD_NAME_MAX_BYTES = 15; // Linux kernel TASK_COMM_LEN (16) - 1 NUL byte

function validateNativeThreadName(value: unknown, fieldName: 'threadName' | 'excludeThreadName'): string {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') throw new Error(`${fieldName} must be a string`);
  const trimmed = value.trim();
  if (!trimmed) return '';
  if (/[\r\n\0]/.test(trimmed)) throw new Error(`${fieldName} must not contain CR/LF/NUL`);
  const byteLen = Buffer.byteLength(trimmed, 'utf8');
  if (byteLen > NATIVE_THREAD_NAME_MAX_BYTES) {
    const suggested = Buffer.from(trimmed, 'utf8').subarray(0, NATIVE_THREAD_NAME_MAX_BYTES).toString('utf8');
    throw new Error(
      `${fieldName} ${JSON.stringify(trimmed)} is ${byteLen} UTF-8 bytes, exceeding Android/Linux 15-byte pthread TASK_COMM_LEN limit; pass <=15 bytes (e.g. ${JSON.stringify(suggested)})`,
    );
  }
  return trimmed;
}

function boundedWhole(value: unknown, name: string, fallback: number, min: number, max: number): number {
  if (value === undefined || value === null || value === '') return fallback;
  const n = Number(value);
  if (typeof value === 'boolean' || !Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be a whole number in ${min}..${max}`);
  }
  return n;
}

/** Shared wire fields. Defaults are explicit so all install paths agree with the agent. */
export function nativeObservationPayload(opts: NativeObservationOptions): Record<string, string | number> {
  const maxEvents = boundedWhole(opts.maxEvents, 'maxEvents', 0, 0, NATIVE_EVENT_LIMIT_MAX);
  const sampleEvery = boundedWhole(opts.sampleEvery, 'sampleEvery', 1, 1, NATIVE_EVENT_LIMIT_MAX);
  const tid = boundedWhole(opts.tid, 'tid', 0, 0, 2_147_483_647);
  if (opts.excludeMainThread !== undefined && typeof opts.excludeMainThread !== 'boolean') {
    throw new Error('excludeMainThread must be a boolean');
  }
  const excludeMainThread = opts.excludeMainThread === true;
  if (excludeMainThread && tid > 0) {
    throw new Error('excludeMainThread cannot be combined with an explicit tid');
  }
  const threadName = validateNativeThreadName(opts.threadName, 'threadName');
  const excludeThreadName = validateNativeThreadName(opts.excludeThreadName, 'excludeThreadName');
  if (threadName && tid > 0) {
    throw new Error('threadName cannot be combined with an explicit tid');
  }
  let returnAddress = String(opts.returnAddress ?? '').trim();
  if (returnAddress) {
    if (!/^(?:0x)?[0-9a-f]+$/i.test(returnAddress)) throw new Error('returnAddress must be a nonzero hexadecimal entry x30 address');
    const addr = BigInt(`0x${returnAddress.replace(/^0x/i, '')}`);
    if (addr <= 0n || addr > 0xffff_ffff_ffff_ffffn) throw new Error('returnAddress must be a nonzero 64-bit hexadecimal entry x30 address');
    returnAddress = `0x${addr.toString(16)}`;
  }
  let returnAddressRange = String(opts.returnAddressRange ?? '').trim();
  const callerModule = String(opts.callerModule ?? '').trim();
  if (returnAddressRange && callerModule) {
    throw new Error('pass either returnAddressRange or callerModule, not both');
  }
  if (returnAddressRange) {
    const m = /^(?:0x)?([0-9a-f]+)\s*-\s*(?:0x)?([0-9a-f]+)$/i.exec(returnAddressRange);
    if (!m) throw new Error('returnAddressRange must look like 0xlo-0xhi (hex)');
    const lo = BigInt(`0x${m[1]}`);
    const hi = BigInt(`0x${m[2]}`);
    if (lo <= 0n || lo >= hi || hi > 0xffff_ffff_ffff_ffffn) {
      throw new Error('returnAddressRange must be nonzero 64-bit hex 0xlo-0xhi with lo < hi');
    }
    returnAddressRange = `0x${lo.toString(16)}-0x${hi.toString(16)}`;
  }
  if (callerModule && (callerModule.length > 95 || /[\r\n"\\]/.test(callerModule))) {
    throw new Error('callerModule must be a valid module name/path (1..95 chars)');
  }
  const memFilter = String(opts.memFilter ?? '').trim();
  if (memFilter) {
    const m = /^(@?)x([0-8])(?:([+-])([0-9]+))?:(prefix|contains|hex|hexcontains)=(.+)$/.exec(memFilter);
    if (!m) throw new Error('memFilter must look like [@]x0..x8[+-off]:(prefix|contains|hex|hexcontains)=<pattern>');
    if (m[4] !== undefined && Number(m[4]) > NATIVE_MEM_WIN_OFF_MAX) {
      throw new Error(`memFilter offset exceeds ±${NATIVE_MEM_WIN_OFF_MAX}`);
    }
    const mode = m[5], pat = m[6];
    if (mode === 'hex' || mode === 'hexcontains') {
      if (!/^[0-9a-fA-F]+$/.test(pat) || pat.length % 2 !== 0 || pat.length > 128) {
        throw new Error('memFilter hex pattern must be 1..64 bytes of even-length hex');
      }
    } else if (pat.length > 64 || /[\r\n]/.test(pat)) {
      throw new Error('memFilter pattern must be 1..64 chars without CR/LF');
    }
  }
  return {
    maxEvents,
    sampleEvery,
    tid,
    returnAddress,
    ...(excludeMainThread ? { excludeMainThread: 'true' } : {}),
    ...(threadName ? { threadName } : {}),
    ...(excludeThreadName ? { excludeThreadName } : {}),
    ...(returnAddressRange ? { returnAddressRange } : {}),
    ...(callerModule ? { callerModule } : {}),
    ...(memFilter ? { memFilter } : {}),
  };
}

type NativeObservationSender = (session: string, op: string, args: Record<string, unknown>, timeout?: number) => Promise<any>;

/** Old agents silently ignore unknown fields. Require an explicit capability before a new
 * non-default control can install anything; default calls retain the old zero-RPC behavior. */
export async function ensureNativeObservationSupport(
  session: string, opts: NativeObservationOptions, send: NativeObservationSender,
): Promise<Record<string, string | number>> {
  const payload = nativeObservationPayload(opts);
  const needsV2 = Boolean(payload.threadName || payload.excludeThreadName);
  const needsV1 = needsV2 || payload.maxEvents !== 0 || payload.sampleEvery !== 1 || payload.tid !== 0 || payload.returnAddress !== '' ||
    Boolean(payload.excludeMainThread || payload.returnAddressRange || payload.callerModule || payload.memFilter);
  if (!needsV1) return payload;
  const requiredVersion = needsV2 ? 2 : 1;
  let reply;
  try { reply = await send(session, 'native_hook', { action: 'status' }, 10_000); }
  catch (e) { throw new Error(`cannot verify native observation controls: ${(e as Error).message}; no hook installed`); }
  const version = reply?.status?.observationControlsVersion;
  if (reply?.ok !== true || typeof version !== 'number' || !Number.isSafeInteger(version) || version < requiredVersion) {
    const detail = requiredVersion >= 2 ? ' (threadName/excludeThreadName require version >= 2)' : '';
    throw new Error(`target agent does not support native observation controls version ${requiredVersion}${detail}; deploy current agent before installing${reply?.error ? ` (${reply.error})` : ''}`);
  }
  return payload;
}

export interface NativeHookInstallOptions extends NativeObservationOptions {
  addr: string;
  throttleMs?: number;
  backtrace?: boolean;
  skipOriginal?: boolean;
  returnValue?: string;
  argIndex?: number;
  argValue?: string;
  mem?: string;
  /** In-hook QBDI trace: instructions to run at the hit (0 = off, the default). */
  traceInsns?: number;
  /** Register holding the code address to start the run from ("" = the hooked entry). */
  traceFrom?: string;
  /** One `mem`-style window to watch for WRITES during the run ("" = no watch). */
  traceWatch?: string;
}

// In-hook instruction trace. The ceiling mirrors ADH_QTRACE_INHOOK_MAX in
// agent/src/trace/qbdi_trace.h: the run happens on the TARGET THREAD inside the hook callback, so the
// request is bounded before it can become a second way to hang a target. The agent validates again.
// 4096 was too small to get past a parser into the code that follows it; the wall clock (300 ms) is what
// actually protects the target, so the budget can be generous.
export const NATIVE_TRACE_MAX_INSNS = 65536;

/**
 * 0/missing = off. Anything else is a whole number of instructions, clamped to the agent's ceiling.
 * A non-numeric value throws: silently treating a typo as "off" would look exactly like a hook that
 * was never traced.
 */
export function normalizeTraceInsns(value: unknown): number {
  if (value === undefined || value === null || value === '') return 0;
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n)) {
    throw new Error(`traceInsns must be a whole number of instructions, got ${JSON.stringify(value)}`);
  }
  if (n < 0) throw new Error(`traceInsns must be 0 (off) or positive, got ${n}`);
  return n > NATIVE_TRACE_MAX_INSNS ? NATIVE_TRACE_MAX_INSNS : n;
}

/**
 * "" = start at the hooked function's entry. Otherwise a register that holds a code address.
 * Only registers the hook stub actually saves are usable: x0-x9, x29 (frame pointer), x30 (return
 * address). Anything else would be read from a slot the stub never wrote.
 */
export function normalizeTraceFrom(value: unknown): string {
  if (value === undefined || value === null || value === '') return '';
  const text = String(value).trim().toLowerCase();
  if (!/^x(?:[0-9]|29|30)$/.test(text)) {
    throw new Error(`traceFrom must be x0..x9, x29 or x30 (a register holding a code address), got ${JSON.stringify(value)}`);
  }
  return text;
}

/**
 * The write watch for an in-hook trace: ONE window naming the memory to observe for writes while the
 * traced run executes. Two forms, both needed:
 *   - `x0:32` / `x2-8:8` / `@x1:64` - the same grammar as `mem`, for a buffer the hit's registers point at;
 *   - `0x7443113690:32` - an ABSOLUTE address, which is the common case when the buffer was learned from a
 *     previous hit (an address, not a register).
 * Empty = off. Needs traceInsns: the watch lives only for that run.
 *
 * This is the software stand-in for a hardware watchpoint (perf_event_open is denied to app domains on
 * the devices we use), and it is what turns "which code ran" into "which store landed where": the event
 * comes back with the writing instruction, the address and the value.
 */
export function normalizeTraceWatch(value: unknown): string {
  if (value === undefined || value === null || String(value).trim() === '') return '';
  const text = String(value).trim();
  const abs = /^(?:0x)?([0-9a-f]+):([0-9]+)$/i.exec(text);
  if (abs) {
    const addr = BigInt(`0x${abs[1]}`);
    const len = Number(abs[2]);
    if (addr === 0n) throw new Error('traceWatch address must not be 0');
    if (!Number.isSafeInteger(len) || len < 1 || len > 4096) throw new Error(`traceWatch length ${len} must be 1..4096`);
    return `0x${addr.toString(16)}:${len}`;
  }
  const { windows, spec } = parseMemWindows(text);
  if (windows.length !== 1) {
    throw new Error(`traceWatch must be exactly one window, e.g. x0:32 or 0x7443113690:32 (got ${windows.length})`);
  }
  return spec;
}

/**
 * The trace fields an install may carry. ABSENT when the trace is off - a payload that names
 * traceInsns:0 would still say "this hook was asked to trace", and the default install has to stay
 * byte-identical to what it was before the feature existed.
 */
export function nativeTracePayload(insns: unknown, from: unknown, watch?: unknown): Record<string, string | number> {
  const n = normalizeTraceInsns(insns);
  const reg = normalizeTraceFrom(from);
  const watchSpec = normalizeTraceWatch(watch);
  if (n <= 0) {
    if (reg) throw new Error('traceFrom needs traceInsns (nothing would read that register)');
    if (watchSpec) throw new Error('traceWatch needs traceInsns (the watch lives for the run only)');
    return {};
  }
  const out: Record<string, string | number> = { traceInsns: n };
  if (reg) out.traceFrom = reg;
  if (watchSpec) out.traceWatch = watchSpec;
  return out;
}

/** Decode NATIVE_HOOK_MEM JSON into unified windows with both hex and bounded printable text. */
export interface DecodedMemWindow {
  reg?: string;
  offset?: number;
  addr?: string;
  ptr?: string;
  deref?: boolean;
  from?: number;
  requested?: number;
  got?: number;
  hex?: string;
  text?: string;
  error?: string;
}

export function decodeMemWindowsFromCapture(jsonText: string): DecodedMemWindow[] {
  let obj: { mem?: unknown };
  try { obj = JSON.parse(jsonText); } catch { return []; }
  if (!Array.isArray(obj?.mem)) return [];
  return obj.mem.map((w: any) => {
    const hex = typeof w?.hex === 'string' ? w.hex : '';
    let text: string | undefined;
    if (hex && hex.length % 2 === 0) {
      const bytes = Buffer.from(hex, 'hex');
      let out = '';
      for (const b of bytes) out += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      text = out;
    }
    return {
      ...(w?.reg !== undefined ? { reg: String(w.reg) } : {}),
      ...(typeof w?.offset === 'number' ? { offset: w.offset } : {}),
      ...(typeof w?.addr === 'string' ? { addr: w.addr } : {}),
      ...(typeof w?.ptr === 'string' ? { ptr: w.ptr } : {}),
      ...(w?.deref === true ? { deref: true } : {}),
      ...(typeof w?.from === 'number' ? { from: w.from } : {}),
      ...(typeof w?.requested === 'number' ? { requested: w.requested } : {}),
      ...(typeof w?.got === 'number' ? { got: w.got } : {}),
      ...(hex ? { hex } : {}),
      ...(text !== undefined ? { text } : {}),
      ...(typeof w?.error === 'string' && w.error ? { error: w.error } : {}),
    };
  });
}

export interface SimpleMapRegion {
  start: string;
  end: string;
  offset?: string;
  path?: string;
}

/** Candidate untagged/PAC-stripped ARM64 user-space code addresses (raw first, then TBI-stripped 56b, 48b, 40b, and Android 39b VA masks). */
export function stripArm64PacCandidates(addr: bigint): bigint[] {
  if (addr <= 0n) return [];
  if (addr <= 0x0000_007f_ffff_ffffn) return [addr];
  const masks = [
    0xffff_ffff_ffff_ffffn,
    0x00ff_ffff_ffff_ffffn,
    0x0000_ffff_ffff_ffffn,
    0x0000_00ff_ffff_ffffn,
    0x0000_007f_ffff_ffffn,
  ];
  const out: bigint[] = [];
  for (const m of masks) {
    const c = addr & m;
    if (c > 0n && !out.includes(c)) out.push(c);
  }
  return out;
}

/** Resolve a hex address (including ARM64 PAC/TBI-signed return addresses on Android 15) against /proc/<pid>/maps regions into "basename+0xoffset". */
export function resolveAddressInMaps(addrHex: unknown, regions: readonly SimpleMapRegion[]): string | null {
  if (typeof addrHex !== 'string' || !/^0x[0-9a-f]+$/i.test(addrHex.trim())) return null;
  let rawValue: bigint;
  try { rawValue = BigInt(addrHex.trim()); } catch { return null; }
  if (rawValue === 0n) return null;
  let matched: SimpleMapRegion | null = null;
  let matchedStart = 0n;
  let value = rawValue;
  for (const cand of stripArm64PacCandidates(rawValue)) {
    for (const r of regions) {
      let s: bigint, e: bigint;
      try {
        s = BigInt(r.start.startsWith('0x') ? r.start : `0x${r.start}`);
        e = BigInt(r.end.startsWith('0x') ? r.end : `0x${r.end}`);
      } catch { continue; }
      if (cand >= s && cand < e) { matched = r; matchedStart = s; value = cand; break; }
    }
    if (matched) break;
  }
  if (!matched) return null;
  const rawPath = String(matched.path ?? '').trim();
  if (!rawPath) return `[anon]+0x${(value - matchedStart).toString(16)}`;
  const slash = rawPath.lastIndexOf('/');
  const baseName = slash >= 0 ? rawPath.slice(slash + 1) : rawPath;
  let modBase = matchedStart;
  for (const r of regions) {
    if (String(r.path ?? '').trim() !== rawPath) continue;
    try {
      const s = BigInt(r.start.startsWith('0x') ? r.start : `0x${r.start}`);
      if (s < modBase) modBase = s;
    } catch { /* skip */ }
  }
  return `${baseName}+0x${(value - modBase).toString(16)}`;
}

/** Annotate a parsed NATIVE_HOOK JSON object with module+0xoffset for addr, x30 (lr), and bt[]. */
export function annotateNativeHookCapture(
  parsed: Record<string, any>,
  regions: readonly SimpleMapRegion[],
): { addrSymbol?: string; lrSymbol?: string; backtraceSymbols?: Array<string | null> } {
  const out: { addrSymbol?: string; lrSymbol?: string; backtraceSymbols?: Array<string | null> } = {};
  if (!regions.length) return out;
  const addrSym = resolveAddressInMaps(parsed.addr ?? parsed.address, regions);
  if (addrSym) out.addrSymbol = addrSym;
  const lrSym = resolveAddressInMaps(parsed.x30 ?? parsed.lr, regions);
  if (lrSym) out.lrSymbol = lrSym;
  const bt = Array.isArray(parsed.bt) ? parsed.bt : Array.isArray(parsed.backtrace) ? parsed.backtrace : null;
  if (bt && bt.length) {
    out.backtraceSymbols = bt.map((frame: unknown) => resolveAddressInMaps(frame, regions));
  }
  return out;
}

/** The exact agent command payload for one address-mode inline hook. */
export function nativeHookInstallPayload(opts: NativeHookInstallOptions): Record<string, string | number> {
  return {
    action: 'hook',
    mode: 'inline',
    module: '',
    symbol: '',
    addr: String(opts.addr),
    throttleMs: normalizeThrottleMs(opts.throttleMs),
    backtrace: opts.backtrace ? 'true' : 'false',
    skipOriginal: opts.skipOriginal ? 'true' : 'false',
    returnValue: opts.returnValue ?? '',
    argIndex: Number(opts.argIndex ?? -1),
    argValue: opts.argValue ?? '',
    mem: parseMemWindows(opts.mem).spec,
    ...nativeObservationPayload(opts),
    ...nativeTracePayload(opts.traceInsns, opts.traceFrom, opts.traceWatch),
  };
}

/** Validate native_hook(action="unhook") before sending to the agent so missing/zero hookId fails loudly. */
export function validateNativeHookUnhookArgs(args: { hookId?: unknown }): { ok: true; hookId: number } | { ok: false; code: string; error: string } {
  const raw = args?.hookId;
  if (raw === undefined || raw === null || raw === '') {
    return {
      ok: false,
      code: 'INVALID_ARGUMENT',
      error: 'native_hook action:unhook requires a positive integer hookId (call native_hook(action="status") to inspect active hook IDs)',
    };
  }
  const n = Number(raw);
  if (typeof raw === 'boolean' || !Number.isSafeInteger(n) || n < 1) {
    return {
      ok: false,
      code: 'INVALID_ARGUMENT',
      error: `native_hook action:unhook requires a positive integer hookId, got ${JSON.stringify(raw)} (call native_hook(action="status") to inspect active hook IDs)`,
    };
  }
  return { ok: true, hookId: n };
}

const CRITICAL_INLINE_SKIP_SYMBOLS = new Set([
  'clock_gettime',
  'gettimeofday',
  'nanosleep',
  'clock_nanosleep',
  'futex',
]);

/** Guard against globally skipping critical libc timing/sync primitives via mode=inline without a filter or confirm:true. */
export function validateNativeHookDangerGuard(args: {
  action?: unknown;
  mode?: unknown;
  symbol?: unknown;
  skipOriginal?: unknown;
  confirm?: unknown;
  tid?: unknown;
  excludeMainThread?: unknown;
  threadName?: unknown;
  excludeThreadName?: unknown;
  callerModule?: unknown;
  returnAddress?: unknown;
  returnAddressRange?: unknown;
  filter?: unknown;
  memFilter?: unknown;
}): { ok: true } | { ok: false; code: string; error: string } {
  if (args?.action !== 'hook' || args?.mode !== 'inline' || args?.skipOriginal !== true) return { ok: true };
  const sym = String(args?.symbol ?? '').trim();
  if (!sym || !CRITICAL_INLINE_SKIP_SYMBOLS.has(sym)) return { ok: true };
  if (args?.confirm === true) return { ok: true };
  const hasScope =
    (Number(args?.tid) > 0) ||
    args?.excludeMainThread === true ||
    Boolean(String(args?.threadName ?? '').trim()) ||
    Boolean(String(args?.callerModule ?? '').trim()) ||
    Boolean(String(args?.returnAddress ?? '').trim()) ||
    Boolean(String(args?.returnAddressRange ?? '').trim()) ||
    Boolean(String(args?.filter ?? '').trim()) ||
    Boolean(String(args?.memFilter ?? '').trim());
  if (hasScope) return { ok: true };
  return {
    ok: false,
    code: 'UNSCOPED_CRITICAL_SKIP',
    error: `refusing unscoped mode=inline skipOriginal:true on critical timing/sync symbol "${sym}" (global skip can freeze target timers/GC); scope with callerModule/tid/excludeMainThread/filter, prefer mode="got" on the target module, or pass confirm:true to force`,
  };
}

/** Adaptive poll backoff for detached java_call_result waits: fast initial check, bounded steady poll. */
export function nextJavaCallPollDelayMs(attempt: number): number {
  if (attempt <= 0) return 50;
  if (attempt === 1) return 100;
  return 250;
}

export function extractCaptureThreadName(c: { thread?: unknown; func?: string; hex?: string }): string {
  if (typeof c.thread === 'string' && c.thread.trim()) return c.thread.trim();
  if (typeof c.hex !== 'string' || c.hex.length < 20) return '';
  if (c.func !== 'NATIVE_HOOK' && c.func !== 'JNI_ENV' && c.func !== 'JAVA_HOOK') return '';
  try {
    const head = Buffer.from(c.hex.slice(0, 512), 'hex').toString('utf8');
    const m = /"(?:thread|threadName)"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"/.exec(head);
    return m ? m[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\').trim() : '';
  } catch {
    return '';
  }
}

export function normalizeThreadPoolFamily(threadName: string, tid?: number): string {
  const t = threadName.trim();
  if (!t) return tid && tid > 0 ? `unnamed(tid:${tid})` : 'unnamed';
  if (/^binder:\d+_/i.test(t)) return 'binder:*';
  if (/^pool-\d+-thread-\d+$/i.test(t)) return t.replace(/thread-\d+$/i, 'thread-*');
  if (/^OkHttp\s+/i.test(t)) return 'OkHttp *';
  const stripped = t.replace(/([-_#:/])\d+$/, '$1*');
  if (stripped !== t) return stripped;
  return t;
}

export interface ThreadPoolGroup {
  pool: string;
  captures: number;
  uniqueTids: number;
  tids: number[];
  sampleThreads: string[];
  funcs: string[];
}

export function summarizeCapturesByThreadPool(
  rows: ReadonlyArray<{ tid?: number; thread?: unknown; func?: string; hex?: string }>,
): ThreadPoolGroup[] {
  const groups = new Map<string, { captures: number; tids: Set<number>; threads: Set<string>; funcs: Set<string> }>();
  for (const r of rows) {
    const tname = extractCaptureThreadName(r);
    const tid = typeof r.tid === 'number' && r.tid > 0 ? r.tid : 0;
    const pool = normalizeThreadPoolFamily(tname, tid);
    let g = groups.get(pool);
    if (!g) {
      g = { captures: 0, tids: new Set(), threads: new Set(), funcs: new Set() };
      groups.set(pool, g);
    }
    g.captures++;
    if (tid > 0) g.tids.add(tid);
    if (tname) g.threads.add(tname);
    if (r.func) g.funcs.add(r.func);
  }
  return [...groups.entries()]
    .map(([pool, g]) => ({
      pool,
      captures: g.captures,
      uniqueTids: g.tids.size,
      tids: [...g.tids].slice(0, 16),
      sampleThreads: [...g.threads].slice(0, 8),
      funcs: [...g.funcs],
    }))
    .sort((a, b) => b.captures - a.captures || a.pool.localeCompare(b.pool));
}
