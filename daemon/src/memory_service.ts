// Bounded memory reads, confirmed writes and per-session undo records.
import {sessions} from "./session_store.ts";
import {sendCmd} from "./runtime_commands.ts";
// Read [addr, addr+size) from the target via chunked agent reads, and SAY whether all of it
// arrived. A short read used to be returned as an ordinary buffer, which let callers treat a
// partial dump as a complete artifact (and a zero-filled hole in a reassembled ELF look real).
export interface MemRead { buf: Buffer; requested: number; read: number; complete: boolean; error?: string; }

export async function readMemEx(sid: string, addr: bigint, size: number, maxSize?: number): Promise<MemRead> {
  if (!Number.isSafeInteger(size) || size < 0) {
    return { buf: Buffer.alloc(0), requested: size, read: 0, complete: false, error: `invalid read size: ${size}` };
  }
  if (maxSize !== undefined && (!Number.isFinite(maxSize) || maxSize < 0)) {
    return { buf: Buffer.alloc(0), requested: size, read: 0, complete: false, error: `invalid read size cap: ${maxSize}` };
  }
  if (maxSize !== undefined && size > maxSize) {
    return {
      buf: Buffer.alloc(0), requested: size, read: 0, complete: false,
      error: `read size ${size} exceeds max ${maxSize}`,
    };
  }
  const CHUNK = 64*1024;
  const parts: Buffer[] = [];
  let a = addr, remaining = size;
  let error: string | undefined;
  while (remaining > 0) {
    const want = Math.min(CHUNK, remaining);
    const r = await sendCmd(sid, 'read', { addr: a.toString(16), size: want }, 20_000);
    if (!r.ok) { error = String(r.error ?? 'read failed'); break; }
    const b = Buffer.from(r.b64, 'base64');
    parts.push(b);
    a += BigInt(b.length);
    remaining -= b.length;
    if (b.length < want) { error = `short read (${b.length}/${want} bytes at 0x${a.toString(16)})`; break; }
  }
  const buf = Buffer.concat(parts);
  return { buf, requested: size, read: buf.length, complete: buf.length === size, error };
}


// Buffer-only view for callers that genuinely do not care (kept for compatibility).
export async function readMem(sid: string, addr: bigint, size: number): Promise<Buffer> {
  return (await readMemEx(sid, addr, size)).buf;
}


// ---- memory write + undo -------------------------------------------------------------------
// The write side of readMem: 1..4096 bytes per call, with the agent returning the bytes it
// replaced. The host remembers that reply, so `memory_restore` can undo a patch without the caller
// keeping the original bytes: an operator (or an AI) that patches one branch to see what happens
// needs ONE command to put it back, not a byte-tracking protocol. Bounded per session - this is a
// convenience, not an audit log.
const WRITE_UNDO_PER_SESSION = 64;

interface WriteUndo { before: string; len: number; at: number; forced: boolean; }

const writeUndo = new Map<string, WriteUndo>();

const writeKey = (sid: string, addr: bigint) => `${sid}:${addr.toString(16)}`;


function parseMemAddress(text: unknown): bigint | null {
  const s = String(text ?? '').trim();
  if (!s) return null;
  try {
    const v = BigInt(s);              // accepts 123 and 0x7f...
    return v > 0n ? v : null;
  } catch { return null; }
}


function rememberWrite(sid: string, addr: bigint, before: string, len: number, forced: boolean) {
  const mine = [...writeUndo.keys()].filter((k) => k.startsWith(`${sid}:`));
  while (mine.length >= WRITE_UNDO_PER_SESSION) writeUndo.delete(mine.shift()!);
  writeUndo.set(writeKey(sid, addr), { before, len, at: Date.now(), forced });
}


/** Write bytes into the target. Returns the agent's reply; validation failures write nothing. */
export async function writeMem(sid: string, addrText: unknown, hexText: unknown, force = false) {
  const addr = parseMemAddress(addrText);
  if (addr === null) return { ok: false, error: 'addr must be a positive number or 0x... string' };
  const clean = String(hexText ?? '').trim().toLowerCase();
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    return { ok: false, error: 'hex must be even-length hex (1..4096 bytes); nothing was written' };
  }
  if (clean.length > 8192) return { ok: false, error: 'hex max 4096 bytes per write' };
  const r: any = await sendCmd(sid, 'write',
    { addr: addr.toString(16), hex: clean, force: force ? 'true' : 'false' }, 20_000);
  if (!r || r.ok !== true) return r ?? { ok: false, error: 'no reply from agent' };
  const before = typeof r.before === 'string' ? r.before : '';
  const trackable = r.beforeReadable === true && before.length > 0;
  if (trackable) rememberWrite(sid, addr, before, Number(r.wrote) || clean.length / 2, force);
  return { ...r, undoAvailable: trackable };
}


/** Put back the bytes the most recent write at this address replaced. */
export async function restoreMem(sid: string, addrText: unknown) {
  const addr = parseMemAddress(addrText);
  if (addr === null) return { ok: false, error: 'addr must be a positive number or 0x... string' };
  const key = writeKey(sid, addr);
  const entry = writeUndo.get(key);
  if (!entry) return { ok: false, error: `no write recorded at 0x${addr.toString(16)} for this session` };
  // A non-writable page needed force the first time and needs it again: every forced write puts the
  // original protection back before replying.
  const r: any = await sendCmd(sid, 'write',
    { addr: addr.toString(16), hex: entry.before, force: entry.forced ? 'true' : 'false' }, 20_000);
  if (r && r.ok === true) writeUndo.delete(key);
  return r ?? { ok: false, error: 'no reply from agent' };
}


/** Writes this session can still undo (newest last). */
export function listWriteUndo(sid: string) {
  return [...writeUndo.entries()]
    .filter(([k]) => k.startsWith(`${sid}:`))
    .map(([k, v]) => ({ addr: '0x' + k.slice(sid.length + 1), len: v.len, forced: v.forced, at: v.at }));
}
