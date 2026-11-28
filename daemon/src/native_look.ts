// One native observation, as a single answer.
//
// native_hook, NATIVE_HOOK and NATIVE_HOOK_MEM stay the parts. This module is the front door:
// stand at a function, then read back one result a person can read. The join is pure so a test
// can prove "two records become one line" without a device.
import {captures as stateCaptures} from "./capture_store.ts";
import {agentCmd, pickSid} from "./runtime_commands.ts";
import {drainSession as serviceDrainSession} from "./capture_service.ts";
import { memCapturePreview, nativeTracePayload, ensureNativeObservationSupport, parseMemWindows, type NativeObservationOptions } from './native_hook_args.ts';

export interface LookRecord {
  func: string;
  hex: string;
  ts?: number;
  id?: number;
}

export interface NativeLookWindow {
  reg: string;
  offset: number;
  got: number;
  text: string;
  hex: string;
  error: string;
  phase?: 'before' | 'after';
}

export interface NativeLookTrace {
  /** The instruction budget that was asked for. */
  insns: number;
  /** Instructions actually executed under QBDI. */
  seen: number;
  stopReason: string;
  start: string;
  stopPc: string;
  capped: boolean;
  error?: string;
  mnemonics: Array<{ mnemonic: string; count: number }>;
  first: string[];
  execution: string;
  coverage: string;
  contextComplete: boolean;
}

export interface NativeLook {
  hit: boolean;
  hookId: number;
  seq: number | null;
  /** The line to show. Empty windows and a quiet hook are sentences, not a blank. */
  text: string;
  windows: NativeLookWindow[];
  regs: Record<string, string>;
  note: string;
  /** In-hook trace of this hit, when the hook was installed with traceInsns. Null otherwise. */
  trace: NativeLookTrace | null;
  pairing?: 'paired' | 'hook-only' | 'memory-only';
  observation?: Record<string, unknown>;
  observationError?: string;
  drainError?: string;
}

interface MemEvent {
  seq: number;
  auto: boolean;
  mem: Array<{ reg?: string; offset?: number; got?: number; hex?: string; error?: string }>;
  order: number;
  phase: 'before' | 'after';
}

interface HookEvent {
  seq: number | null;
  regs: Record<string, string>;
  trace: NativeLookTrace | null;
  order: number;
}

/** One readable line for an in-hook trace: how much ran, why it stopped, and what dominated. */
export function traceLine(t: NativeLookTrace): string {
  const top = (t.mnemonics ?? []).slice(0, 3).map((m) => `${m.mnemonic}×${m.count}`).join(' ');
  const why = t.error ? ` · ${t.error}` : '';
  return `重放 trace ${t.seen}/${t.insns} 条 · ${t.stopReason}${top ? ` · 主要指令 ${top}` : ''}${why}`;
}

export function decodeCaptureJson(hex: string): Record<string, unknown> | null {
  let text = '';
  try { text = Buffer.from(String(hex ?? ''), 'hex').toString('utf8'); } catch { return null; }
  if (!text) return null;
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : null;
  } catch {
    return null;
  }
}

function windowOf(raw: { reg?: string; offset?: number; got?: number; hex?: string; error?: string }): NativeLookWindow {
  const reg = String(raw.reg ?? '?');
  const offset = Number(raw.offset ?? 0);
  const hex = typeof raw.hex === 'string' ? raw.hex : '';
  const got = Number(raw.got ?? (hex ? hex.length / 2 : 0));
  const error = typeof raw.error === 'string' ? raw.error : '';
  const text = memCapturePreview(JSON.stringify({ mem: [{ reg, offset, got, hex, error }] }));
  return { reg, offset, got, text, hex, error };
}

function regsOf(event: Record<string, unknown>): Record<string, string> {
  const regs: Record<string, string> = {};
  for (let i = 0; i <= 8; i++) {
    const key = `x${i}`;
    if (typeof event[key] === 'string') regs[key] = event[key] as string;
  }
  return regs;
}

/** The optional in-hook trace sub-object of a NATIVE_HOOK event (absent unless the hook asked). */
function traceOf(event: Record<string, unknown>): NativeLookTrace | null {
  const raw = event.trace;
  if (!raw || typeof raw !== 'object') return null;
  const t = raw as Record<string, unknown>;
  return {
    insns: Number(t.insns ?? 0),
    seen: Number(t.seen ?? 0),
    stopReason: String(t.stopReason ?? ''),
    start: String(t.start ?? ''),
    stopPc: String(t.stopPc ?? ''),
    capped: t.capped === true,
    ...(typeof t.error === 'string' && t.error ? { error: t.error } : {}),
    mnemonics: Array.isArray(t.mnemonics)
      ? (t.mnemonics as Array<{ mnemonic?: unknown; count?: unknown }>)
        .map((m) => ({ mnemonic: String(m?.mnemonic ?? '?'), count: Number(m?.count ?? 0) }))
      : [],
    first: Array.isArray(t.first) ? (t.first as unknown[]).map((s) => String(s)) : [],
    execution: String(t.execution ?? 'replay'),
    coverage: String(t.coverage ?? 'instrumented-module'),
    contextComplete: t.contextComplete === true,
  };
}

const QUIET = '还没有命中。在手机上做那一步之后再读一次。';

function emptyLook(hookId: number, text = QUIET): NativeLook {
  return { hit: false, hookId, seq: null, text, windows: [], regs: {}, note: '', trace: null };
}

function collect(records: LookRecord[], hookId: number): { mems: MemEvent[]; hooks: HookEvent[] } {
  const mems: MemEvent[] = [];
  const hooks: HookEvent[] = [];
  records.forEach((record, index) => {
    const event = decodeCaptureJson(record.hex);
    if (!event || Number(event.hookId) !== hookId) return;
    const order = Number(record.id ?? index);
    if (record.func === 'NATIVE_HOOK_MEM') {
      mems.push({
        seq: Number(event.seq ?? 0),
        auto: event.auto === true,
        mem: Array.isArray(event.mem) ? event.mem as MemEvent['mem'] : [],
        order,
        phase: event.phase === 'after' ? 'after' : 'before',
      });
    } else if (record.func === 'NATIVE_HOOK') {
      hooks.push({ seq: event.seq === undefined ? null : Number(event.seq), regs: regsOf(event), trace: traceOf(event), order });
    }
  });
  mems.sort((a, b) => (a.seq - b.seq) || (a.order - b.order));
  hooks.sort((a, b) => ((a.seq ?? -1) - (b.seq ?? -1)) || (a.order - b.order));
  return { mems, hooks };
}

/** Pair one already-chosen hook record with the memory records of the same hit. */
function assemble(hookId: number, matchedMems: MemEvent[], hook: HookEvent | undefined): NativeLook {
  const mem = matchedMems.length ? matchedMems[matchedMems.length - 1] : null;
  const windows = matchedMems.flatMap((m) => m.mem.map((w) => ({ ...windowOf(w), phase: m.phase })));
  const base = mem
    ? matchedMems.map((m) => `${matchedMems.length > 1 ? `${m.phase}: ` : ''}${memCapturePreview(JSON.stringify({ auto: m.auto, mem: m.mem })) || '这次命中没有抄到可读的内存。'}`).join(' | ')
    : '命中了，这次没有抄到内存。';
  const trace = hook?.trace ?? null;
  const text = trace ? `${base} | ${traceLine(trace)}` : base;
  const note = [
    !hook && mem ? '本次内存记录的寄存器事件已缺失，未使用其它命中的寄存器补齐。' : '',
    mem?.auto && windows.length > 1 ? '多出来的窗口是当时别的参数寄存器也指向一块能读的内存。' : '',
  ].filter(Boolean).join(' ');
  return {
    hit: true,
    hookId,
    seq: mem ? mem.seq : hook?.seq ?? null,
    text,
    windows,
    regs: hook?.regs ?? {},
    note,
    trace,
    pairing: mem ? (hook ? 'paired' : 'memory-only') : 'hook-only',
  };
}

/** One seq, pairing only records that share it. A missing companion is never filled from another hit. */
function lookAt(hookId: number, mems: MemEvent[], hooks: HookEvent[], seq: number): NativeLook {
  const matchedMems = mems.filter((m) => m.seq === seq);
  const hook = hooks.filter((h) => h.seq === seq).pop();
  return assemble(hookId, matchedMems, hook);
}

function positiveSeqs(mems: MemEvent[], hooks: HookEvent[]): number[] {
  const set = new Set<number>();
  for (const m of mems) if (m.seq > 0) set.add(m.seq);
  for (const h of hooks) if (h.seq && h.seq > 0) set.add(h.seq);
  return [...set].sort((a, b) => a - b);
}

/** Latest hit for one hook. Memory and registers that share a seq are one result. */
export function joinNativeLook(records: LookRecord[], hookId: number): NativeLook {
  const { mems, hooks } = collect(records, hookId);
  if (!mems.length && !hooks.length) return emptyLook(hookId);
  const lastSeq = Math.max(0, ...mems.map((m) => m.seq), ...hooks.map((h) => h.seq ?? 0));
  if (lastSeq > 0) return lookAt(hookId, mems, hooks, lastSeq);
  // Events that never carried a seq still have one newest hook record. Do not invent a seq for them.
  const hook = hooks[hooks.length - 1];
  const matchedMems = mems.filter((m) => m.seq === 0);
  if (!hook && !matchedMems.length) return emptyLook(hookId);
  return assemble(hookId, matchedMems, hook);
}

export interface NativeLookQuery {
  /** One retained hit. Mutually exclusive with beforeSeq. */
  seq?: number;
  /** Page hits whose seq is strictly older than this. Use retained.nextBeforeSeq from the previous read. */
  beforeSeq?: number;
  /** Page size 1..50. Defaults to 20 when beforeSeq is set and limit is omitted. */
  limit?: number;
}

export interface NativeLookSelection {
  look: NativeLook;
  retained: { total: number; oldestSeq: number | null; newestSeq: number | null; nextBeforeSeq: number | null };
  /** Present only when the caller asked for seq, beforeSeq or limit. Ascending seq. */
  hits?: NativeLook[];
}

function pagingQuery(query: NativeLookQuery): void {
  if (query.seq !== undefined && query.beforeSeq !== undefined) throw new Error('pass seq or beforeSeq, not both');
  if (query.seq !== undefined && (!Number.isSafeInteger(query.seq) || query.seq < 1)) throw new Error('seq must be a positive integer');
  if (query.beforeSeq !== undefined && (!Number.isSafeInteger(query.beforeSeq) || query.beforeSeq < 1)) throw new Error('beforeSeq must be a positive integer');
  if (query.limit !== undefined && (!Number.isSafeInteger(query.limit) || query.limit < 1 || query.limit > 50)) throw new Error('limit must be an integer 1..50');
}

/**
 * Newest hit by default. `seq` selects one earlier hit. `beforeSeq` plus `limit` pages older hits
 * already retained for this hook. Nothing here installs a hook or re-runs the target.
 */
export function selectNativeLook(records: LookRecord[], hookId: number, query: NativeLookQuery = {}): NativeLookSelection {
  pagingQuery(query);
  const { mems, hooks } = collect(records, hookId);
  const seqs = positiveSeqs(mems, hooks);
  const newestSeq = seqs.length ? seqs[seqs.length - 1] : null;
  const oldestSeq = seqs.length ? seqs[0] : null;
  const asked = query.seq !== undefined || query.beforeSeq !== undefined || query.limit !== undefined;
  let chosen: number[] = [];
  if (query.seq !== undefined) {
    if (seqs.includes(query.seq)) chosen = [query.seq];
  } else if (asked) {
    const limit = query.limit ?? 20;
    const pool = query.beforeSeq === undefined ? seqs : seqs.filter((s) => s < (query.beforeSeq as number));
    chosen = pool.slice(-limit);
  } else if (newestSeq !== null) {
    chosen = [newestSeq];
  }
  const hits = chosen.map((seq) => lookAt(hookId, mems, hooks, seq));
  const nextBeforeSeq = chosen.length && seqs.some((s) => s < chosen[0]) ? chosen[0] : (asked ? null : (seqs.length > 1 ? newestSeq : null));
  let look: NativeLook;
  if (query.seq !== undefined && !chosen.length) {
    look = emptyLook(hookId, `没有 seq=${query.seq}。已保留的 seq：${seqs.length ? seqs.join(',') : '无'}。`);
  } else if (hits.length) {
    look = hits[hits.length - 1];
  } else {
    look = joinNativeLook(records, hookId);
  }
  return {
    look,
    retained: { total: seqs.length, oldestSeq, newestSeq, nextBeforeSeq },
    ...(asked ? { hits } : {}),
  };
}

export interface NativeLookDeps {
  sendCmd: (session: string, op: string, args: Record<string, unknown>, timeout?: number) => Promise<any>;
  captures: Array<{ id?: number; sessionId?: string; func: string; hex: string; ts?: number }>;
  drainSession: (session: string) => Promise<unknown>;
}

const defaultDeps: NativeLookDeps = {
  sendCmd: (session, op, args, timeout) => agentCmd(session, op, args, timeout),
  captures: stateCaptures,
  drainSession: (session) => serviceDrainSession(session),
};

export async function nativeLookArm(
  session: string,
  opts: NativeObservationOptions & { mode?: string; module?: string; symbol?: string; addr?: string; mem?: string; backtrace?: boolean; traceInsns?: number; traceFrom?: string; traceWatch?: string },
  deps: NativeLookDeps = defaultDeps,
): Promise<{ action: 'arm'; ok: true; hookId: number; mem: string; target: string; text: string }> {
  const sid = pickSid(session) ?? session;
  const mem = parseMemWindows(opts.mem === undefined || opts.mem === '' ? 'auto' : opts.mem).spec || 'auto';
  const mode = opts.mode || 'inline';
  const observation = await ensureNativeObservationSupport(sid, opts, deps.sendCmd);
  const installed = await deps.sendCmd(sid, 'native_hook', {
    action: 'hook',
    hookId: 0,
    mode,
    module: opts.module ?? '',
    symbol: opts.symbol ?? '',
    addr: opts.addr ?? '',
    skipOriginal: 'false',
    returnValue: '',
    argIndex: -1,
    argValue: '',
    hard: 'false',
    sites: 0,
    scope: '',
    slotsWritable: 'false',
    backtrace: opts.backtrace === false ? 'false' : 'true',
    throttleMs: 0,
    mem,
    ...observation,
    ...nativeTracePayload(opts.traceInsns, opts.traceFrom, opts.traceWatch),
  }, 20_000);
  if (!installed?.ok) throw new Error(installed?.error ?? 'native hook install failed');
  const hookId = Number(installed.hookId);
  if (!Number.isFinite(hookId) || hookId <= 0) throw new Error('native hook install did not return a hookId');
  const target = opts.symbol || opts.addr || opts.module || '这个函数';
  return {
    action: 'arm',
    ok: true,
    hookId,
    mem,
    target,
    text: `已在 ${target} 门口等着。到手机上做那一步，然后读这次结果。`,
  };
}

export async function nativeLookRead(session: string, hookId: number, deps: NativeLookDeps = defaultDeps, query: NativeLookQuery = {}): Promise<NativeLook & { action: 'read' } & Pick<NativeLookSelection, 'retained' | 'hits'>> {
  if (!Number.isFinite(hookId) || hookId <= 0) throw new Error('need the hookId that arm returned');
  const sid = pickSid(session) ?? session;
  let drainError = '', observationError = '';
  try { await deps.drainSession(sid); } catch (e) { drainError = (e as Error).message; }
  const records = deps.captures.filter((c) => c.sessionId === sid);
  const selected = selectNativeLook(records, hookId, query);
  const look = selected.look;
  let observation;
  try {
    const reply = await deps.sendCmd(sid, 'native_hook', { action: 'status' }, 10_000);
    if (reply.ok === false) throw new Error(reply.error ?? 'native hook status failed');
    const hook = reply.status?.hooks?.find((h: any) => Number(h.id) === hookId);
    if (hook && Number.isFinite(hook.emitted)) {
      observation = Object.fromEntries(['hits', 'selected', 'filtered', 'sampledOut', 'throttled', 'limited', 'emitted', 'maxEvents', 'sampleEvery', 'budgetReached', 'emittedMeaning']
        .map((name) => [name, hook[name]]));
      if (!look.hit && hook.hits > 0 && look.text === QUIET) look.text = `已触发 ${hook.hits} 次，符合筛选 ${hook.selected} 次，提交捕获事件 ${hook.emitted} 条；当前捕获窗口没有保留对应事件。`;
    }
    if (!hook) observationError = 'hook is absent from active status; retained records remain readable';
    else if (!Number.isFinite(hook.emitted)) observationError = 'deployed agent does not expose observation counters';
  } catch (e) { observationError = (e as Error).message; }
  return { action: 'read', ...look, retained: selected.retained, ...(selected.hits ? { hits: selected.hits } : {}), ...(observation ? { observation } : {}),
    ...(observationError ? { observationError } : {}), ...(drainError ? { drainError } : {}) };
}

export async function nativeLookStop(session: string, hookId: number, hard = false, deps: NativeLookDeps = defaultDeps): Promise<{ action: 'stop'; ok: true; hookId: number; text: string }> {
  if (!Number.isFinite(hookId) || hookId <= 0) throw new Error('need the hookId that arm returned');
  const sid = pickSid(session) ?? session;
  const removed = await deps.sendCmd(sid, 'native_hook', { action: 'unhook', hookId, hard: hard ? 'true' : 'false' }, 20_000);
  if (!removed?.ok) throw new Error(removed?.error ?? 'unhook failed');
  return {
    action: 'stop',
    ok: true,
    hookId,
    text: hard ? '已卸下。这个入口要等进程重新打开才能再挂。' : '已卸下。这个函数还可以再挂。',
  };
}
