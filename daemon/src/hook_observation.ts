// Pure leaf helpers for Java / native hook action shaping, status normalization and local capture summaries.
// No daemon imports (keeps architecture_boundaries.test.ts free of static cycles).

export type HookKind = 'java' | 'native';

export const HOOK_MAX_EVENTS_NOTE =
  'maxEvents defaults to 0 = unlimited capture-event admission. With maxEvents>0, once emitted event count reaches maxEvents the hook stops emitting new capture events (stoppedByLimit:true; target method execution and rewrites are unaffected). Reinstall with a larger maxEvents or maxEvents:0 to resume capture.';

/** Map caller-facing hook action aliases to the exact agent action strings.
 * `list` → `status` on Host so phone agents work unchanged and device controlledRead purity matches `status`. */
export function normalizeJavaHookAction(action: unknown): string {
  const act = String(action ?? '');
  if (act === 'list') return 'status';
  if (act === 'hookAll') return 'hook_all';
  return act;
}

export function normalizeNativeHookAction(action: unknown): string {
  const act = String(action ?? '');
  return act === 'list' ? 'status' : act;
}

/** Validate `java_hook(action="unhook")` arguments on Host before calling the agent. */
export function validateJavaHookUnhookArgs(args: { hookId?: unknown }): { ok: true; hookId: number } | { ok: false; code: string; error: string } {
  const raw = args?.hookId;
  if (raw === undefined || raw === null || raw === '') {
    return {
      ok: false,
      code: 'INVALID_ARGUMENT',
      error: 'java_hook action:unhook requires a positive integer hookId (call java_hook(action="status") or java_hook(action="list") to inspect active hook IDs; capture-owned hooks with owner="capture" are managed via capture_controls)',
    };
  }
  const n = Number(raw);
  if (typeof raw === 'boolean' || !Number.isSafeInteger(n) || n < 1) {
    return {
      ok: false,
      code: 'INVALID_ARGUMENT',
      error: `java_hook action:unhook requires a positive integer hookId, got ${JSON.stringify(raw)} (call java_hook(action="status") or java_hook(action="list") to inspect active hook IDs)`,
    };
  }
  return { ok: true, hookId: n };
}

function nonNegInt(v: unknown, fallback = 0): number {
  const n = typeof v === 'number' ? v : Number(v);
  if (!Number.isFinite(n)) return fallback;
  const i = Math.floor(n);
  return i > 0 ? i : 0;
}

/** Compute uniform limit-status fields for one hook status row (Java `emittedEvents` or native `emitted`). */
export function hookLimitFields(kind: HookKind, row: any): { eventCount: number; maxEvents: number; stoppedByLimit: boolean } {
  const eventCount = kind === 'java'
    ? nonNegInt(row?.emittedEvents ?? row?.eventCount, 0)
    : nonNegInt(row?.emitted ?? row?.eventCount, 0);
  const maxEvents = nonNegInt(row?.maxEvents, 0);
  return { eventCount, maxEvents, stoppedByLimit: maxEvents > 0 && eventCount >= maxEvents };
}

function hooksArrayOf(reply: any): { list: any[]; inStatus: boolean } | null {
  if (!reply || typeof reply !== 'object') return null;
  if (reply.status && typeof reply.status === 'object' && Array.isArray(reply.status.hooks)) {
    return { list: reply.status.hooks, inStatus: true };
  }
  if (Array.isArray(reply.hooks)) return { list: reply.hooks, inStatus: false };
  return null;
}

/**
 * Additive normalization of agent `java_hook`/`native_hook` status replies (works on older phone agents too):
 * each `hooks[]` entry gets `eventCount`, `maxEvents` (0 = unlimited) and `stoppedByLimit`;
 * top-level reply also carries `stoppedHookIds` (and `limitNote` when non-empty).
 */
export function enrichHookStatusReply<T>(kind: HookKind, reply: T): T {
  const found = hooksArrayOf(reply);
  if (!found) return reply;
  const stoppedIds: number[] = [];
  const hooks = found.list.map((h: any) => {
    if (!h || typeof h !== 'object') return h;
    const f = hookLimitFields(kind, h);
    const id = Number(h.id ?? h.hookId);
    if (f.stoppedByLimit && Number.isSafeInteger(id) && id > 0) stoppedIds.push(id);
    return { ...h, ...f };
  });
  const limitNote = stoppedIds.length
    ? `hook(s) [${stoppedIds.join(', ')}] reached maxEvents and stopped emitting capture events. ${HOOK_MAX_EVENTS_NOTE}`
    : undefined;
  if (found.inStatus) {
    const status = {
      ...(reply as any).status,
      hooks,
      stoppedHookIds: stoppedIds,
      ...(limitNote ? { limitNote } : {}),
    };
    return {
      ...(reply as any),
      status,
      stoppedHookIds: stoppedIds,
      ...(limitNote ? { limitNote } : {}),
    };
  }
  return { ...(reply as any), hooks, stoppedHookIds: stoppedIds, ...(limitNote ? { limitNote } : {}) };
}

/** Extract active hook IDs from an agent `status` reply ({status:{hooks:[...]}} or bare {hooks:[...]}). */
export function activeHookIdsFromStatus(reply: any): number[] {
  const found = hooksArrayOf(reply);
  if (!found) return [];
  const out = new Set<number>();
  for (const h of found.list) {
    const id = Number(h?.id ?? h?.hookId);
    if (Number.isSafeInteger(id) && id > 0 && h?.active !== false) out.add(id);
  }
  return [...out];
}

/** Flat per-hook status list for live_captures(includeHookStatus=true) `hookStates`. */
export function hookStatesFromReply(kind: HookKind, reply: any): Array<Record<string, unknown>> {
  const found = hooksArrayOf(reply);
  if (!found) return [];
  const out: Array<Record<string, unknown>> = [];
  for (const h of found.list) {
    if (!h || typeof h !== 'object') continue;
    const hookId = Number(h.id ?? h.hookId);
    if (!Number.isSafeInteger(hookId) || hookId <= 0) continue;
    const f = hookLimitFields(kind, h);
    out.push({
      hookId,
      hookKey: `${kind}:${hookId}`,
      kind,
      ...f,
      ...(h.target !== undefined ? { target: h.target } : {}),
      ...(h.mode !== undefined ? { mode: h.mode } : {}),
      ...(h.verdict !== undefined ? { verdict: h.verdict } : {}),
      ...(typeof h.hits === 'number' ? { hits: h.hits } : {}),
    });
  }
  return out;
}

export function captureHookBackend(c: any): string {
  const fn = String(c?.func ?? '');
  if (fn === 'JAVA_HOOK') return 'java';
  if (fn === 'NATIVE_HOOK' || fn === 'NATIVE_HOOK_MEM') return 'native';
  return fn ? fn.toLowerCase() : 'hook';
}

export function resolveCaptureHookId(c: any): number | undefined {
  if (c?.hookId !== undefined && c?.hookId !== null) {
    const n = Number(c.hookId);
    if (Number.isFinite(n) && n > 0) return n;
    return undefined;
  }
  if (c?.func === 'JAVA_HOOK' && typeof c?.hex === 'string' && c.hex.length >= 20) {
    const m = /\{"hookId":(\d+)/.exec(Buffer.from(c.hex.slice(0, 128), 'hex').toString('utf8'));
    if (m) {
      const n = Number(m[1]);
      if (Number.isSafeInteger(n) && n > 0) return n;
    }
  }
  return undefined;
}

export function hookKeyOfCapture(c: any): string | undefined {
  const id = resolveCaptureHookId(c);
  return id !== undefined ? `${captureHookBackend(c)}:${id}` : undefined;
}

export function parseHookKey(raw: unknown): { kind: 'java' | 'native' | 'jni'; hookId: number } | null {
  if (typeof raw !== 'string') return null;
  const m = /^(java|native|jni):([1-9][0-9]*)$/.exec(raw.trim().toLowerCase());
  if (!m) return null;
  const hookId = Number(m[2]);
  if (!Number.isSafeInteger(hookId) || hookId < 1) return null;
  return { kind: m[1] as 'java' | 'native' | 'jni', hookId };
}

export function captureMatchesHookKey(c: any, key: { kind: string; hookId: number }): boolean {
  if (!key) return false;
  if (key.kind === 'java' && captureHookBackend(c) !== 'java') return false;
  if (key.kind === 'native' && captureHookBackend(c) !== 'native') return false;
  if (key.kind === 'jni' && !['JNI_ENV', 'JNI_NATIVE', 'JNI_ONLOAD'].includes(String(c?.func ?? ''))) return false;
  if (!['java', 'native', 'jni'].includes(key.kind)) return false;
  return resolveCaptureHookId(c) === key.hookId;
}

/** Zero-RPC local summary of hook rows inside a capture list (counts are retained-window counts, not agent totals). */
export function summarizeHookActivity(rows: readonly any[]): Array<{
  hookKey: string; hookId: number; kind: string; retainedEvents: number; firstCaptureId: number; lastCaptureId: number;
}> {
  const byKey = new Map<string, { hookKey: string; hookId: number; kind: string; retainedEvents: number; firstCaptureId: number; lastCaptureId: number }>();
  for (const c of rows || []) {
    const hookId = resolveCaptureHookId(c);
    const key = hookKeyOfCapture(c);
    if (hookId === undefined || !key) continue;
    const kind = captureHookBackend(c);
    const idNum = Number(c?.id ?? 0);
    const cur = byKey.get(key);
    if (cur) {
      cur.retainedEvents++;
      if (idNum < cur.firstCaptureId) cur.firstCaptureId = idNum;
      if (idNum > cur.lastCaptureId) cur.lastCaptureId = idNum;
    } else {
      byKey.set(key, { hookKey: key, hookId, kind, retainedEvents: 1, firstCaptureId: idNum, lastCaptureId: idNum });
    }
  }
  return [...byKey.values()].sort((a, b) => a.hookKey.localeCompare(b.hookKey));
}

/**
 * Explicit native_hook(action="unhook", all:true): list currently active native hooks via status,
 * then unhook each active id one by one. Never guesses ids and never falls back to hookId 0.
 * `send` is injected so both MCP (agentCmd) and HTTP (sendCmd) share the exact logic without imports.
 */
export async function unhookAllActiveNativeHooks(
  send: (op: string, args: Record<string, unknown>, timeoutMs: number) => Promise<any>,
  hard: boolean,
): Promise<Record<string, unknown>> {
  const st = await send('native_hook', { action: 'status' }, 15_000);
  if (st?.ok === false) {
    return {
      ok: false,
      code: st.code || 'NATIVE_STATUS_UNAVAILABLE',
      error: `cannot list active native hooks for unhook(all:true): ${st.error || 'status failed'}`,
      hint: 'Call native_hook(action="status" or "list") to inspect active hooks and controller state, or unhook explicit hookId values individually.',
    };
  }
  const ids = activeHookIdsFromStatus(st);
  const results: Array<Record<string, unknown>> = [];
  const unhooked: number[] = [];
  const failedHookIds: number[] = [];
  for (const id of ids) {
    const r = await send('native_hook', { action: 'unhook', hookId: id, hard: hard ? 'true' : 'false' }, 20_000)
      .catch((e: any) => ({ ok: false, error: e?.message ?? String(e) }));
    const ok = r && r.ok !== false;
    results.push({ hookId: id, ok, ...(r?.error ? { error: String(r.error) } : {}) });
    if (ok) unhooked.push(id); else failedHookIds.push(id);
  }
  return { ok: failedHookIds.length === 0, action: 'unhook', all: true, requested: ids.length, unhookedCount: unhooked.length, unhooked, failedHookIds, results };
}
