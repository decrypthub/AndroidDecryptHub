// Capture records, history cursors, retention, attribution and health counters.
import {captureHistoryFor} from "./capture_history.ts";
import {DATA_DIR, log} from "./host_environment.ts";
import {settings, packageFamilies} from "./host_settings.ts";
import {type Capture, type CapStat} from "./host_types.ts";
import {sessions, eventPackage} from "./session_store.ts";
import {freezeDeviceBinding, captureScopeKey, captureMatchesScope, captureMatchesDevice, type AgentDeviceBinding, deviceRequestScope} from "./agent_scope.ts";
import {familyOf, captureStatusSemantics, hexToPreview} from "./capture_model.ts";
import {appendCaptureLine, evictPackageFromMemory, appendCaptureLines, clearAllPersistedCaptures, clearPackagePersistedCaptures, listPackageCaptureStats, readPackageCapturesJsonl, enforcePerPackageRetain} from "./capture_persist.ts";
import {captureMatchesHookKey, parseHookKey} from "./hook_observation.ts";
import {events} from "./event_store.ts";
// Imports remain pure: local USB observation validates its data root before host recovery.
export const captureHistory=new Proxy({} as ReturnType<typeof captureHistoryFor>,{get(_target,key){const history=captureHistoryFor(DATA_DIR),value=Reflect.get(history,key,history);return typeof value==='function'?value.bind(history):value;}});

export let captureArchiveError='';


/** Retention accounting for the in-memory capture list. Pass a session for that session's view. */
export function captureStoreStats(session?: string) {
  if (session) {
    const c = captureSessionCounters.get(session) ?? { pushed: 0, evicted: 0 };
    const mine = captures.filter((x) => x.sessionId === session);
    return { pushed: c.pushed, evicted: c.evicted, retained: mine.length,
      retain: settings.capture.retain, oldestTs: mine.length ? Number(mine[0].ts ?? 0) : 0,
      oldestId: mine.length ? Number(mine[0].id ?? 0) : 0 };
  }
  return { pushed: capturePushed, evicted: captureEvicted, retained: captures.length,
    retain: settings.capture.retain, oldestTs: captures.length ? Number(captures[0].ts ?? 0) : 0,
    oldestId: captures.length ? Number(captures[0].id ?? 0) : 0 };
}


/**
 * A note for any digest that filters the store by session and window: when that session had
 * records evicted and the requested window reaches back past the oldest retained record, the
 * window may be missing events. Returns null when nothing was lost or the window is intact.
 */
export function storeLossNote(session: string, window: { sinceMs?: number | null; sinceCaptureId?: number | null } = {}): string | null {
  const s = captureStoreStats(session);
  if (s.evicted <= 0) return null;
  // The window is intact when the oldest retained record still precedes what was asked for.
  if (window.sinceMs != null && s.oldestTs > 0 && s.oldestTs <= window.sinceMs) return null;
  if (window.sinceCaptureId != null && s.oldestId > 0 && s.oldestId <= window.sinceCaptureId) return null;
  return `capture store: ${s.evicted} record(s) of this session were evicted (retain ${s.retain}) - the requested window may be missing events`;
}

// Store a capture honoring the family filter + per-package retention. Returns false if filtered out.
// The family filter is a crypto-panel control only — net/file/system captures bypass it
// (their algo doesn't map to a crypto family, so familyOf would misclassify them).
// Durable truth: when the entry has a package, append the full record under
// adhd-data/packages/<pkg>/captures.jsonl so a daemon restart can replay it.
function stampCaptureDevice(entry:Capture):Capture {
  const session=sessions.get(entry.sessionId);
  // Only new live ingestion is stamped. Disk recovery bypasses this function, so legacy
  // records are never retroactively attributed to whichever device is selected today.
  return session?.deviceBinding?{...entry,deviceBinding:freezeDeviceBinding(session.deviceBinding)}:entry;
}

export function pushCapture(entry: Capture): boolean {
  entry=stampCaptureDevice(entry);
  // Explicit app selections are applied at the agent. Keep observations produced by a Hook
  // plan even when the app's panel selection is different.
  if (entry.category === 'crypto' && !packageFamilies(entry.package ?? '')
    && settings.capture.families[familyOf(entry.algo)] === false) return false;
  try{captureHistory.append([entry as any]);}catch(e){captureArchiveError=(e as Error).message;log('[capture-history]',captureArchiveError);}
  captures.push(entry);
  capturePushed++;
  bumpSession(entry.sessionId, 'pushed');
  const pkg = entry.package && entry.package !== '?' ? entry.package : '';
  if (pkg) {
    try { appendCaptureLine(DATA_DIR, entry); }
    catch (err) { log(`[captures] 持久化失败 (${pkg}):`, (err as Error).message); }
  }
  const retain = settings.capture.retain;
  const evicted = evictPackageFromMemory(captures, pkg, retain);
  for (const dropped of evicted) {
    captureEvicted++;
    bumpSession(dropped.sessionId, 'evicted');
  }
  return true;
}


/** Batch form used by capture drains: one disk append and one retention pass per package instead
 *  of one of each per record. Filtering and ordering are identical to repeated pushCapture calls. */
export function pushCaptureBatch(entries: Capture[]): Capture[] {
  const accepted = entries.map(stampCaptureDevice).filter((entry) => !(entry.category === 'crypto' && !packageFamilies(entry.package ?? '')
    && settings.capture.families[familyOf(entry.algo)] === false));
  if (!accepted.length) return accepted;
  try{captureHistory.append(accepted as any[]);}catch(e){captureArchiveError=(e as Error).message;log('[capture-history]',captureArchiveError);}
  captures.push(...accepted);
  capturePushed += accepted.length;
  for (const entry of accepted) bumpSession(entry.sessionId, 'pushed');
  const byPackage = new Map<string, Capture[]>();
  for (const entry of accepted) {
    const pkg = entry.package && entry.package !== '?' ? entry.package : '';
    if (!byPackage.has(pkg)) byPackage.set(pkg, []);
    byPackage.get(pkg)!.push(entry);
  }
  const retain = settings.capture.retain;
  for (const [pkg, rows] of byPackage) {
    if (pkg) {
      try { appendCaptureLines(DATA_DIR, pkg, rows); }
      catch (err) { log(`[captures] 持久化失败 (${pkg}):`, (err as Error).message); }
    }
    const evicted = evictPackageFromMemory(captures, pkg, retain);
    for (const dropped of evicted) {
      captureEvicted++;
      bumpSession(dropped.sessionId, 'evicted');
    }
  }
  return accepted;
}


/** Publish only after the Runtime source/captures/cursor transaction has committed. The SQLite
 * history is authoritative; do not synchronously duplicate raw data into the legacy JSONL sink. */
export function publishCommittedCaptures(entries:Capture[]):void {
  captures.push(...entries);capturePushed+=entries.length;
  for(const c of entries)bumpSession(c.sessionId,'pushed');
  for(const pkg of new Set(entries.map(c=>c.package??''))){
    for(const c of evictPackageFromMemory(captures,pkg,settings.capture.retain)){captureEvicted++;bumpSession(c.sessionId,'evicted');}
  }
}


/** Drop in-memory captures and the on-disk packages/ tree. Returns disk errors (if any). */
export function clearCaptureStore(): string[] {
  if(captureScopeKey()){for(let i=captures.length-1;i>=0;i--)if(captureMatchesScope(captures[i]))captures.splice(i,1);return clearAllPersistedCaptures(DATA_DIR);}
  captures.length = 0;
  recentJavaIn.clear();
  return clearAllPersistedCaptures(DATA_DIR);
}


/** Drop one package from memory and disk. */
export function clearPackageCaptureStore(pkg: string): string[] {
  for (let i = captures.length - 1; i >= 0; i--) {
    if (capturePackage(captures[i]) === pkg && captureMatchesScope(captures[i])) captures.splice(i, 1);
  }
  return clearPackagePersistedCaptures(DATA_DIR, pkg);
}


export function packageCaptureDiskStats() {
  // Unified durable history, not just the legacy JSONL hot window.
  return listPackageCaptureStats(DATA_DIR);
}


export function exportPackageCapturesJsonl(pkg: string): string | null {
  // Runtime pages commit to SQLite and need not have a captures.jsonl sibling.
  return readPackageCapturesJsonl(DATA_DIR, pkg);
}


/** Explicit maintenance of the bounded in-memory view; disk cleanup is separate. */
export function applyCaptureRetainCap(): void {
  const before = captures.slice();
  if (settings.capture.maxAgeDays > 0) {
    const cutoff = Date.now() - settings.capture.maxAgeDays * 86400000;
    for (let i = captures.length - 1; i >= 0; i--) {
      if (Number(captures[i].ts) && Number(captures[i].ts) < cutoff) captures.splice(i, 1);
    }
  }
  enforcePerPackageRetain(captures, settings.capture.retain);
  const kept = new Set(captures);
  for (const capture of before) {
    if (kept.has(capture)) continue;
    captureEvicted++; bumpSession(capture.sessionId, 'evicted');
  }
}

// The persistent-hook target modules the agent should use. Sent with every capture_start so
// the agent stays target-agnostic (no hardcoded modules). The Java rich-capture reporter class
// is published by the TARGET via the "adh.reporter.class" system property (bound at JNI_OnLoad),
// not passed here — it must be bound before the target's JCE provider fires, i.e. before connect.
export function captureModules() { return { cryptoModule: settings.capture.cryptoModule, fileModule: settings.capture.fileModule, sysModule: settings.capture.sysModule }; }

/** Package a capture belongs to. Prefer the stamp; fall back to a session that is still in the registry. */
export function capturePackage(c: { package?: string; sessionId?: string }): string {
  if (c.package && c.package !== '?') return c.package;
  if (c.sessionId) {
    const pkg = sessions.get(c.sessionId)?.package;
    if (pkg && pkg !== '?') return pkg;
  }
  return '';
}

/**
 * Narrow the live capture store the way `http_exchanges` already does. Kept pure and exported
 * because "the sandbox self-check records and the target's records are one undifferentiated
 * stream" was a real defect: a caller could only tell them apart by reading every record.
 * `package` is resolved per record (its own stamp first), so a target's records stay attributable
 * after its process exits and the session is pruned.
 */
export function filterLiveCaptures<T extends { category: string; func?: string; package?: string; sessionId: string; hookId?: number }>(
  list: readonly T[], opts: { category?: string; session?: string; package?: string; hookId?: number; func?: string; kind?: string; hookKey?: string },
): T[] {
  let out = list.filter(entry=>captureMatchesDevice(entry as {deviceBinding?:Readonly<AgentDeviceBinding>})) as readonly T[];
  if (opts.category) out = out.filter((c) => c.category === opts.category);
  if (opts.session) out = out.filter((c) => c.sessionId === opts.session);
  if (opts.package) out = out.filter((c) => capturePackage(c) === opts.package);
  if (opts.func) {
    const wanted = opts.func.trim().toUpperCase();
    if (wanted) out = out.filter((c) => String(c.func ?? '').toUpperCase() === wanted);
  }
  if (opts.kind) {
    const k = opts.kind.trim().toLowerCase();
    if (k === 'java') out = out.filter((c) => c.func === 'JAVA_HOOK');
    else if (k === 'native') out = out.filter((c) => c.func === 'NATIVE_HOOK' || c.func === 'NATIVE_HOOK_MEM');
    else if (k === 'jni') out = out.filter((c) => c.func === 'JNI_ENV' || c.func === 'JNI_NATIVE' || c.func === 'JNI_ONLOAD');
  }
  // hookId is a number, so "unset" must not be tested with truthiness alone: hookId 0 is not a thing
  // (ids start at 1) but a caller passing 0 by mistake should get no records rather than all of them.
  if (opts.hookId !== undefined && opts.hookId !== null) {
    out = out.filter((c) => {
      if (c.hookId !== undefined) return c.hookId === opts.hookId;
      const raw = c as unknown as { func?: string; hex?: string };
      if (raw.func === 'JAVA_HOOK' && typeof raw.hex === 'string' && raw.hex.length >= 20) {
        const m = /\{"hookId":(\d+)/.exec(Buffer.from(raw.hex.slice(0, 128), 'hex').toString('utf8'));
        return m ? Number(m[1]) === opts.hookId : false;
      }
      return false;
    });
  }
  if (opts.hookKey !== undefined && opts.hookKey !== null && String(opts.hookKey).trim() !== '') {
    const parsedKey = parseHookKey(opts.hookKey);
    if (parsedKey) out = out.filter((c) => captureMatchesHookKey(c, parsedKey));
    else return [];
  }
  return out as T[];
}

export interface KnownApp {
  package: string; online: boolean; pids: number[]; sessions: number; lastSeen: number;
}

/** Apps the viewer can switch to: every package that has a session or a retained capture. */
export function knownApps(): KnownApp[] {
  const by = new Map<string, KnownApp>();
  const touch = (pkg: string): KnownApp | null => {
    if (!pkg || pkg === '?') return null;
    let cur = by.get(pkg);
    if (!cur) {
      cur = { package: pkg, online: false, pids: [], sessions: 0, lastSeen: 0 };
      by.set(pkg, cur);
    }
    return cur;
  };
  for (const s of sessions.values()) {
    if(!captureMatchesScope(s))continue;
    const cur = touch(s.package);
    if (!cur) continue;
    cur.sessions++;
    cur.lastSeen = Math.max(cur.lastSeen, s.lastSeen || s.connectedAt || 0);
    if (s.online && !cur.pids.includes(s.pid)) cur.pids.push(s.pid);
    if (s.online) cur.online = true;
  }
  for (const c of captures) {
    if(!captureMatchesScope(c))continue;
    const cur = touch(capturePackage(c));
    if (!cur) continue;
    cur.lastSeen = Math.max(cur.lastSeen, c.ts || 0);
  }
  for (const e of events) {
    if(!captureMatchesScope((e.data??{}) as any))continue;
    const cur = touch(eventPackage(e.data));
    if (!cur) continue;
    cur.lastSeen = Math.max(cur.lastSeen, e.ts || 0);
  }
  return [...by.values()].sort((a, b) => b.lastSeen - a.lastSeen || a.package.localeCompare(b.package));
}

export const captures: Capture[] = [];

// Store accounting (v4.93): the in-memory list is capped by settings.capture.retain (per package
// since 2026-10-20), and an evicted record is gone for every digest that runs later. Counting
// pushes and evictions lets a digest admit that its window may be missing events.
let capturePushed = 0;

let captureEvicted = 0;

// Per session as well: the store is one FIFO across sessions, so a digest that filters by
// session cannot read the global eviction counter and expect it to describe its own window.
export const captureSessionCounters = new Map<string, { pushed: number; evicted: number }>();

function bumpSession(sessionId: string | undefined, field: 'pushed' | 'evicted'): void {
  if (!sessionId) return;
  const cur = captureSessionCounters.get(sessionId) ?? { pushed: 0, evicted: 0 };
  cur[field]++;
  captureSessionCounters.set(sessionId, cur);
}

// capSeq lives in service.ts — it's ++'d inside startCaptureLoop there, and ESM imported
// bindings are read-only for the importer (can't reassign from another module). It's only
// used by the capture loop, so it's a service-local counter, not shared state.
export const recentJavaIn = new Map<string, number>();
   // session:input-hex -> ts; never dedup another phone
export const captureTimers = new Map<string, ReturnType<typeof setInterval>>();

export const capStats = new Map<string, CapStat>();

// Aggregate drop accounting across sessions — complete:false the moment anything dropped.
// The invariant emitted + backlog + dropped === seq holds per session, for the session window.
export function captureHealth() {
  // AGGREGATE OVER LIVE SESSIONS ONLY, and say so. A session that ends while its last drain
  // snapshot happened to catch a producer between "counted the attempt" and "the outcome"
  // (insert / drop) freezes with a residual of a few records, and no later drain can resolve it -
  // the agent's counters are cumulative and the sample was taken mid-flight. Summing those
  // forever-stale residues over a long run (the gate restarts the app per script) turned a
  // handful of in-flight records into thousands and made verify_v22 read as a silent loss.
  // The health object answers "how is the ring doing RIGHT NOW"; the stale side is reported
  // separately instead of being folded in or hidden.
  const liveIds = new Set([...sessions.values()].filter((s) => s.online&&captureMatchesScope(s)).map((s) => s.sessionId));
  let seq = 0, emitted = 0, dropped = 0, jdropped = 0, backlog = 0; let complete = true;
  let baseSeq = 0, baseDropped = 0, agentResidual = 0, staleResidual = 0, staleSessions = 0;
  for (const [sid, s] of capStats.entries()) {
    if((captureScopeKey()||deviceRequestScope()?.package)&&!captureMatchesScope(sessions.get(sid)??{}))continue;
    const b = s.base ?? { seq: s.seq, dropped: s.dropped, jdropped: s.jdropped, drained: s.drained, emitted: s.emitted };
    if (!liveIds.has(sid)) {
      staleSessions++;
      staleResidual += Math.max(0, (s.seq - b.seq) - (s.drained - b.drained) - s.backlog - (s.dropped - b.dropped));
      continue;
    }
    seq += Math.max(0, s.seq - b.seq);
    dropped += Math.max(0, s.dropped - b.dropped);
    jdropped += Math.max(0, s.jdropped - b.jdropped);
    emitted += Math.max(0, s.emitted - b.emitted);
    backlog += s.backlog;
    baseSeq += b.seq; baseDropped += b.dropped;
    agentResidual += Number(s.agentResidual ?? 0);
    if (!s.complete) complete = false;
  }
  // Two DIFFERENT residuals, deliberately separated (a single "unaccounted" hid which side lost what):
  //   agentLost  - the agent's own identity (seq == drained + backlog + dropped) failed for a LIVE
  //                session: records left its ring without being popped, counted as dropped, or
  //                still in the ring.
  //   daemonLost - the agent popped them (it says so via `drained`) but this daemon never ingested
  //                them: a drain response that never reached processDrain (timeout/socket error).
  let agentLost = 0, daemonLost = 0;
  for (const [sid, s] of capStats.entries()) {
    if((captureScopeKey()||deviceRequestScope()?.package)&&!captureMatchesScope(sessions.get(sid)??{}))continue;
    if (!liveIds.has(sid)) continue;
    const b = s.base ?? { seq: s.seq, dropped: s.dropped, jdropped: s.jdropped, drained: s.drained, emitted: s.emitted };
    const dSeq = Math.max(0, s.seq - b.seq), dDropped = Math.max(0, s.dropped - b.dropped);
    const dDrained = Math.max(0, s.drained - b.drained), dEmitted = Math.max(0, s.emitted - b.emitted);
    agentLost += Math.max(0, dSeq - dDrained - s.backlog - dDropped);
    daemonLost += Math.max(0, dDrained - dEmitted);
  }
  const accountedFor = emitted + backlog + dropped;
  const runtime=[...sessions.values()].filter(s=>s.dataHealth&&captureMatchesScope(s)).map(s=>({sessionId:s.sessionId,package:s.package,deviceId:s.route?.kind==='device-runtime'?s.route.target.deviceId:undefined,...s.dataHealth}));
  complete=complete&&runtime.every(r=>r.gaps===0&&!['failed','backpressure'].includes(r.state));
  return { seq, emitted, dropped, jdropped, backlog, complete, accountedFor,runtime,
    captureStatus: captureStatusSemantics,
    runtimeSessions: runtime.length, runtimeLiveSessions: runtime.filter(r=>liveIds.has(r.sessionId)).length,
    unaccounted: Math.max(0, seq - accountedFor), agentLost, daemonLost,
    agentResidual, staleSessions, staleResidual, sessions: capStats.size, liveSessions: capStats.size - staleSessions,
    baseline: { seq: baseSeq, dropped: baseDropped },
    window: 'live sessions only, since each session began being watched (agent counters are cumulative over its whole process)' };
}


// Plain-language crypto identification — turns raw captures into "this app uses X" so a
// colleague who can't reverse can read off the algorithms/keys/IVs at a glance (axis 1).
export function cryptoIdentify() {
  const byAlgo = new Map<string, { algo: string; op: string; count: number; source: string; keyHex?: string; ivHex?: string; sampleId?: number; samplePlain?: string }>();
  for (const c of captures) {
    if(!captureMatchesScope(c))continue;
    const key = c.algo + '|' + c.op;
    const e = byAlgo.get(key) ?? { algo: c.algo, op: c.op, count: 0, source: c.source };
    e.count++;
    if (c.keyHex && !e.keyHex) e.keyHex = c.keyHex;
    if (c.ivHex && !e.ivHex) e.ivHex = c.ivHex;
    if (!e.sampleId) { e.sampleId = c.id; e.samplePlain = hexToPreview(c.hex, 48); }
    byAlgo.set(key, e);
  }
  const algorithms = [...byAlgo.values()].sort((a, b) => b.count - a.count);
  const families = { symmetric: 0, asymmetric: 0, digest: 0, hmac: 0, tls: 0, aead: 0 };
  for (const a of algorithms) {
    if (/TLS/.test(a.algo)) families.tls += a.count;
    else if (/AEAD/i.test(a.algo)) families.aead += a.count;
    else if (/RSA|(^|[^m])EC[^B]|ECDSA|DSA/i.test(a.algo)) families.asymmetric += a.count;
    else if (/Hmac|HMAC/i.test(a.algo)) families.hmac += a.count;
    else if (/MD5|SHA|摘要|Digest/i.test(a.algo)) families.digest += a.count;
    else families.symmetric += a.count;
  }
  const withKey = algorithms.filter(a => a.keyHex).length;
  const summary = `捕获 ${captures.length} 次加密操作，涉及 ${algorithms.length} 种算法/用途；` +
    `其中 ${withKey} 种拿到了密钥。对称 ${families.symmetric} · 非对称 ${families.asymmetric} · 摘要 ${families.digest} · HMAC ${families.hmac} · TLS ${families.tls} · AEAD ${families.aead}。`;
  return { total: captures.length, families, algorithms, summary };
}
export function setCaptureArchiveError(message:string){captureArchiveError=message;}
