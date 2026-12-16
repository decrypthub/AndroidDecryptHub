// Explicit Host recovery, session maintenance and status composition. Leaf stores never import this module.
import {type AgentSession, type Ev, type Capture} from "./host_types.ts";
import {sessions} from "./session_store.ts";
import {capStats, captureSessionCounters, captures, captureTimers, captureHealth, captureHistory, captureArchiveError, setCaptureArchiveError} from "./capture_store.ts";
import {dumps, artifactStats, loadArtifactsFromDisk, backfillUnlabeledDumps} from "./artifact_store.ts";
import {events, EVENTS_FILE, evSeq, observeEventSequence} from "./event_store.ts";
import {captureStatusSemantics} from "./capture_model.ts";
import {mkdirSync, existsSync, readFileSync} from "node:fs";
import {DATA_DIR, CAPTURES, log} from "./host_environment.ts";
import {jsonlScanStats, scanJsonlSync} from "./jsonl_stream.ts";
import {SETTINGS_FILE, mergeSettings, settings, restorePackageFamilies} from "./host_settings.ts";
import {loadCapturesFromDisk} from "./capture_persist.ts";
import {forgetCaptureSession} from './capture_service.ts';
import {forgetRuntimeController} from './runtime_gateway.ts';
// Session hygiene. Every app restart dials in as a NEW session and the map was never pruned —
// one afternoon of testing left 20 dead entries in the Web UI picker. Keep the recent past only:
// per package at most OFFLINE_KEEP_PER_PACKAGE offline sessions, never anything older than
// OFFLINE_RETENTION_MS. Online sessions are never touched here.
export const OFFLINE_RETENTION_MS = 10 * 60_000;

export const OFFLINE_KEEP_PER_PACKAGE = 2;


/** Drops stale offline sessions; returns the sessionIds it removed (for logging/tests). */
export function pruneSessions(now = Date.now()): string[] {
  const byPackage = new Map<string, AgentSession[]>();
  for (const s of sessions.values()) {
    if (s.online) continue;
    const list = byPackage.get(s.package) ?? [];
    list.push(s);
    byPackage.set(s.package, list);
  }
  const dropped: string[] = [];
  for (const list of byPackage.values()) {
    list.sort((a, b) => b.connectedAt - a.connectedAt);   // newest first
    list.forEach((s, index) => {
      const age = now - Math.max(s.lastSeen, s.connectedAt);
      if (index >= OFFLINE_KEEP_PER_PACKAGE || age > OFFLINE_RETENTION_MS) dropped.push(s.sessionId);
    });
  }
  for (const id of dropped) {
    forgetCaptureSession(id);forgetRuntimeController(id);
    sessions.delete(id);
    // The per-session capture accounting dies with the session. Without this the map grows for
    // every app restart (measured 2026-10-01: 91 entries in one gate run) - and while the health
    // aggregate only counts LIVE sessions, keeping thousands of dead ones around is pure leak.
    // Sessions kept as history (OFFLINE_KEEP_PER_PACKAGE / OFFLINE_RETENTION_MS) keep theirs too,
    // so the "what did that session leave behind" question is still answerable for a while.
    capStats.delete(id);
    captureSessionCounters.delete(id);
  }
  return dropped;
}

export function configStats() { return { captures: captures.length, dumps: dumps.size, events: events.length, on: captureTimers.size > 0, captureStatus: captureStatusSemantics, agents: sessions.size, capture: captureHealth(), artifacts: artifactStats() }; }


// Explicit, idempotent recovery. Merely importing state/MCP never touches disk.
let restored: { events: number; captures: number; artifacts: number } | undefined;

export function restoreHostState() {
  if (restored) return { ...restored, alreadyInitialized: true };
  mkdirSync(DATA_DIR, { recursive: true });
  mkdirSync(CAPTURES, { recursive: true });
  try {   // replay: load persisted events on startup so a session survives restarts
    if (existsSync(EVENTS_FILE)) {
      const stats=jsonlScanStats(),tail:Ev[]=[];
      let corrupt=0;
      // Scan only the newest 5000 nonempty lines. The 981 MiB historical log must not become
      // one V8 string before slice() can bound it. Bytes on disk are never rewritten here.
      for(const line of scanJsonlSync(EVENTS_FILE,{reverse:true,stats,maxLines:5000})){
        try{const e=JSON.parse(line.text);if(!e||typeof e!=='object'||!Number.isSafeInteger(e.seq)||e.seq<0)throw new Error('invalid event');tail.push(e);observeEventSequence(e.seq);}
        catch{corrupt++;}
      }
      events.push(...tail.reverse());
      const skipped=corrupt+stats.oversizedLines+stats.invalidUtf8Lines;
      if(skipped)log(`[events] replay: ${skipped}/${stats.lines} 行损坏或超限已跳过 (${EVENTS_FILE})`);
    }
  } catch (e) { log(`[events] replay 失败 (${EVENTS_FILE}) — 从空事件起步:`, (e as Error).message); }
  // Load persisted settings. Fail LOUD: if the file is present but corrupt/unreadable we must not
  // silently run on defaults (that masks lost config as "working"). Absent file is normal (defaults).
  try {
    if (existsSync(SETTINGS_FILE)) {
      const saved = JSON.parse(readFileSync(SETTINGS_FILE, 'utf8'));
      mergeSettings(saved);
      settings.capture.familiesByPackage = restorePackageFamilies(saved?.capture?.familiesByPackage);
    }
  } catch (e) {
    log(`[settings] ${SETTINGS_FILE} 载入失败，已回退默认值 — 磁盘上的配置未生效:`, (e as Error).message);
  }
if (process.env.ADH_SKIP_ARTIFACT_LOAD !== '1') {
    loadArtifactsFromDisk();
    backfillUnlabeledDumps();
  }
  captures.push(...loadCapturesFromDisk(DATA_DIR, settings.capture.retain,(file,stats)=>log(`[captures] replay: ${stats.oversizedLines} 行超限 / ${stats.invalidUtf8Lines} 行UTF-8损坏已跳过 (${file})`)) as Capture[]);
  try{captureHistory.append(captures as any[]);}catch(e){setCaptureArchiveError((e as Error).message);log('[capture-history] import',captureArchiveError);}
  restored = { events: events.length, captures: captures.length, artifacts: dumps.size };
  return { ...restored, alreadyInitialized: false };
}
