// Artifact metadata, provenance recovery and explicit retention planning.
import {type DumpMeta} from "./host_types.ts";
import {type ArtifactProvenance, artifactSidecarPath, parseArtifactProvenance, artifactKindOf, type ArtifactEntry, planArtifactEviction} from "./artifacts.ts";
import {atomicWriteJson} from "./storage.ts";
import {writeFileSync, existsSync, readFileSync, readdirSync, statSync, openSync, readSync, closeSync, unlinkSync} from "node:fs";
import {log, CAPTURES} from "./host_environment.ts";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {settings} from "./host_settings.ts";
import {EVENTS_FILE} from "./event_store.ts";
export const dumps = new Map<string, DumpMeta>();
                        // sha256 -> meta (dedup)

// Remember which app a dump belongs to. The file name only has 16 hex chars of the sha, so a
// restart used to adopt the bytes with an empty package and the Dump page then hid them behind
// the selected app. The sidecar is the recorded provenance, not a guess.
export function rememberDump(meta: DumpMeta,options:{requireProvenance?:boolean}={}): void {
  if(!options.requireProvenance)dumps.set(meta.sha256, meta);
  const prov: ArtifactProvenance = {
    sha256: meta.sha256, source: meta.source, addr: meta.addr, tag: meta.tag,
    sessionId: meta.sessionId, package: meta.package === '?' ? '' : (meta.package || ''),
    capturedAt: meta.capturedAt,
    ...(typeof meta.requestedSize === 'number' ? { requestedSize: meta.requestedSize } : {}),
    ...(typeof meta.complete === 'boolean' ? { complete: meta.complete } : {}),
    ...(meta.note ? { note: meta.note } : {}),
  };
  try { if(options.requireProvenance)atomicWriteJson(artifactSidecarPath(meta.path),prov);else writeFileSync(artifactSidecarPath(meta.path), JSON.stringify(prov)); }
  catch (e) { if(options.requireProvenance)throw e;log(`[artifacts] 来源未写入 ${meta.path}:`, (e as Error).message); }
  if(options.requireProvenance)dumps.set(meta.sha256,meta);
}


function readDumpProvenance(path: string, sha: string): ArtifactProvenance | null {
  const side = artifactSidecarPath(path);
  try {
    if (!existsSync(side)) return null;
    return parseArtifactProvenance(JSON.parse(readFileSync(side, 'utf8')), sha);
  } catch (e) {
    log(`[artifacts] 来源读不了 ${side}:`, (e as Error).message);
    return null;
  }
}


// ---- on-disk artifact store --------------------------------------------------------------
// Adopt artifacts that are already on disk into the runtime map.
//
// Without this the map is empty after a restart: `dumps_list` / `/api/dumps` / download-by-sha /
// `dex_index` all report "nothing here" while the bytes sit in captures/ — the artifacts survive,
// only the daemon forgot them. A sidecar written by rememberDump restores the package; a file
// with no sidecar stays unlabeled (`disk-reload`) rather than being assigned to whichever app
// happens to be selected.
export function loadArtifactsFromDisk(): { loaded: number; skipped: number; bytes: number; ms: number } {
  const t0 = Date.now();
  let loaded = 0, skipped = 0, bytes = 0;
  let names: string[];
  try { names = readdirSync(CAPTURES); }
  catch (e) {
    log(`[artifacts] 扫描 ${CAPTURES} 失败 — 磁盘上的工件本次不可见:`, (e as Error).message);
    return { loaded: 0, skipped: 0, bytes: 0, ms: Date.now() - t0 };
  }
  const chunk = Buffer.allocUnsafe(1 << 20);       // hashing streams: a dump can be 100 MB+
  for (const name of names) {
    const kind = artifactKindOf(name);
    if (!kind) { skipped++; continue; }
    const path = join(CAPTURES, name);
    try {
      const st = statSync(path);
      if (!st.isFile()) { skipped++; continue; }
      const h = createHash('sha256');
      const fd = openSync(path, 'r');
      try { let n: number; while ((n = readSync(fd, chunk, 0, chunk.length, null)) > 0) h.update(chunk.subarray(0, n)); }
      finally { closeSync(fd); }
      const sha = h.digest('hex');
      if (dumps.has(sha)) { skipped++; continue; }   // already adopted (or produced this session)
      const prov = readDumpProvenance(path, sha);
      dumps.set(sha, {
        sha256: sha, size: st.size,
        source: prov?.source || 'disk-reload',
        addr: prov?.addr ?? '',
        tag: prov?.tag || (prov ? '' : 'disk-reload'),
        sessionId: prov?.sessionId ?? '',
        package: prov?.package ?? '',
        capturedAt: prov?.capturedAt || Math.round(st.mtimeMs),
        path, kind,
        requestedSize: prov?.requestedSize ?? st.size,
        complete: prov?.complete ?? true,
        ...(prov?.note ? { note: prov.note } : {}),
      });
      loaded++; bytes += st.size;
    } catch (e) { skipped++; log(`[artifacts] 跳过 ${name}:`, (e as Error).message); }
  }
  return { loaded, skipped, bytes, ms: Date.now() - t0 };
}


// Enforce `settings.artifacts` against the real store (policy: planArtifactEviction).
// A file that cannot be unlinked stays in the map — the map has to keep describing what is actually
// on disk, so a failed delete is reported rather than quietly forgotten.
// `onDelete` lets a caller drop related state it owns (the dex index row) without state.ts having to
// import the indexer, which would be a cycle (dex_index.ts imports this file).
export function previewArtifactRetention(protectSha?: string) {
  const mtimeOf = (p: string) => { try { return Math.round(statSync(p).mtimeMs); } catch { return 0; } };
  const entries: ArtifactEntry[] = [...dumps.values()].map((m) => ({
    sha256: m.sha256, path: m.path, size: Number(m.size) || 0,
    mtime: mtimeOf(m.path) || Number(m.capturedAt) || 0,
  }));
  return planArtifactEviction(entries, settings.artifacts, Date.now(), protectSha);
}


export function pruneArtifacts(onDelete?: (sha: string) => void, protectSha?: string): { removed: number; bytesFreed: number; remainingBytes: number; kept: number; failed: number } {
  const plan = previewArtifactRetention(protectSha);
  let removed = 0, bytesFreed = 0, failed = 0;
  for (const e of plan.evict) {
    try { unlinkSync(e.path); }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        failed++; log(`[artifacts] 删除失败，保留记账 ${e.path}:`, (err as Error).message); continue;
      }
    }
    dumps.delete(e.sha256); onDelete?.(e.sha256);
    try { unlinkSync(artifactSidecarPath(e.path)); }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') log(`[artifacts] 来源未删除 ${e.path}:`, (err as Error).message);
    }
    removed++; bytesFreed += e.size;
  }
  return { removed, bytesFreed, remainingBytes: plan.remainingBytes, kept: dumps.size, failed };
}


// One pass over the event log for artifacts adopted without a package. dump.new already recorded
// the real package; recovery updates memory only, never rewrites evidence during initialization.
export function backfillUnlabeledDumps(): number {
  const need = new Set<string>();
  for (const d of dumps.values()) if (!d.package) need.add(d.sha256);
  if (!need.size || !existsSync(EVENTS_FILE)) return 0;
  const found = new Map<string, ArtifactProvenance>();
  const fd = openSync(EVENTS_FILE, 'r');
  const buf = Buffer.allocUnsafe(1 << 20);
  let carry = '';
  let done = false;
  const take = (line: string) => {
    if (done || !line.includes('"dump.new"')) return;
    let rec: { type?: string; data?: unknown };
    try { rec = JSON.parse(line); } catch { return; }
    if (rec.type !== 'dump.new' || !rec.data || typeof rec.data !== 'object') return;
    const sha = (rec.data as { sha256?: unknown }).sha256;
    if (typeof sha !== 'string' || !need.has(sha) || found.has(sha)) return;
    const prov = parseArtifactProvenance(rec.data, sha);
    if (!prov?.package) return;
    found.set(sha, prov);
    if (found.size === need.size) done = true;
  };
  try {
    let n: number;
    while (!done && (n = readSync(fd, buf, 0, buf.length, null)) > 0) {
      carry += buf.toString('utf8', 0, n);
      let nl: number;
      while ((nl = carry.indexOf('\n')) >= 0) {
        const line = carry.slice(0, nl);
        carry = carry.slice(nl + 1);
        take(line);
        if (done) break;
      }
    }
    if (!done && carry) take(carry);
  } finally { closeSync(fd); }
  let labeled = 0;
  for (const [sha, prov] of found) {
    const meta = dumps.get(sha);
    if (!meta || meta.package) continue;
    meta.source = prov.source;
    meta.addr = prov.addr;
    meta.tag = prov.tag;
    meta.sessionId = prov.sessionId;
    meta.package = prov.package;
    if (prov.capturedAt) meta.capturedAt = prov.capturedAt;
    if (typeof prov.requestedSize === 'number') meta.requestedSize = prov.requestedSize;
    if (typeof prov.complete === 'boolean') meta.complete = prov.complete;
    if (prov.note) meta.note = prov.note;
    labeled++;
  }
  return labeled;
}


/** On-disk artifact accounting, so retention is observable instead of a silent background rule. */
export function artifactStats() {
  let bytes = 0;
  for (const m of dumps.values()) bytes += Number(m.size) || 0;
  return { count: dumps.size, bytes, maxBytes: settings.artifacts.maxBytes, maxAgeDays: settings.artifacts.maxAgeDays };
}
