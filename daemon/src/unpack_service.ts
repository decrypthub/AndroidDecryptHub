// Unpack workflow orchestration, bundles and retained run summaries.
import {type AgentSession} from "./host_types.ts";
import {scopeSessionRows, deviceRequestScope} from "./agent_scope.ts";
import {sessions} from "./session_store.ts";
import {preferMainProcess, processFolderLabel} from "./dump_inventory.ts";
import {pickSid} from "./runtime_commands.ts";
import {sessionPackage, dumpAllDex} from "./dump_service.ts";
import {suppressCaptureArmForUnpack, resumeCaptureArmAfterUnpack, protectCaptureArmAfterUnpack} from "./capture_service.ts";
import {log, DATA_DIR} from "./host_environment.ts";
import {coldStartPackage, waitForFreshSessions} from "./app_launch.ts";
import {join, basename} from "node:path";
import {mkdirSync, existsSync, copyFileSync, readFileSync, writeFileSync, readdirSync} from "node:fs";
import {broadcast} from "./live_events.ts";
import {dumps} from "./artifact_store.ts";
import {buildStoredZip} from "./zip_store.ts";
import {persistArtifact} from "./artifact_service.ts";
/** Online agent sessions for one package (main process first). */
export function onlineSessionsForPackage(pkg: string): AgentSession[] {
  const connectionId = deviceRequestScope()?.connectionId;
  const rows = scopeSessionRows([...sessions.values()].filter((s) => s.online && s.package === pkg))
    .filter(s => !connectionId || s.deviceBinding?.kind === 'device-runtime' && s.deviceBinding.connectionId === connectionId);
  const main = preferMainProcess(rows);
  if (!main) return rows;
  return [main, ...rows.filter((s) => s.sessionId !== main.sessionId)];
}


/**
 * One-click unpack for a **package**: cold-start through authenticated Device control (unless launch:false),
 * wait for agents, dump every online process, dedupe by SHA-256, pack one ZIP.
 */
export async function runUnpackBundle(opts: {
  package?: string; session?: string; launch?: boolean;
  /** When true, always force-stop + relaunch. Default: reuse online sessions if any. */
  forceRestart?: boolean;
  launchTimeoutMs?: number; settleMs?: number;
}) {
  const sidHint = opts.session ? pickSid(opts.session) : undefined;
  const pkg = (opts.package && opts.package !== '?')
    ? opts.package
    : (sidHint ? sessionPackage(sidHint) : '');
  if (!pkg || pkg === '?') {
    return { ok: false, error: '需要 package 或在线 session', package: pkg || null, bundle: null, included: [] };
  }

  // Must be set BEFORE cold start: hello races startCaptureLoop and would otherwise
  // install crypto GOT hooks that kill SecNeo/Bangcle processes (学习通 2026-10-20).
  suppressCaptureArmForUnpack(pkg);
  let launchInfo: {
    ok: boolean; mode: string; error?: string; waitedMs?: number; reusedOnline?: boolean;
  } | null = null;

  try {
  const alreadyOnline = onlineSessionsForPackage(pkg);
  const wantLaunch = opts.launch !== false;
  const doLaunch = wantLaunch && (opts.forceRestart === true || alreadyOnline.length === 0);
  if (wantLaunch && !doLaunch) {
    launchInfo = {
      ok: true, mode: 'reuse-online', reusedOnline: true,
      waitedMs: 0,
    };
    log(`[unpack] ${pkg}: reuse ${alreadyOnline.length} online session(s), skip force-stop`);
  } else if (doLaunch) {
    const sinceMs = Date.now();
    const started = await coldStartPackage(pkg);
    if (!started.ok) {
      return {
        ok: false, error: started.error || '启动目标应用失败', package: pkg,
        launch: started, bundle: null, included: [], processes: [],
      };
    }
    const waited = await waitForFreshSessions(
      () => onlineSessionsForPackage(pkg),
      {
        ...{package:pkg},
        sinceMs,
        timeoutMs: opts.launchTimeoutMs ?? 45_000,
        // SecNeo needs a bit longer for real dex to finish loading after splash.
        settleMs: opts.settleMs ?? 4_000,
      },
    );
    launchInfo = { ok: waited.ok, mode: started.mode, waitedMs: waited.waitedMs, error: waited.error };
    if (!waited.ok) {
      return {
        ok: false, error: waited.error || '等待注入超时', package: pkg,
        launch: launchInfo, bundle: null, included: [], processes: [],
      };
    }
  }

  const targets = onlineSessionsForPackage(pkg);
  if (!targets.length) {
    return {
      ok: false, error: '目标应用没有在线进程', package: pkg,
      launch: launchInfo, bundle: null, included: [], processes: [],
    };
  }

  const runId = `u_${Date.now().toString(36)}`;
  const runDir = join(DATA_DIR, 'packages', pkg, 'unpack', runId);
  mkdirSync(join(runDir, 'dex'), { recursive: true });
  const sideEffects = {
    captureArmSkipped: true,
    forceStopped: !!(launchInfo && launchInfo.mode !== 'reuse-online'),
    processCount: targets.length,
    launchMode: launchInfo?.mode ?? (doLaunch ? 'cold' : 'reuse-online'),
  };
  broadcast('unpack.start', { runId, package: pkg, dir: runDir, launch: launchInfo, sideEffects });

  const files: { name: string; data: Buffer }[] = [];
  const included: {
    name: string; sha256: string; size: number; carrier?: boolean;
    process: string; pid: number; runId: string;
  }[] = [];
  const seenSha = new Set<string>();
  const processes: {
    session: string; process: string; pid: number; folder: string;
    dumped: number; failed: number; realDexCount: number; carrierCount: number; error?: string;
  }[] = [];
  let dumped = 0, failed = 0, realDexCount = 0, carrierCount = 0;
  let seq = 0;

  for (const sess of targets) {
    const folder = processFolderLabel(sess.process, pkg);
    mkdirSync(join(runDir, 'dex', folder), { recursive: true });
    let report: Awaited<ReturnType<typeof dumpAllDex>>;
    try {
      report = await dumpAllDex(sess.sessionId, {
        tag: 'unpack-dex',
        notePrefix: `${folder} · ${runId}`,
        onSaved: async (entry) => {
          const sha = String(entry.sha256 ?? '');
          if (!sha || seenSha.has(sha)) return;
          const meta = dumps.get(sha);
          const srcPath = meta?.path || String(entry.path ?? '');
          if (!srcPath || !existsSync(srcPath)) return;
          seenSha.add(sha);
          seq++;
          const label = entry.carrier === true ? 'carrier' : 'classes';
          const baseName = `${String(seq).padStart(2, '0')}_${label}_${sha.slice(0, 8)}.dex`;
          const rel = `dex/${folder}/${baseName}`;
          const dest = join(runDir, rel);
          try { copyFileSync(srcPath, dest); } catch { /* still keep captures/ copy */ }
          const size = Number(entry.bytes) || meta?.size || 0;
          const note = `${folder} · ${label}${entry.classes != null ? ` · ${entry.classes} classes` : ''}`;
          const data = readFileSync(existsSync(dest) ? dest : srcPath);
          files.push({ name: rel, data });
          included.push({
            name: rel, sha256: sha, size, carrier: entry.carrier === true,
            process: sess.process, pid: sess.pid, runId,
          });
          broadcast('unpack.dex', {
            runId, package: pkg, kind: 'dex',
            sha256: sha, size, name: rel, note, carrier: entry.carrier === true,
            process: sess.process, pid: sess.pid, folder, seq,
            capturedAt: Date.now(), path: existsSync(dest) ? dest : srcPath,
          });
        },
      });
    } catch (e) {
      failed++;
      processes.push({
        session: sess.sessionId, process: sess.process, pid: sess.pid, folder,
        dumped: 0, failed: 1, realDexCount: 0, carrierCount: 0, error: (e as Error).message,
      });
      broadcast('unpack.progress', {
        runId, package: pkg, kind: 'process-error',
        process: sess.process, pid: sess.pid, error: (e as Error).message,
      });
      continue;
    }
    dumped += Number(report.dumped) || 0;
    failed += Number(report.failed) || 0;
    realDexCount += Number(report.realDexCount) || 0;
    carrierCount += Number(report.carrierCount) || 0;
    processes.push({
      session: sess.sessionId, process: sess.process, pid: sess.pid, folder,
      dumped: Number(report.dumped) || 0, failed: Number(report.failed) || 0,
      realDexCount: Number(report.realDexCount) || 0, carrierCount: Number(report.carrierCount) || 0,
    });
  }

  if (!files.length) {
    broadcast('unpack.done', {
      runId, package: pkg, ok: false, error: '没有成功保存的 DEX', included: [],
      sideEffects, captureNote: '本包未装钩，重启后再捕',
    });
    return {
      ok: false, error: '没有成功保存的 DEX，无法打包',
      package: pkg, runId, dir: runDir, launch: launchInfo, processes, dumped, failed, realDexCount, carrierCount,
      bundle: null, included: [],
      didSkipAutoArm: true,
      captureNote: '本包未装钩，重启后再捕',
    };
  }

  const primary = targets[0];
  const manifest = {
    package: pkg,
    runId,
    dir: runDir,
    capturedAt: Date.now(),
    launch: launchInfo,
    processes,
    dumped, failed, realDexCount, carrierCount,
    files: included,
  };
  const manifestPath = join(runDir, 'manifest.json');
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  files.push({ name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8') });
  const zip = buildStoredZip(files);
  const zipPath = join(runDir, 'bundle.zip');
  writeFileSync(zipPath, zip);
  const { meta, dedup } = await persistArtifact(zip, {
    source: 'unpack', addr: '', tag: 'unpack-bundle', sessionId: primary.sessionId, package: pkg,
  }, {
    note: `${included.length} dex · ${processes.length} 进程 · real ${realDexCount} · carrier ${carrierCount} · ${runId}`,
  });
  const done = {
    runId, package: pkg, ok: true as const,
    dexCount: included.length, processes: processes.length,
    bundle: { sha256: meta.sha256, size: meta.size },
    dir: runDir,
  };
  broadcast('unpack.done', {
    ...done,
    sideEffects,
    captureNote: '本包未装钩，重启后再捕',
  });
  return {
    ok: true, package: pkg, session: primary.sessionId, runId, dir: runDir,
    launch: launchInfo, processes, dumped, failed, realDexCount, carrierCount, included,
    didSkipAutoArm: true,
    sideEffects,
    captureNote: '本包未装钩，重启后再捕',
    bundle: {
      sha256: meta.sha256, size: meta.size, path: meta.path, kind: meta.kind,
      dedup, capturedAt: meta.capturedAt, note: meta.note,
    },
  };
  } finally {
    // Clear in-flight suppress. Keep protect so settings / MCP cannot re-arm this live process
    // (SecNeo). Next agent.hello clears protect so a real restart can auto-arm again.
    resumeCaptureArmAfterUnpack(pkg);
    protectCaptureArmAfterUnpack(pkg);
  }
}


const UNPACK_RUN_RE = /\b(u_[a-z0-9]+)\b/i;


function unpackRunIdOf(note?: string, path?: string): string | null {
  const fromNote = UNPACK_RUN_RE.exec(String(note || ''));
  if (fromNote) return fromNote[1];
  const fromPath = UNPACK_RUN_RE.exec(String(path || ''));
  return fromPath ? fromPath[1] : null;
}


/** Flat dump rows (legacy). Prefer listUnpackRuns for product UI. */
export function listUnpackBundles(pkg?: string) {
  const rows = [...dumps.values()].filter((d) => {
    if (pkg && d.package !== pkg) return false;
    if (d.kind === 'zip' && d.tag === 'unpack-bundle') return true;
    if (d.tag === 'unpack-dex') return true;
    return false;
  });
  rows.sort((a, b) => (b.capturedAt || 0) - (a.capturedAt || 0));
  return rows.map((d) => ({
    sha256: d.sha256, package: d.package, size: d.size, capturedAt: d.capturedAt,
    note: d.note || (d.tag === 'unpack-bundle' ? '脱壳包 zip' : 'DEX'),
    path: d.path, kind: d.kind, tag: d.tag,
    runId: unpackRunIdOf(d.note, d.path) || undefined,
  }));
}


export interface UnpackRunFile {
  sha256: string; name: string; size: number; carrier?: boolean; note?: string; path?: string;
}

export interface UnpackRun {
  runId: string; package: string; capturedAt: number;
  dexCount: number; size: number; processes?: number;
  bundleSha256?: string; note?: string;
  files: UnpackRunFile[];
}


/** One row per one-click unpack run; files[] are the DEX inside. */
export function listUnpackRuns(pkg?: string): UnpackRun[] {
  const byRun = new Map<string, UnpackRun>();

  const ensure = (runId: string, packageName: string, capturedAt: number): UnpackRun => {
    let run = byRun.get(runId);
    if (!run) {
      run = {
        runId, package: packageName, capturedAt,
        dexCount: 0, size: 0, files: [],
      };
      byRun.set(runId, run);
    } else if (capturedAt > run.capturedAt) {
      run.capturedAt = capturedAt;
    }
    return run;
  };

  // Authoritative: on-disk manifest from each unpack/<runId>/
  const pkgs = pkg
    ? [pkg]
    : [...new Set([...dumps.values()].map((d) => d.package).filter((p) => p && p !== '?'))];
  for (const p of pkgs) {
    const root = join(DATA_DIR, 'packages', p, 'unpack');
    if (!existsSync(root)) continue;
    let dirs: string[] = [];
    try { dirs = readdirSync(root); } catch { continue; }
    for (const name of dirs) {
      if (!name.startsWith('u_')) continue;
      const manifestPath = join(root, name, 'manifest.json');
      if (!existsSync(manifestPath)) continue;
      try {
        const m = JSON.parse(readFileSync(manifestPath, 'utf8'));
        const runId = String(m.runId || name);
        const run = ensure(runId, p, Number(m.capturedAt) || 0);
        run.processes = Array.isArray(m.processes) ? m.processes.length : run.processes;
        const files = Array.isArray(m.files) ? m.files : [];
        for (const f of files) {
          const sha = String(f.sha256 || '');
          if (!sha || run.files.some((x) => x.sha256 === sha)) continue;
          run.files.push({
            sha256: sha,
            name: String(f.name || sha.slice(0, 8) + '.dex'),
            size: Number(f.size) || 0,
            carrier: f.carrier === true,
            note: undefined,
            path: existsSync(join(root, name, String(f.name || ''))) ? join(root, name, String(f.name || '')) : undefined,
          });
        }
        run.dexCount = run.files.length;
      } catch { /* skip bad manifest */ }
    }
  }

  for (const d of dumps.values()) {
    if (pkg && d.package !== pkg) continue;
    const runId = unpackRunIdOf(d.note, d.path);
    if (!runId) {
      // Orphan single-dex / zip without run id — each becomes its own pseudo-run.
      if (d.tag === 'unpack-bundle' || d.tag === 'unpack-dex') {
        const id = `legacy_${d.sha256.slice(0, 10)}`;
        const run = ensure(id, d.package, d.capturedAt || 0);
        if (d.tag === 'unpack-bundle' || d.kind === 'zip') {
          run.bundleSha256 = d.sha256;
          run.size = d.size || run.size;
          run.note = d.note;
        } else if (!run.files.some((x) => x.sha256 === d.sha256)) {
          run.files.push({
            sha256: d.sha256, name: basename(d.path || '') || d.sha256.slice(0, 8) + '.dex',
            size: d.size || 0, note: d.note, path: d.path,
          });
          run.dexCount = run.files.length;
          if (!run.bundleSha256) run.size = run.files.reduce((n, f) => n + (f.size || 0), 0);
        }
      }
      continue;
    }
    const run = ensure(runId, d.package, d.capturedAt || 0);
    if (d.tag === 'unpack-bundle' || d.kind === 'zip') {
      run.bundleSha256 = d.sha256;
      run.size = d.size || run.size;
      run.note = d.note;
      const m = /(\d+)\s*dex/i.exec(String(d.note || ''));
      if (m) run.dexCount = Math.max(run.dexCount, Number(m[1]) || 0);
      const pm = /(\d+)\s*进程/.exec(String(d.note || ''));
      if (pm) run.processes = Number(pm[1]) || run.processes;
    } else if (d.tag === 'unpack-dex') {
      if (!run.files.some((x) => x.sha256 === d.sha256)) {
        run.files.push({
          sha256: d.sha256,
          name: basename(d.path || '') || d.sha256.slice(0, 8) + '.dex',
          size: d.size || 0,
          carrier: /carrier/i.test(String(d.note || '')),
          note: d.note,
          path: d.path,
        });
      }
      run.dexCount = Math.max(run.dexCount, run.files.length);
      if (!run.bundleSha256) run.size = run.files.reduce((n, f) => n + (f.size || 0), 0);
    }
  }

  const runs = [...byRun.values()];
  for (const run of runs) {
    run.files.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    run.dexCount = Math.max(run.dexCount, run.files.length);
    if (!run.size) run.size = run.files.reduce((n, f) => n + (f.size || 0), 0);
  }
  runs.sort((a, b) => (b.capturedAt || 0) - (a.capturedAt || 0));
  return runs;
}
