// app_analyze.ts — "analyze this app" as ONE call, from a package name to a bounded report.
//
// The pieces already existed but the order was knowledge: add the package to the injection scope,
// cold start it, wait for the Zygisk-injected agent, then run triage/unpack/http_capture against the
// right process. Recipes orchestrate primitives for an EXISTING session; this module owns the part
// before the session exists, which is exactly what a human (or an AI client) has when it only knows
// the app.
//
// Rules kept from recipes.ts: every phase is reported with ok/detail, a failed phase does not throw
// away the others, and each phase returns a small summary instead of a multi-megabyte agent reply.
import { withDeviceScope } from './agent_scope.ts';
import { coldStartPackage, mayLaunchPackage, waitForFreshSessions } from './app_launch.ts';
import { getDevices } from './device_host.ts';
import { preferMainProcess } from './dump_inventory.ts';
import { runRecipe, type RecipeResult } from './recipes.ts';
import { mergeScope, packageInstalled, readScopeFile, writeScopePackages } from './scope_list.ts';
import {onlineSessionsForPackage, runUnpackBundle} from "./unpack_service.ts";

export interface AnalyzeOptions {
  /** Target a specific authenticated deviceId (fail-closed if offline/ambiguous). */
  deviceId?: string;
  /** Target a specific authenticated connectionId (fail-closed if offline). */
  connectionId?: string;
  /** Target a specific ADB serial among connected authenticated devices (fail-closed if offline). */
  serial?: string;
  /** Add the package to the phone's injection allowlist when it is missing. Default: true. */
  autoScope?: boolean;
  /** Cold-start the app if it has no online agent yet. Default: true. Pass false to require an already-running session. */
  launch?: boolean;
  /** Force-stop and relaunch even when the app already has an online agent. */
  forceRestart?: boolean;
  /** Run the triage recipe (capabilities/maps/dex/capture window). Default: true. Pass false for fast restart/attach only. */
  triage?: boolean;
  /** Triage observation window (ms) while capture is armed. Default 3000. */
  captureMs?: number;
  /** Dump every DEX into a stored bundle. Default: false (triage alone is the fast answer). */
  unpack?: boolean;
  /** Arm TLS capture, wait and pair HTTP exchanges. 0 = skip. */
  httpCaptureMs?: number;
  /** How long to wait for the injected agent after cold start. Default 60000. */
  timeoutMs?: number;
  /** Extra settle time after the first agent of a package connects. Default 4000. */
  settleMs?: number;
}

type Phase = { ok: boolean; detail?: unknown; error?: string; captureSkipped?: boolean; note?: string };

const ZERO_CAPTURE_HOOKS_RE = /0(?:\/\d+)? capture hooks installed|no requested hook families|no hooks installed/i;

/**
 * On fresh P5 targets all capture families default to off, so triage's legacy `capture_on`
 * step reports "0 capture hooks installed". Keep `analyze_app` honest and successful when the
 * session attached cleanly and only `capture_on` skipped due to inactive P5 families.
 */
export function classifyTriagePhase(triage: RecipeResult, session: string): { phase: Phase; nextStep?: string } {
  const failedSteps = triage.steps
    .filter((s) => !s.ok)
    .map((s) => ({ step: s.step, error: s.error }));
  const onlyInactiveCapture =
    failedSteps.length > 0 &&
    failedSteps.every((s) => s.step === 'capture_on' && ZERO_CAPTURE_HOOKS_RE.test(String(s.error ?? '')));
  if (onlyInactiveCapture) {
    return {
      phase: {
        ok: true,
        captureSkipped: true,
        note: 'Default P5 capture policy has 0 active families enabled (0 capture hooks installed); session attached and triage recon completed.',
        detail: {
          summary: triage.summary,
          captureSkipped: true,
          captureSkipReason: failedSteps[0]?.error,
          failedSteps: [],
        },
      },
      nextStep: `Enable TLS/crypto capture via capture_controls(action="get", session="${session}") then capture_controls(action="apply", session="${session}", expectedRevision=<rev>, runtimeToken=<token>, patch={features:{tls:{enabled:true}}}, confirmRisk=true).`,
    };
  }
  return {
    phase: {
      ok: triage.ok,
      detail: {
        summary: triage.summary,
        failedSteps,
      },
    },
  };
}

/** The main process (no ':') is the one a caller means by "the app"; fall back to the newest. */
export function pickAnalysisSession<T extends { process: string; package: string; online: boolean }>(rows: readonly T[]): T | null {
  return preferMainProcess(rows);
}

export async function analyzePackage(pkg: string, opts: AnalyzeOptions = {}) {
  const deviceId = typeof opts.deviceId === 'string' && opts.deviceId.trim() ? opts.deviceId.trim() : undefined;
  const connectionId = typeof opts.connectionId === 'string' && opts.connectionId.trim() ? opts.connectionId.trim() : undefined;
  const serial = typeof opts.serial === 'string' && opts.serial.trim() ? opts.serial.trim() : undefined;
  if (deviceId || connectionId || serial) {
    // Fail-closed device resolution BEFORE touching scope.json or restarting any app so multi-device hosts
    // never cold-restart the wrong phone.
    const conn = getDevices().connectionFor({
      ...(deviceId ? { deviceId } : {}),
      ...(connectionId ? { connectionId } : {}),
      ...(serial ? { serial } : {}),
    });
    return withDeviceScope(
      {
        deviceId: conn.peer.deviceId,
        connectionId: conn.id,
        ...(conn.serial ? { serial: conn.serial } : {}),
      },
      () => runAnalyzePackage(pkg, opts, {
        deviceId: conn.peer.deviceId,
        connectionId: conn.id,
        serial: conn.serial,
      }),
    );
  }
  return runAnalyzePackage(pkg, opts);
}

async function runAnalyzePackage(
  pkg: string,
  opts: AnalyzeOptions,
  pinnedDevice?: { deviceId?: string; connectionId?: string; serial?: string },
) {
  const name = String(pkg ?? '').trim();
  const started = Date.now();
  const phases: Record<string, Phase> = {};
  if (!mayLaunchPackage(name)) {
    return { ok: false, package: name, error: '这个包名不能分析（系统包、ADH 自己，或包名不合法）', phases };
  }
  if (!(await packageInstalled(name))) {
    return { ok: false, package: name, error: `未安装：${name}`, phases };
  }

  // 1) scope — without it the companion never injects, and the failure would look like "the app
  //    refused us". The write is reported, because it changes device state the operator should know.
  let scopeAdded = false;
  const scope = await readScopeFile();
  phases.scope = { ok: scope.error === null, detail: { packages: scope.packages.length, error: scope.error } };
  if (!scope.packages.includes(name)) {
    if (opts.autoScope === false) {
      return { ok: false, package: name, error: `不在注入作用域：${name}（autoScope:false）`, scope: scope.packages, phases };
    }
    const merged = mergeScope(scope.packages, { add: [name] });
    const written = await writeScopePackages(merged, { version: scope.version, mode: scope.mode });
    if (!written.ok) {
      return { ok: false, package: name, error: `加入注入作用域失败：${written.error}`, phases };
    }
    scopeAdded = true;
    phases.scope = { ok: true, detail: { added: name, packages: written.packages.length } };
  }

  // 2) a live process — reuse when it already has an agent, otherwise cold start and wait.
  let launch: unknown = null;
  const existing = onlineSessionsForPackage(name);
  let rows = existing;
  if (!existing.length && opts.launch === false && opts.forceRestart !== true) {
    phases.launch = { ok: false, error: `no running process for ${name} (launch:false)` };
    return {
      ok: false,
      code: 'TARGET_OFFLINE',
      package: name,
      error: `no running process for ${name}; pass launch:true (default) or forceRestart:true to launch it`,
      scopeAdded,
      phases,
    };
  }
  if (!existing.length || opts.forceRestart === true) {
    const since = Date.now();
    const startedApp = await coldStartPackage(name);
    launch = startedApp;
    if (!startedApp.ok) {
      phases.launch = { ok: false, error: startedApp.error || '启动失败', detail: startedApp };
      return {
        ok: false,
        code: 'LAUNCH_FAILED',
        package: name,
        error: startedApp.error || `failed to launch ${name}`,
        hint: 'verify the device is connected via devices(action="list") and the package has a launchable activity, or start it manually then call process_list',
        scopeAdded,
        phases,
      };
    }
    const waited = await waitForFreshSessions(() => onlineSessionsForPackage(name), {
      package: name,
      sinceMs: since,
      timeoutMs: opts.timeoutMs ?? 60_000,
      settleMs: opts.settleMs ?? 4_000,
    });
    phases.launch = { ok: waited.ok, detail: { mode: startedApp.mode, waitedMs: waited.waitedMs, error: waited.error } };
    if (!waited.ok) {
      return {
        ok: false,
        code: 'AGENT_CONNECT_TIMEOUT',
        package: name,
        error: waited.error || `no running injected agent for ${name} within timeout`,
        hint: 'confirm Zygisk module is active and package is in scope_list, or check process_list(package=...) for delayed startup',
        scopeAdded,
        launch,
        phases,
      };
    }
    rows = onlineSessionsForPackage(name);
  } else {
    phases.launch = { ok: true, detail: { mode: 'reuse-online', sessions: existing.length } };
  }

  const main = pickAnalysisSession(rows);
  if (!main) {
    return { ok: false, package: name, error: '目标没有在线进程', scopeAdded, launch, phases };
  }
  const sid = main.sessionId;

  // 3) triage — the "what is this app doing" answer. A failed step is listed, not hidden.
  let triageNextStep: string | undefined;
  if (opts.triage !== false) {
    try {
      const triage = await runRecipe('triage', sid, { captureMs: opts.captureMs ?? 3000 });
      const classified = classifyTriagePhase(triage, sid);
      phases.triage = classified.phase;
      triageNextStep = classified.nextStep;
    } catch (e) {
      phases.triage = { ok: false, error: (e as Error).message };
    }
  }

  // 4) optional unpack — every DEX into the artifact store.
  if (opts.unpack) {
    try {
      const u = await runUnpackBundle({ package: name, launch: false });
      phases.unpack = { ok: u.ok, detail: { bundle: u.bundle, included: (u.included ?? []).length, error: u.error } };
    } catch (e) {
      phases.unpack = { ok: false, error: (e as Error).message };
    }
  }

  // 5) optional traffic window — what the app actually sends.
  if (opts.httpCaptureMs && opts.httpCaptureMs > 0) {
    try {
      const h = await runRecipe('http_capture', sid, { ms: opts.httpCaptureMs });
      phases.http = { ok: h.ok, detail: h.summary };
    } catch (e) {
      phases.http = { ok: false, error: (e as Error).message };
    }
  }

  const allOk = Object.values(phases).every((p) => p.ok);
  const failedSummaries = Object.entries(phases)
    .filter(([, p]) => !p.ok)
    .map(([phaseName, p]) => {
      if (p.error) return `${phaseName}: ${p.error}`;
      const failedSteps = (p.detail as any)?.failedSteps;
      if (Array.isArray(failedSteps) && failedSteps.length) {
        return `${phaseName} (${failedSteps.map((s: any) => `${s.step}: ${s.error || 'failed'}`).join(', ')})`;
      }
      return `${phaseName}: failed`;
    });

  const route: any = (main as any).route;
  const resolvedDeviceId = pinnedDevice?.deviceId ?? (route?.kind === 'device-runtime' ? route.target?.deviceId : undefined);
  const resolvedConnectionId = pinnedDevice?.connectionId ?? (route?.kind === 'device-runtime' ? route.connectionId : undefined);
  const resolvedSerial = pinnedDevice?.serial ?? (route?.kind === 'device-runtime' ? route.serial : undefined);

  return {
    ok: allOk,
    ...(allOk ? {} : { error: failedSummaries.join('; ') }),
    package: name,
    ...(resolvedDeviceId ? { deviceId: resolvedDeviceId } : {}),
    ...(resolvedConnectionId ? { connectionId: resolvedConnectionId } : {}),
    ...(resolvedSerial ? { serial: resolvedSerial } : {}),
    session: sid,
    process: main.process,
    pid: main.pid,
    agentVer: main.agentVer,
    entry: main.entry,
    selfModule: main.selfModule,
    scopeAdded,
    elapsedMs: Date.now() - started,
    processes: rows.map((r) => ({ process: r.process, pid: r.pid, session: r.sessionId })),
    phases,
    ...(triageNextStep ? { nextStep: triageNextStep } : {}),
    hint: opts.triage === false
      ? 'triage was skipped (triage:false); run recipe(name="triage") or capture_controls when ready'
      : triageNextStep
        ? 'session attached cleanly; P5 default capture has 0 active families enabled — follow nextStep to arm TLS/crypto via capture_controls'
        : 'counts grow only while capture is armed; pass httpCaptureMs for a traffic window and unpack:true for all DEX',
  };
}
