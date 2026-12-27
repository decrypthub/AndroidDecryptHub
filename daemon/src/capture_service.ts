// Capture controls, Runtime data receivers and committed record projection.
import {sessions} from "./session_store.ts";
import {captureSettingsForPackage, CRYPTO_FAMILY_KEYS, packageFamilies, settings} from "./host_settings.ts";
import {captureMatchesScope, deviceRequestScope} from "./agent_scope.ts";
import {agentCmd, sendCmd} from "./runtime_commands.ts";
import {captureModules, captureTimers, recentJavaIn, captureHistory, pushCaptureBatch, publishCommittedCaptures} from "./capture_store.ts";
import {log} from "./host_environment.ts";
import {type Capture} from "./host_types.ts";
import {broadcast, broadcastLive} from "./live_events.ts";
import {captureDisplayFields, hexToPreview, classify, categoryOf, previewForCapture, nativeHookIdentity} from "./capture_model.ts";
import {richCaptureEvidence,richCaptureBytes} from "./capture_origin.ts";
import {cryptoView, javaHook} from "../../shared/crypto_view.ts";
import {RuntimeEventStore, type RuntimeEvent, runtimeSourceKey} from "./runtime_event_store.ts";
import {RuntimeEventReceiver} from "./runtime_event_receiver.ts";
import {getDevices} from "./device_host.ts";
import {forgetRuntimeController} from './runtime_gateway.ts';
import {callDeviceDataCapability} from "./device_data.ts";
import {ingestJavaHookBlobChunk} from "./java_hook_blobs.ts";
// ---- capture ops ---------------------------------------------------------
// The one-shot probe endpoints install-and-restore their OWN hooks on the same GOT slot
// the continuous capture uses. Suspend continuous capture around them (pause the drain +
// uninstall the persistent hooks) so the probe sees a clean slot, then resume.
// Remember the agent's per-hook install counters reported by capture_start/capture_stop.
// Fail-loud visibility: the persistent-hook path used to log only "capture_start <sid>", so a
// half-installed hook set (e.g. evp=0) looked identical to a healthy one.
export function recordCaptureHooks(sid: string, r: any) {
  if (!r || (r.op !== 'capture_start' && r.op !== 'capture_stop')) return;
  const s = sessions.get(sid);
  if (!s) return;
  s.captureHooks = r;
}


const CRYPTO_FAMILY_FLAGS = ['d', 'h', 's', 'a', 't', 'e'] as const;


/** The six crypto families a person can check, plus the session's existing system bit. */
function selectedFamilyFlags(families: ReturnType<typeof captureSettingsForPackage>['families'], system: boolean): string {
  const parts = CRYPTO_FAMILY_KEYS.map((key, index) => `${CRYPTO_FAMILY_FLAGS[index]}=${families[key] === false ? '0' : '1'}`);
  parts.push(`y=${system ? '1' : '0'}`);
  return parts.join(',');
}

export const TLS_ONLY_POLICY = 'd=0,h=0,s=0,a=0,t=1,e=0,y=0';

type CaptureFamilyFlagsInput = ReturnType<typeof captureSettingsForPackage>['families'];

/**
 * Pure decision for which capture_policy (key `families`, never `flags`) must be applied before
 * capture_start. Agent `capture_policy` updates g_families used by every subsequent capture_start;
 * a `tls:true` run must therefore be restored on the next normal start instead of sticking forever.
 */
export function resolveCapturePolicyArm(opts: {
  tlsOnly: boolean;
  currentPolicy?: string | null;
  savedPriorPolicy?: string | null;
  families: CaptureFamilyFlagsInput;
}): { apply: boolean; families?: string; savePrior?: string | null; clearSavedPrior?: boolean } {
  if (opts.tlsOnly) {
    const changed = opts.currentPolicy !== TLS_ONLY_POLICY;
    return {
      apply: true,
      families: TLS_ONLY_POLICY,
      // undefined = keep an already-saved prior policy from an earlier tls:true run in the same session.
      ...(changed ? { savePrior: opts.currentPolicy ?? null } : {}),
    };
  }
  if (opts.currentPolicy === TLS_ONLY_POLICY) {
    const systemBit = policySystemOn(opts.savedPriorPolicy ?? undefined);
    return {
      apply: true,
      families: selectedFamilyFlags(opts.families, systemBit),
      clearSavedPrior: true,
    };
  }
  return { apply: false };
}

const priorPolicyBeforeTls = new Map<string, string | null>();


interface CaptureSettingsScope {
  packageName?: string;
  sessionId?: string;
  held?: ReadonlySet<string>;
}


function captureSettingsTargets({ packageName, sessionId }: CaptureSettingsScope) {
  return [...sessions.values()].filter(session => session.online && captureMatchesScope(session) && (
    sessionId !== undefined ? session.sessionId === sessionId :
      packageName !== undefined ? session.package === packageName : !packageFamilies(session.package)
  ));
}


/**
 * Push the checked crypto families to online agents and, when capture is on, install that set.
 * Sessions in `held` keep the policy already applied by an open Hook plan.
 * An enable-only settings patch does not call this: checking an algorithm is the human action.
 */
export async function applySelectedFamilies(scope: CaptureSettingsScope & { stopIfDisabled?: boolean } = {}): Promise<{
  ok: boolean; targets: { session: string; ok: boolean; armed?: boolean; skipped?: string; error?: string }[]; error?: string;
}> {
  const out: { session: string; ok: boolean; armed?: boolean; skipped?: string; error?: string }[] = [];
  for (const s of captureSettingsTargets(scope)) {
    if (scope.held?.has(s.sessionId)) {
      out.push({ session: s.sessionId, ok: true, armed: false, skipped: 'hook-plan' });
      continue;
    }
    const capture = captureSettingsForPackage(s.package);
    const arm = capture.enabled && CRYPTO_FAMILY_KEYS.some(key => capture.families[key]);
    const flags = selectedFamilyFlags(capture.families, policySystemOn(s.policy));
    try {
      if (!arm && scope.stopIfDisabled) {
        const stopped = await setCapture(s.sessionId, false);
        if (!stopped.ok) {
          out.push({ session: s.sessionId, ok: false, error: stopped.reply?.error || 'capture stop failed' });
          continue;
        }
      }
      const policy = await agentCmd(s.sessionId, 'capture_policy', { families: flags });
      if (policy?.ok !== true) {
        out.push({ session: s.sessionId, ok: false, armed: false, error: String(policy?.error || 'agent refused family policy') });
        continue;
      }
      s.policy = flags;
      if (!arm) {
        out.push({ session: s.sessionId, ok: true, armed: false });
        continue;
      }
      const armed = await setCapture(s.sessionId, true);
      if (armed.captureSuppressed || armed.captureProtected) {
        out.push({ session: s.sessionId, ok: true, armed: false, skipped: armed.error });
        continue;
      }
      out.push({ session: s.sessionId, ok: armed.ok, armed: armed.ok, ...(!armed.ok ? { error: armed.error || 'capture operation failed' } : {}) });
    } catch (error) {
      out.push({ session: s.sessionId, ok: false, armed: false, error: (error as Error).message });
    }
  }
  return { ok: out.every((row) => row.ok), targets: out };
}


// Apply the legacy capture.enabled toggle to sessions using the Host defaults.
// enabled=false → force-stop hooks on sessions that are not in `held`. enabled=true → resume draining only.
export async function applyCaptureEnabled(held: ReadonlySet<string> = new Set()): Promise<{
  ok: boolean; targets: { session: string; ok: boolean; skipped?: string; error?: string }[]; error?: string;
}> {
  const on = settings.capture.enabled;
  const targets = await Promise.all(captureSettingsTargets({}).map(async s => {
    if (held.has(s.sessionId)) return { session: s.sessionId, ok: true, skipped: 'hook-plan' };
    if (on) { startCaptureLoop(s.sessionId);return {session:s.sessionId,ok:true,skipped:'drain-only; explicit hook plan required'}; }
    try {
      const result = await setCapture(s.sessionId, on);
      return { session: s.sessionId, ok: result.ok, ...(!result.ok ? { error: String((result as any).error || (result as any).reply?.error || 'capture operation failed') } : {}) };
    } catch (error) { return { session: s.sessionId, ok: false, error: (error as Error).message }; }
  }));
  return { ok: targets.every(t => t.ok), targets };
}


// ---- capture_start / capture_stop (the tools' one implementation) --------------------------
// The agent answers capture_start with ok:true unconditionally and 20+ per-symbol install
// counters: `ok:true` therefore says "the command ran", never "the hooks are live". The
// daemon derives the verdict here, once, so the MCP tool, any future REST route and the
// settings toggle cannot disagree about what "on" means.
const CRYPTO_COUNTERS = ['evp', 'cipherInit', 'cipherCtxFree', 'digest', 'hmac', 'digestSign', 'sslWrite', 'sslRead'];

const NESTED_COUNTERS: [string, string[]][] = [
  ['pkey', ['sign', 'verify', 'encrypt', 'decrypt']],
  ['aead', ['seal', 'open']],
  ['digestSignVerify', ['signInit', 'verifyInit', 'signFinal', 'verifyUpdate', 'verifyFinal']],
  ['file', ['open', 'openat', 'read', 'write', 'syscall', 'readChk', 'writeChk']],
  ['sys', ['ptrace', 'access', 'faccessat', 'prop', 'propread']],
];


/** Flatten an install reply into {name: count} for exactly the symbol sets that were requested. */
const TLS_COUNTERS = new Set(['sslWrite', 'sslRead']);

export function captureInstallCounters(reply: any, opts: { tlsOnly?: boolean } = {}): { name: string; value: number }[] {
  const out: { name: string; value: number }[] = [];
  if (!reply || typeof reply !== 'object') return out;
  // Groups the per-package hook policy turned off. The agent reports them as -1, which would
  // otherwise read as "asked for but missing" — they were never asked for.
  const skipped = new Set(
    String(reply.skipped ?? '').split(',').map((s: string) => s.trim()).filter(Boolean),
  );
  const tlsOnly = opts.tlsOnly === true;
  const nativeCryptoRetired = skipped.has('nativeCryptoRetired');
  const wanted = (name: string) => !skipped.has(name);
  for (const k of CRYPTO_COUNTERS) {
    if (!(k in reply) || !wanted(k)) continue;
    if ((tlsOnly || nativeCryptoRetired) && !TLS_COUNTERS.has(k)) continue;
    out.push({ name: k, value: Number(reply[k]) || 0 });
  }
  for (const [group, keys] of NESTED_COUNTERS) {
    if (tlsOnly) continue;
    if (nativeCryptoRetired && (group === 'pkey' || group === 'aead' || group === 'digestSignVerify')) continue;
    // The file/sys hook sets are only installed when a module was named for them; when the
    // module is empty the agent does not touch those slots at all and its zeros mean nothing.
    if (group === 'file' && !String(reply.fileModule ?? '')) continue;
    if (group === 'sys' && !String(reply.sysModule ?? '')) continue;
    if (!wanted(group)) continue;
    const g = reply[group];
    if (!g || typeof g !== 'object') continue;
    for (const k of keys) {
      if (!(k in g)) continue;
      const value = Number(g[k]);
      if (!Number.isFinite(value)) continue;
      // System hooks use -1 when libc does not export the symbol (nothing to install).
      // Other groups keep a negative in the list: it is "asked for, not installed".
      if (value < 0 && group === 'sys') continue;
      out.push({ name: `${group}.${k}`, value });
    }
  }
  return out;
}


/**
 * Derive the arm verdict per hook family. File/system modules are always explicit target
 * choices: a symbol that module simply does not import is partial coverage, not proof that
 * the crypto scan failed. It is still a failure when a requested category installs nothing
 * at all, because then the caller's module choice is useless.
 */
export function captureInstallVerdict(reply: any, opts: { tlsOnly?: boolean } = {}): {
  ok: boolean; installed: number; attempted: number; notInstalled: string[]; partial: boolean; complete: boolean;
} {
  const counters = captureInstallCounters(reply, opts);
  const notInstalled = counters.filter((c) => c.value <= 0).map((c) => c.name);
  const installed = counters.length - notInstalled.length;
  const cryptoCounters = counters.filter((c) => !c.name.startsWith('file.') && !c.name.startsWith('sys.'));
  const fileCounters = counters.filter((c) => c.name.startsWith('file.'));
  const sysCounters = counters.filter((c) => c.name.startsWith('sys.'));
  const noneLive = (rows: { value: number }[]) => rows.length > 0 && rows.every((c) => c.value <= 0);
  const scannedAllCrypto = !String(reply?.cryptoModule ?? '');
  const cryptoMissing = cryptoCounters.some((c) => c.value <= 0);
  const failed =
    noneLive(cryptoCounters) ||
    (scannedAllCrypto && cryptoMissing) ||
    noneLive(fileCounters) ||
    noneLive(sysCounters);
  const ok = installed > 0 && !failed;
  return {
    ok,
    installed,
    attempted: counters.length,
    notInstalled,
    partial: notInstalled.length > 0,
    complete: ok && notInstalled.length === 0,
  };
}


export interface CaptureToggle {
  ok: boolean; on: boolean; session: string;
  installed: number; attempted: number; notInstalled: string[]; partial: boolean;
  /** true when the result can be trusted as complete (nothing dropped, nothing unknown). */
  complete: boolean;
  tlsResolvedFromProvider?: boolean;
  tlsNote?: string;
  /** capture_start re-arms from a clean slate (drain → stop → start) so the per-symbol counters
   *  are authoritative; drainedBeforeRearm is what that drain pulled out of the ring first. */
  rearmed?: boolean; drainedBeforeRearm?: number;
  /** off: how many records the drain pulled out of the agent ring before the stop (0 when the
   *  session has no drain loop - then the stop throws away whatever was still in the ring). */
  drained?: number; drainedOk?: boolean; dropped?: number;
  drainLoop?: 'armed' | 'started' | 'none';
  /** Set when arm was refused because one-click unpack is in progress or just finished. */
  captureSuppressed?: boolean; captureProtected?: boolean; code?: string; error?: string; hint?: string;
  reply: any;
}


/**
 * Install or remove the persistent hook set for one session.
 * `on`: install, then report installed/attempted/notInstalled and a real verdict - with
 * cryptoModule left empty (scan every file-backed module) a crypto symbol that installed
 * nowhere is a failure. Missing file/system symbols in their explicitly named modules are
 * partial coverage; requesting one of those categories in a module that installs none is failed.
 * `off`: drain the ring FIRST (capture_stop resets it - stopping without draining destroys
 * whatever the target produced since the last tick), then stop.
 */
export async function setCapture(
  sid: string,
  on: boolean,
  modules?: { cryptoModule?: string; fileModule?: string; sysModule?: string; force?: boolean; tls?: boolean },
): Promise<CaptureToggle> {
  const mods = { ...captureModules() };
  // Omitted keys use the legacy template. An explicit empty string is an intentional
  // all-module scan (crypto) or disabled module family (file/system), as in plan JSON.
  for (const k of ['cryptoModule', 'fileModule', 'sysModule'] as const) {
    const v = modules?.[k];
    if (typeof v === 'string') mods[k] = v;
  }
  if (on && modules?.tls === true) {
    if (typeof modules.fileModule !== 'string') mods.fileModule = '';
    if (typeof modules.sysModule !== 'string') mods.sysModule = '';
  }
  if (on) {
    const pkg = sessions.get(sid)?.package ?? '';
    const blocked = modules?.force === true ? null : captureArmBlockedReason(pkg);
    if (blocked) {
      return {
        ok: false, on: false, session: sid,
        installed: 0, attempted: 0, notInstalled: [], partial: false,
        complete: false, drainLoop: captureTimers.has(sid) ? 'armed' : 'none',
        captureSuppressed: true, captureProtected: isCaptureArmProtected(pkg),
        error: blocked, reply: { ok: false, error: blocked },
      } as CaptureToggle;
    }
    if (modules?.force === true && pkg) clearCaptureArmProtect(pkg);
    const verdict = await armCaptureHooks(sid, mods, typeof modules?.sysModule === 'string', modules?.tls === true);
    // Start the drain loop without a second arm (hello path arms itself after a short delay).
    startCaptureLoop(sid);
    return verdict;
  }
  const drained = await drainSession(sid);
  const reply = await sendCmd(sid, 'capture_stop', {}, 8_000);
  recordCaptureHooks(sid, reply);
  // Disarm the periodic drain as part of stopping. Leaving it armed made the loop issue
  // capture_drain every 1.5 s against an already-stopped capture, which showed up in the field as
  // endless `[capture] … DROPPING — ring full` lines after the hooks were restored (observed on
  // com.chaoxing.mobile, 2026-11-13). The drainer itself stays registered so an explicit
  // drainSession() still works; only the timer that nobody asked to keep polling is cancelled.
  const timer = captureTimers.get(sid);
  if (timer) {
    clearInterval(timer);
    captureTimers.delete(sid);
  }
  // Also pause the runtime event receiver after capture_stop so it does not keep
  // polling an idle/stopped session (re-armed automatically on the next capture_start/apply).
  runtimeReceivers.get(sid)?.pause();
  const drainedCount = Number(drained.response?.count ?? 0) || 0;
  const dropped = Number(drained.response?.dropped ?? 0) || 0;
  const warning = !drained.ok
    ? `capture hooks stopped, but pre-stop event drain failed (${drained.error ?? 'unknown error'}); buffered events before stop may be incomplete`
    : undefined;
  return {
    ok: !!reply?.ok, on: false, session: sid,
    installed: 0, attempted: 0, notInstalled: [], partial: false,
    complete: drained.ok && dropped === 0,
    drained: drainedCount, drainedOk: drained.ok, dropped,
    ...(warning ? { warning, drainError: drained.error } : {}),
    drainLoop: captureTimers.has(sid) ? 'armed' : 'none',
    reply: { ...reply, drainError: drained.error },
  };
}


/** Manager Hook policy `y=1` enables system detection. Absent / default → off. */
export function policySystemOn(policy: string | undefined | null): boolean {
  if (!policy || policy === 'default') return false;
  const m = /(?:^|,)y=([01])(?:$|,)/.exec(policy);
  return !!m && m[1] === '1';
}


/**
 * Resolve sysModule for one arm: policy off → empty; policy on + empty config → detect_modules;
 * policy on + configured → keep configured. Dynamic-import detect to avoid a load-time cycle.
 */
export async function resolveSysModuleForArm(
  sid: string,
  configured: string,
): Promise<string> {
  const s = sessions.get(sid);
  if (!policySystemOn(s?.policy)) return '';
  const named = (configured ?? '').trim();
  if (named) return named;
  const pkg = s?.package ?? '';
  if (!pkg || pkg === '?') return '';
  try {
    const { planDetectModules } = await import('./detect.ts');
    const plan = await planDetectModules(sid, pkg);
    return String(plan.sysModule ?? '').trim();
  } catch (e) {
    log(`[capture] detect_modules for ${sid} failed:`, (e as Error).message);
    return '';
  }
}


/**
 * Drain → stop → start so GOT install counters are honest. Does not start the drain loop
 * (callers that need streaming must already have called startCaptureLoop / setCapture).
 */
async function inspectTlsExports(sid: string, moduleSelector: string): Promise<{ module: string; hasSslRead: boolean; hasSslWrite: boolean; symbolSource: string; symbolsInModule: number } | null> {
  try {
    const { moduleSymbols } = await import('./module_symbols.ts');
    const sym = await moduleSymbols(sid, { module: moduleSelector, contains: 'SSL_', limit: 500 });
    const names = new Set(sym.symbols.map((s) => s.name));
    return {
      module: sym.module,
      hasSslRead: names.has('SSL_read'),
      hasSslWrite: names.has('SSL_write'),
      symbolSource: sym.symbolSource,
      symbolsInModule: sym.symbolsInModule,
    };
  } catch {
    return null;
  }
}

async function armCaptureHooks(sid: string, mods: { cryptoModule: string; fileModule: string; sysModule: string }, exactSystemModule=false, tlsOnly=false): Promise<CaptureToggle> {
  // RE-ARM FROM A CLEAN SLATE. adh_got_replace matches a GOT slot by VALUE, so an install that
  // runs while our own wrapper already sits in the slot reports 0 for it - indistinguishable
  // from "this symbol is not imported". Measured on the sandbox: a repeat capture_start said
  // 14/27, a stop-then-start said 23/27, and the 4 remaining zeros are genuinely absent from
  // libjavacore.so. So the verdict is only worth printing if the install started from the
  // original pointers: drain (never lose what the ring holds), stop, then install.
  if (tlsOnly && mods.cryptoModule) {
    const tlsCheck = await inspectTlsExports(sid, mods.cryptoModule);
    if (tlsCheck && !tlsCheck.hasSslRead && !tlsCheck.hasSslWrite) {
      const msg = `SSL_write/SSL_read not exported in ${tlsCheck.module} (likely statically linked or stripped; symbolSource=${tlsCheck.symbolSource}, symbolsInModule=${tlsCheck.symbolsInModule})`;
      return {
        ok: false, on: false, session: sid,
        installed: 0, attempted: 2, notInstalled: ['SSL_write', 'SSL_read'],
        partial: false, complete: false,
        drainLoop: captureTimers.has(sid) ? 'armed' : 'none',
        rearmed: false, drainedBeforeRearm: 0,
        code: 'NO_HOOKS_INSTALLED',
        error: msg,
        hint: 'Target module does not export SSL_write/SSL_read in .dynsym (likely statically linked BoringSSL or stripped). Use native_analyze / native_xref / memory_search to locate static TLS functions, or hook the Java layer via java_hook; for managed capture configuration use capture_controls(action="discover" -> "apply").',
        reply: { ok: false, error: msg, symbolSource: tlsCheck.symbolSource, symbolsInModule: tlsCheck.symbolsInModule },
      };
    }
  }
  const drained = await drainSession(sid);
  try { await sendCmd(sid, 'capture_stop', {}, 8_000); } catch { /* not armed: nothing to restore */ }
  const s = sessions.get(sid);
  const policyPlan = resolveCapturePolicyArm({
    tlsOnly,
    currentPolicy: s?.policy,
    savedPriorPolicy: priorPolicyBeforeTls.get(sid),
    families: captureSettingsForPackage(s?.package ?? '').families,
  });
  if (policyPlan.apply && policyPlan.families) {
    const policyReply = await sendCmd(sid, 'capture_policy', { families: policyPlan.families }, 8_000);
    if (policyReply?.ok !== true) {
      const msg = String(policyReply?.error || (tlsOnly ? 'agent refused TLS-only capture_policy' : 'agent refused capture_policy restore after tls:true'));
      return {
        ok: false, on: false, session: sid,
        installed: 0, attempted: 2, notInstalled: tlsOnly ? ['sslWrite', 'sslRead'] : [],
        partial: false, complete: false,
        drainLoop: captureTimers.has(sid) ? 'armed' : 'none',
        rearmed: false, drainedBeforeRearm: Number(drained.response?.count ?? 0) || 0,
        code: typeof policyReply?.code === 'string' ? policyReply.code : 'CAPTURE_POLICY_REJECTED',
        error: msg,
        hint: 'Check capture_controls(action="get", session=...) or recover residual ownership via capture_controls(action="recover", disposition="cleanup").',
        reply: policyReply,
      };
    }
    if (policyPlan.savePrior !== undefined) priorPolicyBeforeTls.set(sid, policyPlan.savePrior);
    if (policyPlan.clearSavedPrior) priorPolicyBeforeTls.delete(sid);
    if (s) s.policy = policyPlan.families;
  }
  const sysModule = exactSystemModule ? (policySystemOn(sessions.get(sid)?.policy)?mods.sysModule:'') : await resolveSysModuleForArm(sid, mods.sysModule);
  const armedMods = { ...mods, sysModule };
  const reply = await sendCmd(sid, 'capture_start', armedMods, 15_000);
  recordCaptureHooks(sid, reply);
  const verdict = captureInstallVerdict(reply, { tlsOnly });
  let code: string | undefined;
  let error: string | undefined;
  let hint: string | undefined;
  if (!verdict.ok) {
    if (reply?.ok === false && reply?.error) {
      const rawErr = String(reply.error);
      code = typeof reply.code === 'string' ? reply.code : (rawErr === 'RESOURCE_OWNERSHIP' ? 'RESOURCE_OWNERSHIP' : 'CAPTURE_START_REJECTED');
      error = code === 'RESOURCE_OWNERSHIP' && rawErr === 'RESOURCE_OWNERSHIP'
        ? 'RESOURCE_OWNERSHIP: capture registry is still owned by an unrevoked/retained previous controller epoch; run capture_controls(action="recover", disposition="cleanup") or cold-restart the target app'
        : rawErr;
      if (code === 'RESOURCE_OWNERSHIP') {
        hint = 'Run capture_controls(action="recover", session=..., disposition="cleanup") (or `adh control recover --session <sid> --disposition cleanup`) to release prior-epoch resources, or cold-restart the target app.';
      }
    } else if (verdict.installed === 0) {
      code = 'NO_HOOKS_INSTALLED';
      const missing = verdict.notInstalled.slice(0, 8).join(', ');
      let tlsNote = '';
      if (mods.cryptoModule) {
        const tlsCheck = await inspectTlsExports(sid, mods.cryptoModule);
        if (tlsCheck && !tlsCheck.hasSslRead && !tlsCheck.hasSslWrite) {
          tlsNote = `; SSL_write/SSL_read not exported in ${tlsCheck.module} (likely statically linked or stripped)`;
        }
      }
      error = (verdict.attempted > 0
        ? `0/${verdict.attempted} capture hooks installed (${missing || 'none matched'})`
        : '0 capture hooks installed (no requested hook families were active or matched loaded modules)') + tlsNote;
      hint = 'On device-runtime, prefer capture_controls(action="discover" -> "apply") for managed capture configuration. Target may also use a private/statically-linked TLS stack or have no matching symbols in the selected module; inspect loaded modules via maps_query / native_symbols or hook the Java layer via java_hook.';
    } else {
      code = 'PARTIAL_HOOK_INSTALL';
      const missing = verdict.notInstalled.slice(0, 8).join(', ');
      error = `only ${verdict.installed}/${verdict.attempted} capture hooks installed; missing: ${missing}`;
      hint = 'Specify an explicit cryptoModule/fileModule/sysModule or inspect active methods via capture_controls(action="get").';
    }
  }
  const tlsResolvedFromProvider = reply?.tlsResolvedFromProvider === true;
  const tlsNote = tlsResolvedFromProvider
    ? `${mods.cryptoModule} exports SSL_write/SSL_read; hooked caller importer GOT slots instead of provider self-slots`
    : undefined;
  return {
    ok: verdict.ok, on: verdict.ok, session: sid,
    installed: verdict.installed, attempted: verdict.attempted, notInstalled: verdict.notInstalled,
    partial: verdict.partial,
    complete: verdict.complete,
    drainLoop: captureTimers.has(sid) ? 'armed' : 'started',
    rearmed: true, drainedBeforeRearm: Number(drained.response?.count ?? 0) || 0,
    ...(tlsResolvedFromProvider ? { tlsResolvedFromProvider: true, tlsNote } : {}),
    ...(code ? { code } : {}),
    ...(error ? { error } : {}),
    ...(hint ? { hint } : {}),
    reply,
  };
}


// Connect only starts draining. Installation/dumps require explicit Host operations.
// Seed from durable captures so ids stay unique across daemon restarts.
let capSeq = 0;


// One registered poller owns each current Runtime journal cursor; callers never POP or consume it.
const captureDrainers = new Map<string, () => Promise<any>>();


export const pauseCaptureDrains=(sid:string)=>{runtimeReceivers.get(sid)?.pause();};

export const resumeCaptureDrains=(sid:string)=>{runtimeReceivers.get(sid)?.resume();};

export function clearCaptureEchoMemo(sid:string){for(const key of recentJavaIn.keys())if(key.startsWith(sid+':'))recentJavaIn.delete(key);}


/** Await the current registered journal poller; a paused receiver starts no new reads. */
export interface DrainOutcome { ok: boolean; response?: any; error?: string }

export async function drainSession(sid: string): Promise<DrainOutcome> {
  const run = captureDrainers.get(sid);
  if (!run) return { ok: false, error: 'no capture loop registered for this session' };
  try { return { ok: true, response: await run() }; }
  catch (e) { return { ok: false, error: (e as Error).message }; }
}


export function forgetCaptureSession(sid: string) { captureDrainers.delete(sid);priorPolicyBeforeTls.delete(sid);runtimeReceivers.get(sid)?.close();runtimeReceivers.delete(sid); }



/** Packages for which hello-time capture_start / autoDumpDex must not run (one-click unpack).
 *  SecNeo targets (e.g. 学习通) suicide when GOT crypto hooks land on a fresh process —
 *  measured 2026-10-20: HELLO → capture_stop/start → CLOSE within ~1.5s, before dump. */
const unpackSuppressArm = new Set<string>();

/** After unpack finishes, keep blocking *manual / settings* re-arm on the same live process
 *  until the package hellos again (user restarted the app). Global toggle must not silently
 *  re-arm a just-unpacked SecNeo target. */
const unpackProtectArm = new Set<string>();

const armScopeKey=(pkg:string)=>(deviceRequestScope()?.serial??deviceRequestScope()?.deviceId??'legacy-unverified')+'\n'+pkg;

export function suppressCaptureArmForUnpack(pkg: string) {
  if (pkg && pkg !== '?') unpackSuppressArm.add(armScopeKey(pkg));
}

export function resumeCaptureArmAfterUnpack(pkg: string) {
  if (pkg) unpackSuppressArm.delete(armScopeKey(pkg));
}

export function isCaptureArmSuppressed(pkg: string) {
  return !!pkg && unpackSuppressArm.has(armScopeKey(pkg));
}

export function protectCaptureArmAfterUnpack(pkg: string) {
  if (pkg && pkg !== '?') unpackProtectArm.add(armScopeKey(pkg));
}

/** Call on agent.hello so a fresh process can auto-arm again. */
export function clearCaptureArmProtect(pkg: string) {
  if (pkg) unpackProtectArm.delete(armScopeKey(pkg));
}

export function isCaptureArmProtected(pkg: string) {
  return !!pkg && unpackProtectArm.has(armScopeKey(pkg));
}

export function listCaptureArmProtected(): string[] {
  const prefix=(deviceRequestScope()?.serial??deviceRequestScope()?.deviceId??'legacy-unverified')+'\n';return [...unpackProtectArm].filter(k=>k.startsWith(prefix)).map(k=>k.slice(prefix.length));
}

const CAPTURE_ARM_BLOCKED = '本包脱壳后未装钩，请先重启 App（或 force:true）';

function captureArmBlockedReason(pkg: string): string | null {
  if (isCaptureArmSuppressed(pkg)) return '本包正在脱壳，暂不装钩';
  if (isCaptureArmProtected(pkg)) return CAPTURE_ARM_BLOCKED;
  return null;
}


// Shared ingest for command-driven capture_drain replies and agent-pushed captureBatch frames.
// Bookkeeping happens before store processing for the same reason as the old drain path: the
// records have already left the agent's ring, so a local processing failure must not erase the
// fact that the agent delivered them.
export function projectCaptureRecords(sid: string, r: any, now: number,projectOnly=false,nextCaptureId=()=>{capSeq=Math.max(capSeq,captureHistory.highWater);return ++capSeq;}):Capture[] {
  const pkg = sessions.get(sid)?.package ?? '';
  const announce = (entry: Capture) => {
    const outl = entry.outl ?? (entry.outHex ? entry.outHex.length / 2 : 0);
    broadcast('capture.new', {displayId: entry.displayId,captureGeneration:entry.captureGeneration,
      id: entry.id, sessionId: sid, package: pkg, source: entry.source, category: entry.category,
      algo: entry.algo, op: entry.op, func: entry.func, preview: entry.preview, inl: entry.inl, outl,
      ...(entry.path ? { path: entry.path } : {}),
      hasKey: !!entry.keyHex, tid: entry.tid, ts: entry.ts,
      ...captureDisplayFields(entry),
      ...richCaptureEvidence(entry as unknown as Record<string,unknown>),
      ...(entry.category === 'crypto' ? { view: cryptoView(entry) } : {}),
    });
  };
  const drainedEntries: Capture[] = [];
  for (const c of (r.jcaptures ?? [])) {
    if (!projectOnly&&c.in) recentJavaIn.set(`${sid}:${c.in}`, now);
    const hasBody = Number(c.inl) > 0 || Number(c.outl) > 0 || (typeof c.out === 'string' && c.out.length > 0);
    const entry: Capture = {
      id: nextCaptureId(), sessionId: sid, package: pkg, source: 'java', func: javaHook(String(c.op || ''), hasBody), algo: c.algo, op: c.op,
      category: 'crypto',
      ...richCaptureEvidence(c), ...richCaptureBytes(c),
      inl: c.inl, tid: c.tid, tsNs: c.tsNs, ts: now,
      hex: c.in, preview: hexToPreview(c.in),
      keyHex: c.key || '', ivHex: c.iv || '', outHex: c.out || '',
    };
    drainedEntries.push(entry);
  }
  for (const [k, t] of recentJavaIn) if (now - t > 2000) recentJavaIn.delete(k);
  for (const c of (r.captures ?? [])) {
    if (c.func === 'JAVA_HOOK_BLOB') {
      ingestJavaHookBlobChunk(sid, pkg, String(c.path ?? ''), String(c.hex ?? ''));
      continue;
    }
    if (!projectOnly&&c.hex && recentJavaIn.has(`${sid}:${c.hex}`)) continue;
    const { algo, op } = classify(c.func);
    const category = categoryOf(c.func);
    const filePath = typeof c.path === 'string' && c.path ? c.path : '';
    if (category === 'file' && filePath.startsWith('socket:')) continue;
    const entry: Capture = {
      id: nextCaptureId(), sessionId: sid, package: pkg, source: 'native', func: c.func, algo, op,
      category,
      inl: c.inl, tid: c.tid, tsNs: c.tsNs, ts: now,
      hex: c.hex, preview: filePath && category === 'file' ? filePath : previewForCapture(c.func, c.hex),
      ...(filePath ? { path: filePath } : {}),
      ...(c.key ? { keyHex: c.key } : {}), ...(c.iv ? { ivHex: c.iv } : {}),
      ...(c.conn ? { conn: String(c.conn) } : {}),
      ...nativeHookIdentity(c.func, c.hex ?? ''),
    };
    drainedEntries.push(entry);
  }
  if(projectOnly)return drainedEntries;
  for (const entry of pushCaptureBatch(drainedEntries)) announce(entry);
  return drainedEntries;
}


let runtimeEventStore:RuntimeEventStore|undefined;

const runtimeReceivers=new Map<string,RuntimeEventReceiver<Capture>>();

export function stopRuntimeDataReceivers(){for(const receiver of runtimeReceivers.values())receiver.close();}

/** Trigger one bounded synchronous bulk-event poll on the active RuntimeEventReceiver(s) so
 * callers (e.g. live_captures(flush=true)) observe newly produced events without blind sleeps. */
export async function flushRuntimeCaptures(sid?: string): Promise<{ flushed: boolean; polled: number; errors?: string[] }> {
  const targets = sid
    ? (runtimeReceivers.has(sid) ? [[sid, runtimeReceivers.get(sid)!] as const] : [])
    : [...runtimeReceivers.entries()];
  if (!targets.length) return { flushed: false, polled: 0 };
  const errors: string[] = [];
  await Promise.all(targets.map(async ([sessionId, receiver]) => {
    try { await receiver.poll(); }
    catch (error) { errors.push(`${sessionId}: ${(error as Error).message}`); }
  }));
  return { flushed: true, polled: targets.length, ...(errors.length ? { errors } : {}) };
}

function runtimeProject(sid:string,event:RuntimeEvent,nextId:()=>number):Capture[]{
  const s=sessions.get(sid),route=s?.route;if(!s||route?.kind!=='device-runtime')throw new Error('Runtime capture session changed');
  const frame=event.kind==='java'?{jcaptures:[event.payload]}:{captures:[event.payload]};
  return projectCaptureRecords(sid,frame,Date.now(),true,nextId).map(c=>({...c,deviceBinding:s.deviceBinding,runtimeSource:runtimeSourceKey(route.target),runtimeSeq:event.seq,agentInstanceId:route.target.agentInstanceId}));
}

export function startRuntimeCaptureLoop(sid:string):RuntimeEventReceiver<Capture>{
  const existing=runtimeReceivers.get(sid);if(existing){existing.resume();return existing;}
  const session=sessions.get(sid),route=session?.route;
  if(!session||route?.kind!=='device-runtime')throw new Error('Authenticated Device runtime session required');
  const base=getDevices().connectionFor({deviceId:route.target.deviceId,connectionId:route.connectionId});
  runtimeEventStore??=new RuntimeEventStore(captureHistory);
  const receiver=new RuntimeEventReceiver<Capture>({target:route.target,store:runtimeEventStore,
      onClose:()=>{base.rpc.stream.off('close',onBaseClose);if(receiver.health.code==='TARGET_CHANGED'||receiver.health.code==='TARGET_NOT_FOUND'){const wasOnline=session.online;session.online=false;forgetRuntimeController(sid);if(wasOnline)broadcast('agent.close',{sessionId:sid,package:session.package,pid:session.pid,reason:receiver.health.code});}if(runtimeReceivers.get(sid)===receiver){runtimeReceivers.delete(sid);captureDrainers.delete(sid);}},
    read:afterSeq=>{
      const cur=sessions.get(sid)?.route;
      const liveBase=cur?.kind==='device-runtime'?getDevices().connectionFor({deviceId:cur.target.deviceId,connectionId:cur.connectionId}):base;
      return callDeviceDataCapability('agent.bulk.events',{target:route.target,afterSeq,limit:8},liveBase,15000);
    },
    project:(event,nextId)=>runtimeProject(sid,event,nextId),
    publish:(rows,page)=>{
      publishCommittedCaptures(rows);
      for(const c of rows)broadcastLive('capture.new',{...c,hex:undefined,keyHex:undefined,ivHex:undefined,outHex:undefined,aadHex:undefined,...captureDisplayFields(c),...richCaptureEvidence({...c}),...(c.category==='crypto'?{view:cryptoView(c)}:{})});
      if(page.gaps.length)broadcastLive('capture.gap',{sessionId:sid,package:session.package,deviceBinding:session.deviceBinding,gaps:page.gaps,committedCursor:receiver.health.cursor,complete:false});
    }});
  runtimeReceivers.set(sid,receiver);session.dataHealth=receiver.health;captureDrainers.set(sid,()=>receiver.poll());
    const onBaseClose=()=>{session.online=false;forgetRuntimeController(sid);forgetCaptureSession(sid);};
    base.rpc.stream.once('close',onBaseClose);receiver.start();return receiver;
}


// The retained journal has one receiver per authenticated source. There is no POP drainer.
export function startCaptureLoop(sid:string){startRuntimeCaptureLoop(sid);}
