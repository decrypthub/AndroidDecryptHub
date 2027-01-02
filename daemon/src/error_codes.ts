// error_codes.ts — machine-readable failure classes for every MCP tool.
//
// Why: before this, every failure was `{ ok:false, error:"<prose>" }`. A client could not tell
// "you passed a bad argument" (retry differently) from "the session is gone" (restart the target)
// from "the capture ring dropped events" (do NOT conclude anything). That distinction is the
// difference between one retry and a wasted analysis round, and the field reports from real targets
// name exactly this as a top pain.
//
// The classifier is pattern-based on purpose: the daemon already produces honest prose, and this
// module adds a stable enum on top without pretending to be a typed error hierarchy. A client that
// gets UNKNOWN still has the message; a client that gets a code can branch.

import { staleDeviceStateHint, unknownExecutionHint } from './recovery_guide.ts';

export type ErrorCode =
  | 'BAD_ARG'
  | 'NO_SESSION'
  | 'SESSION_OFFLINE'
  | 'AGENT_TIMEOUT'
  | 'UNSUPPORTED_OP'
  | 'TARGET_CRASHED'
  | 'CAPTURE_LOSS'
  | 'NO_HOOKS_INSTALLED'
  | 'UNKNOWN_EXECUTION'
  | 'CONTROLLER_EXPIRED'
  | 'CONTROLLER_BUSY'
  | 'INFLIGHT_UNRESOLVED'
  | 'RESOURCE_OWNERSHIP'
  | 'TARGET_NOT_FOUND'
  | 'CLASS_NOT_FOUND'
  | 'METHOD_NOT_FOUND'
  | 'AMBIGUOUS_METHOD'
  | 'ABSTRACT_METHOD'
  | 'HELPER_MISSING'
  | 'DEVICE_UNAVAILABLE'
  | 'UNKNOWN';

interface Rule { code: ErrorCode; re: RegExp }

// Order matters: the first match wins. Loss/incompleteness is checked first because those messages
// often also contain a timeout or a bad-arg word, and misrouting them to BAD_ARG is exactly the
// failure mode this module exists to prevent. BAD_ARG is last so it cannot shadow the others.
const RULES: Rule[] = [
  { code: 'CAPTURE_LOSS', re: /dropped|evicted|complete:\s*false|ring .*full|storeLoss|incomplete/i },
  { code: 'CLASS_NOT_FOUND', re: /target class not (?:found|initialized)|ClassNotFoundException/i },
  { code: 'METHOD_NOT_FOUND', re: /target (?:method|constructor) not found/i },
  { code: 'AMBIGUOUS_METHOD', re: /ambiguous target|multiple overloads/i },
  { code: 'ABSTRACT_METHOD', re: /ABSTRACT_METHOD|cannot hook abstract or interface method/i },
  { code: 'NO_HOOKS_INSTALLED', re: /0\/\d+ capture hooks installed|0 capture hooks installed|no hooks installed/i },
  { code: 'UNKNOWN_EXECUTION', re: /UNKNOWN_EXECUTION|controller has unconfirmed effects|unconfirmed controller effects|device has unresolved side effects|resource has unresolved side effects/i },
  { code: 'CONTROLLER_EXPIRED', re: /CONTROLLER_EXPIRED|controller lease expired|expired controller/i },
  { code: 'CONTROLLER_BUSY', re: /CONTROLLER_BUSY|runtime controller (?:is busy|cannot be claimed)/i },
  { code: 'INFLIGHT_UNRESOLVED', re: /INFLIGHT_UNRESOLVED/i },
  { code: 'RESOURCE_OWNERSHIP', re: /RESOURCE_OWNERSHIP|Java method already owned|Java bridge belongs to unrevoked old controller/i },
  { code: 'TARGET_NOT_FOUND', re: /TARGET_NOT_FOUND|Agent process exited before dispatch/i },
  { code: 'HELPER_MISSING', re: /build_root_watch|helper|not built|prepare failed|missing helper/i },
  { code: 'UNSUPPORTED_OP', re: /unsupported|unknown (op|operation)|not available|old agent|does not support|not implemented|no such op/i },
  { code: 'NO_SESSION', re: /no session|no online agent|session .*not found|session required|需要.*session|没有在线/i },
  { code: 'SESSION_OFFLINE', re: /offline|disconnected|socket hang up|ECONNRESET|connection closed|not connected/i },
  { code: 'AGENT_TIMEOUT', re: /timed out|timeout|still running after|超时/i },
  { code: 'TARGET_CRASHED', re: /crashed|killed by signal|SIGSEGV|SIGBUS|died|target exited/i },
  { code: 'DEVICE_UNAVAILABLE', re: /no device|device offline|unauthorized|adb .*not found|没有在线设备/i },
  { code: 'BAD_ARG', re: /must be|needs |requires |missing |invalid |expected |did not parse|cannot be|cannot parse|unknown argument|不支持.*参数|参数/i },
];

export function classifyError(input: unknown): ErrorCode {
  const text = input instanceof Error ? input.message : String(input ?? '');
  for (const rule of RULES) if (rule.re.test(text)) return rule.code;
  return 'UNKNOWN';
}

/** Actionable one-line hint for common MCP / operation errors so AI clients recover cleanly. */
export function errorHint(code: string, message = ''): string | undefined {
  switch (code) {
    case 'CONTROL_REQUIRED':
      return 'Call operations(action="snapshot", session=...) for session tools — or operations(action="snapshot", tool="devices", arguments=...) for device/host tools like devices — then pass _operation:{expectedRevision, controlEpoch, hostEpoch}; or from CLI use `adh call <tool> --auto-control` or `adh run <tool>`.';
    case 'STALE_CONTROL':
      if (/old runtime handle|before bulk authorization/i.test(message)) {
        return 'Host control epoch changed after takeover/release, so the cached runtime handle cannot be silently reused. Call capture_controls(action="recover", session=..., disposition="retain") (or `adh control recover --session <sid> --disposition retain`) to establish a fresh controller epoch while keeping existing hooks, or disposition="cleanup" to remove prior hooks.';
      }
      return 'Call operations(action="snapshot", session=...) for session tools — or operations(action="snapshot", tool="devices", arguments=...) for device/host tools like devices — then pass _operation:{expectedRevision, controlEpoch, hostEpoch}; or from CLI use `adh call <tool> --auto-control` or `adh run <tool>`.';
    case 'CONTROL_HELD': {
      const heldMatch = /\[held:\s*([^;\]]+)/i.exec(message);
      const heldResources = heldMatch
        ? heldMatch[1].split(',').map((s) => s.trim()).filter(Boolean)
        : [];
      if (heldResources.length > 0) {
        const cmds = heldResources.map((r) => `\`adh control release --resource ${r} --operator\``).join(' and ');
        return `An operator currently holds or paused control on ${heldResources.join(', ')}; do not retry writes until the operator releases/resumes (run ${cmds}).`;
      }
      return 'An operator currently holds or paused control; do not retry writes until the operator releases/resumes (e.g. `adh control release --resource host --operator`).';
    }
    case 'AUTH_FAILED':
      return 'Operator credential was missing or rejected. Set ADH_OPERATOR_TOKEN (or inspect <ADH_DATA_DIR>/operations/operator-access.json) and pass --operator.';
    case 'DEVICE_REQUIRED':
      return 'Pass an explicit verified deviceId from devices(action="list"), not an ADB serial.';
    case 'AMBIGUOUS_DEVICE':
      return 'Multiple devices are active; call devices(action="list") and pass an explicit deviceId (or session / connectionId) to disambiguate.';
    case 'UNSUPPORTED_TRANSPORT':
      return 'Use transport="adb" (with serial) or transport="lan" (with phone IP address and port); "usb" is not a valid transport name.';
    case 'NO_SESSION':
    case 'SESSION_OFFLINE':
      return 'Call quick_triage or process_list to inspect live sessions; ensure the package is enabled in ADH Manager and cold-started.';
    case 'DEVICE_UNAVAILABLE':
    case 'DEVICE_OFFLINE':
      return 'Call devices(action="discover") or devices(action="list"), then connect with transport="adb" (serial) or transport="lan" (phone IP + port).';
    case 'AGENT_TIMEOUT':
      return 'Call runtime_diagnostics(session=...) to check whether the target process is frozen or exited; never replay uncertain writes blindly.';
    case 'CAPTURE_LOSS':
      return 'Capture ring dropped records; treat observed counts as partial and never conclude absence of traffic/calls.';
    case 'UNKNOWN_EXECUTION':
      return unknownExecutionHint(message);
    case 'STALE_DEVICE_STATE':
      return staleDeviceStateHint(message);
    case 'STALE_REVISION':
      if (/stateRevision|device|expectedRevision/i.test(message)) return staleDeviceStateHint(message);
      return undefined;
    case 'CONTROLLER_EXPIRED':
      return 'Controller lease expired. Call capture_controls(action="recover", session=...) or `adh control recover --session <sid>` to observe state and recover cleanly without killing the target process.';
    case 'CONTROLLER_BUSY':
      return 'Another controller lease or retained previous-epoch resources occupy this runtime. Run capture_controls(action="recover", session=..., disposition="cleanup") (or `adh control recover --session <sid> --disposition cleanup`) to release stale resources and take control, or use disposition="retain" to keep existing hooks.';
    case 'INFLIGHT_UNRESOLVED':
      return 'An earlier synchronous or async in-flight command (such as a blocking java_call or armed trace) is still executing in the target process. Wait for it to finish, inspect java_call_result, or cold-restart the app via analyze_app(package, forceRestart=true) if the native/JNI call is wedged.';
    case 'RESOURCE_OWNERSHIP':
      if (/Java method already owned/i.test(message)) {
        return 'Method is already hooked by an active or retained controller. Call java_hook(action="status", session=...) to inspect active hooks; unhook via java_hook(action="unhook", hookId=...) if owned by this controller, adjust capture_controls if owner="capture", or run capture_controls(action="recover", session=..., disposition="cleanup") if retained from an earlier controller epoch.';
      }
      return 'Resource is owned by an unrevoked/retained previous controller epoch. Run capture_controls(action="recover", session=..., disposition="cleanup") (or `adh control recover --session <sid> --disposition cleanup`) to release prior-epoch resources, or cold-restart the target app.';
    case 'TARGET_NOT_FOUND':
      return 'Target process exited on the device; session has been marked offline. Call process_list(package=...) after restarting the app to discover the new runtime session.';
    case 'CLASS_NOT_FOUND':
      if (/not initialized/i.test(message)) {
        return 'Target class is loaded/referenced in DEX but has not been initialized yet in this process (e.g., lazy SDK init or pre-consent/first-use gate). Trigger the target feature or retry after initialization, or hook an earlier bootstrap/caller class.';
      }
      return 'Class was not found across searched ClassLoaders (obfuscated name or dynamic dex not yet loaded). Use dex_index_search or art_dexfiles to verify the exact class name, or hook a boot-class sink (e.g. org.json.JSONObject.put with stack:true) to observe dynamic callers.';
    case 'METHOD_NOT_FOUND':
      return 'Method or parameter signature did not match. Inspect the available overloads listed in the error, call java_enum on the class, or use java_hook(action="hookAll", params="*").';
    case 'AMBIGUOUS_METHOD':
      return 'Multiple overloads matched; pass the exact comma-separated params list from java_enum, or use java_hook(action="hookAll").';
    case 'ABSTRACT_METHOD':
      return 'Abstract and interface methods have no executable body to hook. Inspect and hook the concrete implementing subclass instead (e.g. WebView provider CookieManagerAdapter instead of android.webkit.CookieManager).';
    case 'NO_HOOKS_INSTALLED':
      return '0 native capture hooks matched loaded modules (target may use private/static TLS). For managed capture configuration use capture_controls(action="discover"|"apply"); for private TLS/app logic inspect modules with maps_query/native_symbols or hook Java via java_hook.';
    case 'STALE_CAPTURE_RUNTIME':
      return 'Call capture_controls(action="discover"|"get", session=...) first, then pass both expectedRevision (from revision) and runtimeToken (from runtimeToken or runtime.token) into capture_controls(action="apply").';
    case 'STALE_CAPTURE_CONFIG':
      return 'Call capture_controls(action="get", session=...) to read the latest revision, then retry save/apply with expectedRevision set to that revision.';
    case 'CAPTURE_CONFIRM_REQUIRED':
      return 'Native capture methods (e.g. TLS SSL_write/SSL_read, file, system) patch target GOT slots; retry capture_controls(action="apply", ...) with confirmRisk:true.';
    case 'INVALID_CAPTURE_CONFIG':
      return 'Pass `patch: {features:{...}}` for partial updates, or include `schemaVersion: 1` with complete features/modules for a full config.';
    case 'PLAN_NOT_FOUND':
      return 'Call hook_plans(action="list") to inspect saved plan digests, or hook_plans(action="put") to save a plan first.';
    case 'INVALID_PLAN':
      return 'Call hook_plans(action="schema") to inspect the exact required/allowed fields and a minimal copy-pasteable plan example.';
    case 'PATCH_NO_EFFECT':
    case 'PATCH_INVALID_PATH':
      return 'Check the recorded oracle args shape and pass a path that mutates an existing element (e.g. "args[0]", "[0]", or "args[1][0].$bytesHex") with a value different from baseline.';
    case 'CONFIRMATION_REQUIRED':
      return 'This operation installs/invokes target instrumentation or mutates target state; retry with confirm:true to confirm.';
    case 'TARGET_DENIED': {
      const pkgMatch = /\b([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+){2,})\b/.exec(message);
      const pkg = pkgMatch ? pkgMatch[1] : '<pkg>';
      if (/allowlist|scope|作用域|not allowed|not in/i.test(message)) {
        return `Target package is not in the device injection allowlist (scope.json). Call analyze_app(package="${pkg}", autoScope=true) (or scope_set(add=["${pkg}"]) and cold-restart the app) to add it.`;
      }
      return `Target package is denied by device scope/policy. For third-party apps call analyze_app(package="${pkg}", autoScope=true) (or scope_set); system packages and ADH Manager cannot be injected.`;
    }
    case 'DEVICE_OPERATION_FAILED':
      return 'Check runtime_diagnostics(session=...) or operations(action="get", id=...) for the underlying device/agent rejection details.';
    case 'LOCAL_FS_UNSUPPORTED_TYPE':
      return 'fs_read only reads regular files; if the path is a directory, call fs_list(session=..., path=...) instead.';
    case 'LOCAL_FS_UNSUPPORTED_FILESYSTEM':
      return 'fs_read does not read pseudo-filesystems such as /proc, /sys, or /dev; use maps_query or process_list instead.';
    default:
      if (/perf_event_open failed|perf_event_paranoid/i.test(message)) {
        return 'App-domain hw_watch is denied by Android SELinux or kernel.perf_event_paranoid. Switch to root-side root_watch(action="prepare") + root_watch(action="start", backend="perf"|"ebpf_uprobe", ...), or use native_hook(..., traceInsns=..., traceWatch=...) for in-process write tracking.';
      }
      if (/only adb and explicit LAN/i.test(message)) {
        return 'Use transport="adb" (with serial) or transport="lan" (with phone IP address and port).';
      }
      return undefined;
  }
}

/** The payload every MCP tool failure is rendered as. Keeps `ok:false` for older clients. */
export function errorPayload(e: unknown): { ok: false; code: ErrorCode; error: string; hint?: string } {
  const message = (e instanceof Error ? e.message : String(e ?? 'error')) || 'error';
  const code = classifyError(message);
  const hint = errorHint(code, message);
  return hint ? { ok: false, code, error: message, hint } : { ok: false, code, error: message };
}
