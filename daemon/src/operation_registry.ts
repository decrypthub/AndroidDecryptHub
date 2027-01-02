import {deviceOperationPackage} from './operation_scope.ts';
import {deviceMethodMode} from './device_protocol.ts';
import {OperationError} from './execution_context.ts';
import {sessions} from "./session_store.ts";
import {selectAgentSession} from './agent_scope.ts';

export type Mode = 'read' | 'analysis' | 'write';
export interface OperationSpec {
  name: string;
  mode: Mode;
  session?: string;
  global?: boolean;
  deviceId?: string;
  package?: string;
  connectionOnly?: boolean;
  securityOnly?: boolean;
  readonlyProbe?: boolean;
}

export interface ToolPolicy {
  /** Default mode before action-specific overrides or device-runtime promotion. */
  mode: Mode;
  /** Actions on a write/mixed tool that are purely read-only. */
  readActions?: readonly string[];
  /** Executes inside the target process / runtime controller (promoted to controlled execution on device-runtime). */
  runtimeEffect?: boolean;
  /** Pure read-only runtime probe that never mutates target state or bumps Host revision. */
  readonlyProbe?: boolean;
  /** Accepts explicit deviceId/connectionId routing without a pre-existing session id. */
  deviceScoped?: boolean;
  /** Acquires global Host scope by default (unless narrowed to a specific deviceId). */
  globalByDefault?: boolean;
}

/**
 * Single declarative source of truth for all 100 MCP tools' operation modes, read-only action
 * subsets, runtime-controller probe flags, and multi-device routing capabilities.
 * Verified against MCP_TOOLS by unit tests so new tools can never silently miss classification.
 */
export const TOOL_POLICIES: Readonly<Record<string, ToolPolicy>> = {
  // ---- Read-only triage, discovery & inspection ----
  quick_triage:        { mode: 'read', deviceScoped: true },
  analysis_guide:      { mode: 'read' },
  process_list:        { mode: 'read', deviceScoped: true },
  backends:            { mode: 'read' },
  capabilities:        { mode: 'read' },
  dumps_list:          { mode: 'read' },
  artifact_read:       { mode: 'read' },
  runtime_diagnostics: { mode: 'read' }, // action === 'thaw' promoted to write below
  agent_ping:          { mode: 'read' },
  memory_maps:         { mode: 'read' },
  maps_query:          { mode: 'read' },
  memory_read:         { mode: 'read' },
  memory_read_chain:   { mode: 'read' },
  memory_disasm:       { mode: 'read' },
  memory_search:       { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  memory_scan_magic:   { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  got_enum:            { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  java_enum:           { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  java_call_result:    { mode: 'read' },
  art_dexfiles:        { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  object_inspect:      { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  live_captures:       { mode: 'read' },
  capture_detail:      { mode: 'read' },
  http_exchanges:      { mode: 'read' },
  file_probe:          { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  flow_correlate:      { mode: 'read' },
  crypto_identify:     { mode: 'read' },
  detect_summary:      { mode: 'read' },
  detect_modules:      { mode: 'read', runtimeEffect: true, readonlyProbe: true },
  scope_list:          { mode: 'read' },
  fs_list:             { mode: 'read' },
  fs_read:             { mode: 'read' }, // mode === 'artifact' promoted to write
  native_backtrace:    { mode: 'read' },
  syscall_digest:      { mode: 'read' },
  crypto_evidence:     { mode: 'read' }, // action in ['save','drop'] -> analysis

  // ---- Offline / artifact analysis & bounded dumps ----
  native_symbols:      { mode: 'analysis' },
  native_xref:         { mode: 'analysis' },
  native_disasm:       { mode: 'analysis' },
  native_analyze:      { mode: 'analysis' },
  native_crypto_const: { mode: 'analysis' },
  crypto_variant_scan: { mode: 'analysis' },
  native_syscall_scan: { mode: 'analysis' },
  dex_search:          { mode: 'analysis' },
  dex_index:           { mode: 'analysis' },
  dex_index_search:    { mode: 'analysis', deviceScoped: true },
  dex_reflections:     { mode: 'analysis' },
  dex_xref:            { mode: 'analysis' },
  dex_crypto_scan:     { mode: 'analysis' },
  dex_method_code:     { mode: 'analysis', deviceScoped: true },
  dex_repair:          { mode: 'analysis' },
  dex_coverage:        { mode: 'analysis' },
  dex_recover:         { mode: 'analysis' },
  memory_dump:         { mode: 'analysis' },
  dump_all_dex:        { mode: 'analysis', runtimeEffect: true },

  // ---- Controlled runtime probes & digests ----
  trace_digest:        { mode: 'write', runtimeEffect: true },
  jni_field_digest:    { mode: 'write', runtimeEffect: true, readonlyProbe: true },
  detect_java:         { mode: 'write', runtimeEffect: true }, // confirm !== true -> read
  mem_backend:         { mode: 'write', runtimeEffect: true }, // !backend || status -> read

  // ---- Mixed read/write tools with explicit readActions ----
  jni_onload:          { mode: 'write', readActions: ['list', 'status'] },
  jni_hook:            { mode: 'write', readActions: ['status', 'list'] },
  jni_env_hook:        { mode: 'write', readActions: ['status'] },
  java_hook:           { mode: 'write', readActions: ['status', 'list'] },
  native_hook:         { mode: 'write', readActions: ['status', 'list'] },
  hw_watch:            { mode: 'write', readActions: ['status'] },
  native_look:         { mode: 'write', readActions: ['read'] },
  java_trace:          { mode: 'write', readActions: ['digest'] },
  syscall_trace:       { mode: 'write', readActions: ['digest'] },
  module_watch:        { mode: 'write', readActions: ['status', 'list'] },
  root_watch:          { mode: 'write', readActions: ['status', 'read'] },
  trace_session:       { mode: 'write', readActions: ['query', 'stats', 'slice', 'diff', 'vmp', 'list'] },
  oracle:              { mode: 'write', readActions: ['list'] }, // action === 'drop' -> analysis
  stealth:             { mode: 'write', readActions: ['status'] },

  // ---- Pure write / mutation / orchestration tools ----
  compat_probe:        { mode: 'write' },
  javahook_probe:      { mode: 'write' },
  java_call:           { mode: 'write' },
  recipe:              { mode: 'write' },
  memory_write:        { mode: 'write' },
  memory_restore:      { mode: 'write' },
  settings:            { mode: 'write', globalByDefault: true },
  native_hook_all:     { mode: 'write' },
  native_call:         { mode: 'write' },
  syscall_watch:       { mode: 'write' },
  script_eval:         { mode: 'write' },
  batch_ops:           { mode: 'write' },
  capture_start:       { mode: 'write' },
  capture_stop:        { mode: 'write' },
  object_set:          { mode: 'write' },
  object_invoke:       { mode: 'write' },
  unpack_package:      { mode: 'write', globalByDefault: true },
  trigger:             { mode: 'write' },
  qbdi_trace:          { mode: 'write' },
  engine_selftest:     { mode: 'write' },
  protocol_selftest:   { mode: 'write' },
  load_library:        { mode: 'write' },
  analyze_app:         { mode: 'write', deviceScoped: true, globalByDefault: true },
  scope_set:           { mode: 'write', globalByDefault: true },
  operations:          { mode: 'write' },
  devices:             { mode: 'write', deviceScoped: true },
  hook_plans:          { mode: 'write', deviceScoped: true },
  capture_controls:    { mode: 'write', deviceScoped: true },
};

export const runtimeEffectTools = new Set(
  Object.entries(TOOL_POLICIES).filter(([, p]) => p.runtimeEffect).map(([k]) => k),
);
/** Pure read-only probes that run through the Runtime controller without mutating target state or bumping Host revision. */
export const readonlyRuntimeProbes = new Set(
  Object.entries(TOOL_POLICIES).filter(([, p]) => p.readonlyProbe).map(([k]) => k),
);

function bindTarget(args: Record<string, any>) {
  if (!args.session) {
    const target = selectAgentSession([...sessions.values()], { package: args.package });
    if (target) args.session = target.sessionId;
  }
}

export function describeTool(name: string, args: Record<string, any> = {}): OperationSpec {
  if (name === 'batch_ops') {
    const steps = Array.isArray(args.steps) ? args.steps : [];
    let mode: Mode = steps.length > 0 ? 'read' : 'write';
    let global = false;
    const seenSessions = new Set<string>();
    const seenDevices = new Set<string>();
    let singlePkg: string | undefined;
    let mixedPkg = false;
    let allSecurityOnly = steps.length > 0;
    const explicitStepSessions = new Set<string>();
    for (const step of steps) {
      const s = typeof step?.arguments?.session === 'string' ? step.arguments.session.trim() : '';
      if (s) explicitStepSessions.add(s);
    }
    const rawTopSession = typeof args.session === 'string' && args.session.trim() ? args.session.trim() : undefined;
    // If top-level session is omitted and every explicit step session agrees on one session,
    // infer that shared session for both control resolution and step propagation.
    const topSession = rawTopSession ?? (explicitStepSessions.size === 1 ? [...explicitStepSessions][0] : undefined);
    const conflictingStepSessions = !rawTopSession && explicitStepSessions.size > 1;
    if (topSession) seenSessions.add(topSession);
    for (const step of steps) {
      if (!step || typeof step !== 'object' || typeof step.tool !== 'string' || step.tool === 'batch_ops' || step.tool === 'operations') {
        mode = 'write';
        allSecurityOnly = false;
        continue;
      }
      const stepArgs = { ...(step.arguments && typeof step.arguments === 'object' ? step.arguments : {}) };
      if (!stepArgs.session && topSession) stepArgs.session = topSession;
      const sub = describeTool(step.tool, stepArgs);
      if (sub.mode === 'write') mode = 'write';
      else if (sub.mode === 'analysis' && mode === 'read') mode = 'analysis';
      if (sub.global) global = true;
      if (sub.session) seenSessions.add(sub.session);
      if (sub.deviceId) seenDevices.add(sub.deviceId);
      if (sub.package) {
        if (!singlePkg) singlePkg = sub.package;
        else if (singlePkg !== sub.package) mixedPkg = true;
      }
      if (!sub.securityOnly) allSecurityOnly = false;
    }
    if (mode === 'write' && conflictingStepSessions) {
      throw new OperationError(
        'TARGET_REQUIRED',
        `batch_ops omits top-level session and steps disagree on session (${[...explicitStepSessions].join(', ')}); split into one batch_ops per session or pass a matching top-level session`,
      );
    }
    const onlySession = seenSessions.size === 1 ? [...seenSessions][0] : undefined;
    const onlyDevice = seenDevices.size === 1 ? [...seenDevices][0] : undefined;
    const sameDeviceAsSession = Boolean(
      onlySession && onlyDevice && sessions.get(onlySession)?.route?.target.deviceId === onlyDevice,
    );
    if (seenSessions.size > 1 || seenDevices.size > 1 || (seenSessions.size > 0 && seenDevices.size > 0 && !sameDeviceAsSession)) global = true;
    const session = !global && seenSessions.size === 1 ? onlySession : topSession;
    const deviceId = !global && !session && seenDevices.size === 1 ? onlyDevice : undefined;
    return {
      name,
      mode,
      session,
      ...(deviceId ? { deviceId } : {}),
      ...(deviceId && singlePkg && !mixedPkg ? { package: singlePkg } : {}),
      global,
      ...(allSecurityOnly && mode === 'write' ? { securityOnly: true } : {}),
    };
  }
  const policy = Object.hasOwn(TOOL_POLICIES, name) ? TOOL_POLICIES[name] : undefined;
  // Resolve exactly as the command handler would before assigning its execution class.
  if (policy?.runtimeEffect) bindTarget(args);
  if (name === 'fs_read' && args.mode === 'artifact') return { name, mode: 'write', session: args.session };
  if (name === 'capture_controls') {
    const mode: Mode = ['get', 'observe'].includes(args.action ?? 'get') ? 'read' : 'write';
    const deviceId = args.deviceId ?? (args.session ? sessions.get(args.session)?.route?.target.deviceId : undefined);
    if (args.action === 'save' && deviceId) return { name, mode, deviceId, package: args.package };
    return { name, mode, session: args.session, global: args.action === 'save' || !args.session };
  }
  if (name === 'hook_plans') {
    const action = args.action || 'list', device = action.startsWith('early-') || action.startsWith('migration-');
    const read = ['list', 'get', 'validate', 'schema', 'preflight', 'run', 'observe', 'early-prepare', 'early-status', 'migration-preview'].includes(action);
    return { name, mode: read ? 'read' : 'write', deviceId: device ? args.deviceId : undefined, session: device ? undefined : args.session, global: !device && !['apply', 'undo'].includes(action), securityOnly: action === 'early-revoke' };
  }
  if (name === 'devices') {
    const action = args.action || 'list';
    const mode: Mode = ['list', 'discover', 'info', 'capabilities'].includes(action) ? 'read' : ['connect', 'disconnect', 'reconcile'].includes(action) ? 'analysis' : action === 'call' ? deviceMethodMode(args.method) : 'write';
    return { name, mode, package: action === 'call' ? deviceOperationPackage(args.method, args.params) : undefined, deviceId: ['list', 'discover'].includes(action) || action === 'connect' && args.transport !== 'lan' ? undefined : args.deviceId, global: action === 'connect' && args.transport !== 'lan' || !args.deviceId, connectionOnly: ['connect', 'disconnect'].includes(action), securityOnly: action === 'call' && (args.method === 'early.revoke' || args.method === 'lan.configure' && args.params?.enabled === false || args.method === 'rootWatch.stop' && typeof args.params?.id === 'string' && args.params.id.length > 0) };
  }
  if (name !== 'operations' && (Object.hasOwn(args, 'deviceId') || Object.hasOwn(args, 'connectionId') || args.transport === 'lan')) {
    const target = args.session ? sessions.get(args.session) : undefined, r = target?.route;
    const deviceScopedTool = policy?.deviceScoped === true && args.transport !== 'lan';
    if (!deviceScopedTool && (r?.kind !== 'device-runtime' || args.deviceId && args.deviceId !== r.target.deviceId || args.connectionId && args.connectionId !== r.connectionId)) {
      throw new OperationError('UNSUPPORTED_DEVICE_ROUTING', 'explicit device routing requires a matching authenticated Runtime session');
    }
  }
  let mode: Mode = policy?.mode ?? 'write';
  if (name === 'runtime_diagnostics' && args.action === 'thaw') mode = 'write';
  if (policy?.readActions && policy.readActions.includes(args.action)) mode = 'read';
  if (name === 'settings') mode = args.action === 'get' || args.action === 'maintenance' && args.dryRun !== false ? 'read' : 'write';
  if (name === 'recipe' && (!args.action || args.action === 'list') && !args.name) mode = 'read';
  if (name === 'detect_java' && args.confirm !== true) mode = 'read';
  if (name === 'mem_backend' && (!args.backend || args.backend === 'status')) mode = 'read';
  if (name === 'memory_restore' && !args.addr) mode = 'read';
  if (name === 'oracle' && args.action === 'drop') mode = 'analysis';
  if (name === 'trace_session' && args.action === 'export_tracedb') mode = 'analysis';
  if (name === 'crypto_evidence') mode = ['save', 'drop'].includes(args.action) ? 'analysis' : 'read';
  // Runtime probes/scans execute inside the target process; device-runtime routes them through Host P1 fencing.
  const runtime = args.session ? sessions.get(args.session)?.route?.kind === 'device-runtime' : false;
  const readonlyProbe = runtime && Boolean(policy?.readonlyProbe);
  if (runtime && policy?.runtimeEffect) mode = 'write';
  const analyzeDeviceId = name === 'analyze_app' && typeof args.deviceId === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(args.deviceId.trim())
    ? args.deviceId.trim()
    : undefined;
  const defaultGlobal = Boolean(policy?.globalByDefault) && !(name === 'analyze_app' && analyzeDeviceId);
  return {
    name,
    mode,
    session: args.session,
    ...(analyzeDeviceId ? { deviceId: analyzeDeviceId } : {}),
    global: defaultGlobal || (name === 'trace_session' && ['drop', 'export_tracedb'].includes(args.action)) || (name === 'root_watch' && ['prepare', 'stop'].includes(args.action) && !args.session),
    securityOnly: name === 'root_watch' && args.action === 'stop' && typeof args.id === 'string' && args.id.length > 0,
    ...(readonlyProbe ? { readonlyProbe: true } : {}),
  };
}

const routeTools: Record<string, string> = {
  '/api/scope':'scope_set','/api/analyze-app':'analyze_app','/api/config':'settings','/api/settings/import':'settings',
  '/api/java/call':'java_call','/api/native/hook':'native_hook','/api/native/call':'native_call','/api/native/stealth':'stealth',
  '/api/native/hook_all':'native_hook_all','/api/java/trace':'java_trace','/api/jni/onload':'jni_onload',
  '/api/jni/hook':'jni_hook','/api/jni/env_hook':'jni_env_hook','/api/java/hook':'java_hook','/api/object/set':'object_set',
  '/api/object/invoke':'object_invoke','/api/trace/qbdi':'qbdi_trace','/api/unpack/trigger':'trigger',
  '/api/memory/write':'memory_write','/api/memory/restore':'memory_restore','/api/module/watch':'module_watch',
  '/api/recipes/run':'recipe','/api/agent/load_so':'load_library','/api/unpack/run':'unpack_package',
  '/api/native/syscall_watch':'syscall_watch','/api/syscall/trace':'syscall_trace',
  '/api/unpack/dump-all':'dump_all_dex',
};
const readPaths = new Set(['/api/fs/read','/api/memory/read','/api/memory/disasm','/api/memory/search',
  '/api/native/got_enum','/api/java/enum','/api/object/inspect','/api/jni/field_digest','/api/syscall/digest',
  '/api/trace/digest','/api/native/backtrace','/api/dex/index/search','/api/dex/index/reflections','/api/dex/xref',
  '/api/dex/coverage','/api/dex/parse','/api/dex/method_code','/api/dex/search','/api/dex/crypto_scan']);
const analysisPaths = new Set(['/api/native/syscall_scan','/api/native/crypto_const','/api/native/crypto_variants',
  '/api/native/analyze','/api/native/disasm','/api/module/dump','/api/dex/index','/api/dex/recover',
  '/api/dex/strip','/api/dex/rebuild','/api/dex/repair','/api/art/dump','/api/memory/dump',
  '/api/unpack/dump-one','/api/unpack/dump-so-one','/api/unpack/pull-so','/api/unpack/dump-all','/api/unpack/dump-so']);
const runtimeEffectHttpPaths = new Set([
  '/api/memory/search', '/api/memory/scan_magic', '/api/native/got_enum',
  '/api/java/enum', '/api/art/dexfiles', '/api/file/probe',
  '/api/object/inspect', '/api/jni/field_digest', '/api/trace/digest',
]);
export function describeHttp(path: string, method: string, args: Record<string, any> = {}): OperationSpec {
  if (runtimeEffectHttpPaths.has(path)) bindTarget(args);
  if(path==='/api/devices')return describeTool('devices',args);
  if(path==='/api/capture/controls')return describeTool('capture_controls',args);
  if(path==='/api/hook-plans')return describeTool('hook_plans',args);
  if(Object.hasOwn(args,'deviceId')||Object.hasOwn(args,'connectionId')||args.transport==='lan'){
    const r=args.session?sessions.get(args.session)?.route:undefined;
    const deviceScopedHttp=path==='/api/analyze-app'&&args.transport!=='lan';
    if(!deviceScopedHttp&&(r?.kind!=='device-runtime'||args.deviceId&&args.deviceId!==r.target.deviceId||args.connectionId&&args.connectionId!==r.connectionId))throw new OperationError('UNSUPPORTED_DEVICE_ROUTING','device/LAN route requires an explicitly matching authenticated runtime session');
  }
  const alias = routeTools[path];
  if (path === '/api/config' || path === '/api/capture/families') {
    return describeTool('settings', { ...args, action: method === 'POST' ? 'patch' : 'get' });
  }
  if (path === '/api/scope') return describeTool(method === 'POST' ? 'scope_set' : 'scope_list', args);
  if (path === '/api/settings/import') return describeTool('settings', { ...args, action: 'patch' });
  if (path === '/api/maintenance' || path === '/api/data/clear') return describeTool('settings', { ...args, action: 'maintenance' });
  if (alias) return describeTool(alias, args);
  if (readPaths.has(path) || runtimeEffectHttpPaths.has(path)) {
    const isRuntime = sessions.get(args.session)?.route?.kind === 'device-runtime';
    return { name: `http:${path}`, mode: isRuntime && runtimeEffectHttpPaths.has(path) ? 'write' : 'read', session: args.session };
  }
  if (method === 'GET' && !['/api/hook/selftest','/api/java/probe','/api/compat/probe','/api/debug/frame_echo'].includes(path)) {
    return { name: `http:${path}`, mode: 'read', session: args.session };
  }
  if (analysisPaths.has(path)) {
    return { name: `http:${path}`, mode: 'analysis', session: args.session };
  }
  // Unclassified POST/actions are guarded writes, never silently considered read-only.
  return { name: `http:${path}`, mode: 'write', session: args.session, global: !args.session };
}
