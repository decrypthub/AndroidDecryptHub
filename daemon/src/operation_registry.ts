import {deviceOperationPackage} from './operation_scope.ts';
import {deviceMethodMode} from './device_protocol.ts';
import {OperationError} from './execution_context.ts';
import {sessions} from "./session_store.ts";
import {selectAgentSession,assertToolScope} from './agent_scope.ts';
export type Mode = 'read' | 'analysis' | 'write';
export interface OperationSpec { name: string; mode: Mode; session?: string; global?: boolean; deviceId?: string; package?:string; connectionOnly?:boolean; securityOnly?:boolean; readonlyProbe?:boolean }
const readTools = new Set([
  'quick_triage','analysis_guide','process_list','backends','capabilities','dumps_list','artifact_read','runtime_diagnostics','agent_ping',
  'memory_maps','maps_query','memory_read','memory_read_chain','memory_disasm','memory_search','memory_scan_magic','got_enum',
  'java_enum','java_call_result','art_dexfiles','object_inspect','live_captures','capture_detail','http_exchanges','file_probe',
  'flow_correlate','crypto_identify','detect_summary','detect_modules','scope_list','fs_list','fs_read',
]);
const analysisTools = new Set([
  'native_symbols','native_xref','native_disasm','native_analyze','native_crypto_const','crypto_variant_scan','native_syscall_scan',
  'dex_search','dex_index','dex_index_search','dex_reflections','dex_xref','dex_crypto_scan','dex_method_code','dex_repair',
  'dex_coverage','dex_recover','memory_dump','dump_all_dex',
]);
// Read intent is tool-specific: oracle diff/stability actively invoke the target;
// native_hook_all and syscall_watch ignore arbitrary action fields and install hooks.
const readActions: Record<string, readonly string[]> = {
  jni_onload:['list','status'],jni_hook:['status'],jni_env_hook:['status'],java_hook:['status','list'],
  native_hook:['status','list'],hw_watch:['status'],native_look:['read'],java_trace:['digest'],syscall_trace:['digest'],
  module_watch:['status','list'],root_watch:['status','read'],trace_session:['query','stats','slice','list'],
  oracle:['list'],stealth:['status'],
};
export const runtimeEffectTools=new Set(['memory_search','memory_scan_magic','got_enum','java_enum','art_dexfiles','object_inspect','file_probe','detect_modules','detect_java','mem_backend','dump_all_dex','trace_digest','jni_field_digest']);
/** Pure read-only probes that run through the Runtime controller without mutating target state or bumping Host revision. */
export const readonlyRuntimeProbes=new Set(['memory_search','memory_scan_magic','got_enum','java_enum','art_dexfiles','object_inspect','file_probe','detect_modules','trace_digest','jni_field_digest']);
function bindTarget(args:Record<string,any>){
  if(!args.session){const target=selectAgentSession([...sessions.values()],{package:args.package});if(target)args.session=target.sessionId;}
}
export function describeTool(name: string, args: Record<string, any> = {}): OperationSpec {
  assertToolScope(name, args);
  if (name === 'batch_ops') {
    const steps = Array.isArray(args.steps) ? args.steps : [];
    let mode: Mode = steps.length > 0 ? 'read' : 'write';
    let global = false;
    let session = typeof args.session === 'string' && args.session ? args.session : undefined;
    for (const step of steps) {
      if (!step || typeof step !== 'object' || typeof step.tool !== 'string' || step.tool === 'batch_ops' || step.tool === 'operations') {
        mode = 'write';
        continue;
      }
      const stepArgs = { ...(step.arguments && typeof step.arguments === 'object' ? step.arguments : {}) };
      if (!stepArgs.session && session) stepArgs.session = session;
      const sub = describeTool(step.tool, stepArgs);
      if (sub.mode !== 'read') mode = 'write';
      if (sub.global) global = true;
      if (!session && sub.session) session = sub.session;
    }
    return { name, mode, session, global };
  }
  // Resolve exactly as the command handler would before assigning its execution class.
  if(runtimeEffectTools.has(name))bindTarget(args);
  if(name==='fs_read'&&args.mode==='artifact')return{name,mode:'write',session:args.session};
  if(name==='capture_controls'){
    const mode:Mode=['get','observe'].includes(args.action??'get')?'read':'write';
    const deviceId=args.deviceId??(args.session?sessions.get(args.session)?.route?.target.deviceId:undefined);
    if(args.action==='save'&&deviceId)return {name,mode,deviceId,package:args.package};
    return {name,mode,session:args.session,global:args.action==='save'||!args.session};
  }
  if(name==='hook_plans'){
    const action=args.action||'list',device=action.startsWith('early-')||action.startsWith('migration-');
    const read=['list','get','validate','preflight','run','observe','early-prepare','early-status','migration-preview'].includes(action);
    return {name,mode:read?'read':'write',deviceId:device?args.deviceId:undefined,session:device?undefined:args.session,global:!device&&!['apply','undo'].includes(action),securityOnly:action==='early-revoke'};
  }
  if(name==='devices'){
    const action=args.action||'list';
    const mode:Mode=['list','discover','info','capabilities'].includes(action)?'read':['connect','disconnect','reconcile'].includes(action)?'analysis':action==='call'?deviceMethodMode(args.method):'write';
    return {name,mode,package:action==='call'?deviceOperationPackage(args.method,args.params):undefined,deviceId:['list','discover'].includes(action)||action==='connect'&&args.transport!=='lan'?undefined:args.deviceId,global:action==='connect'&&args.transport!=='lan'||!args.deviceId,connectionOnly:['connect','disconnect'].includes(action),securityOnly:action==='call'&&(args.method==='early.revoke'||args.method==='lan.configure'&&args.params?.enabled===false||args.method==='rootWatch.stop'&&typeof args.params?.id==='string'&&args.params.id.length>0)};
  }
  if(name!=='operations'&&(Object.hasOwn(args,'deviceId')||Object.hasOwn(args,'connectionId')||args.transport==='lan')){
    const target=args.session?sessions.get(args.session):undefined,r=target?.route;
    if(name!=='process_list'&&(r?.kind!=='device-runtime'||args.deviceId&&args.deviceId!==r.target.deviceId||args.connectionId&&args.connectionId!==r.connectionId))throw new OperationError('UNSUPPORTED_DEVICE_ROUTING','explicit device routing requires a matching authenticated Runtime session');
  }
  let mode: Mode = readTools.has(name) ? 'read' : analysisTools.has(name) ? 'analysis' : 'write';
  if (name === 'runtime_diagnostics' && args.action === 'thaw') mode = 'write';
  if (Object.hasOwn(readActions,name) && readActions[name].includes(args.action)) mode = 'read';
  if (name === 'settings') mode = args.action === 'get' || args.action === 'maintenance' && args.dryRun !== false ? 'read' : 'write';
  if (name === 'recipe' && (!args.action || args.action === 'list') && !args.name) mode = 'read';
  if (name === 'detect_java' && args.confirm !== true) mode = 'read';
  if (name === 'mem_backend' && (!args.backend || args.backend === 'status')) mode = 'read';
  if (name === 'memory_restore' && !args.addr) mode = 'read';
  if (name === 'oracle' && args.action==='drop') mode = 'analysis';
  if (name === 'crypto_evidence') mode = ['save','drop'].includes(args.action) ? 'analysis' : 'read';
  // These old "queries" execute target VM/scan engines. New Runtime conservatively treats
  // them as controller effects; do not let the old read/analysis label bypass Host P1 fencing.
  const runtime=args.session?sessions.get(args.session)?.route?.kind==='device-runtime':false;
  const readonlyProbe=runtime&&readonlyRuntimeProbes.has(name);
  if(runtime&&runtimeEffectTools.has(name))mode='write';
  return { name, mode, session: args.session,
    global: ['settings','scope_set','analyze_app','unpack_package'].includes(name) || name === 'trace_session' && args.action==='drop' || name === 'root_watch' && ['prepare','stop'].includes(args.action) && !args.session,
    securityOnly:name==='root_watch'&&args.action==='stop'&&typeof args.id==='string'&&args.id.length>0,
    ...(readonlyProbe?{readonlyProbe:true}:{}) };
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
export function describeHttp(path: string, method: string, args: Record<string, any> = {}): OperationSpec {
  if(readPaths.has(path)&&['/api/memory/search','/api/java/enum','/api/object/inspect','/api/jni/field_digest','/api/trace/digest'].includes(path))bindTarget(args);
  if(path==='/api/devices')return describeTool('devices',args);
  if(path==='/api/capture/controls')return describeTool('capture_controls',args);
  if(path==='/api/hook-plans')return describeTool('hook_plans',args);
  if(Object.hasOwn(args,'deviceId')||Object.hasOwn(args,'connectionId')||args.transport==='lan'){
    const r=args.session?sessions.get(args.session)?.route:undefined;
    if(r?.kind!=='device-runtime'||args.deviceId&&args.deviceId!==r.target.deviceId||args.connectionId&&args.connectionId!==r.connectionId)throw new OperationError('UNSUPPORTED_DEVICE_ROUTING','device/LAN route requires an explicitly matching authenticated runtime session');
  }
  const alias = routeTools[path];
  if (path === '/api/config' || path === '/api/capture/families') {
    return describeTool('settings', { ...args, action: method === 'POST' ? 'patch' : 'get' });
  }
  if (path === '/api/scope') return describeTool(method === 'POST' ? 'scope_set' : 'scope_list', args);
  // Runtime-effect GET/POST routes are classified through the same tool rule as MCP so a device-runtime
  // session gets a guarded write (with an operation context) instead of a read that fails inside mutate().
  if (path === '/api/native/got_enum') return describeTool('got_enum', args);
  if (path === '/api/art/dexfiles') return describeTool('art_dexfiles', args);
  if (path === '/api/memory/scan_magic') return describeTool('memory_scan_magic', args);
  if (path === '/api/file/probe') return describeTool('file_probe', args);
  if (path === '/api/settings/import') return describeTool('settings', { ...args, action: 'patch' });
  if (path === '/api/maintenance') return describeTool('settings', { ...args, action: 'maintenance' });
  // Destructive cleanup is a guarded Host write regardless of dryRun/body shape.
  if (path === '/api/data/clear') return { name: 'http:/api/data/clear', mode: 'write', global: true };
  if (alias) return describeTool(alias, args);
  if (readPaths.has(path)) return { name: `http:${path}`, mode: sessions.get(args.session)?.route?.kind==='device-runtime'&&['/api/memory/search','/api/java/enum','/api/object/inspect','/api/jni/field_digest','/api/trace/digest'].includes(path)?'write':'read', session: args.session };
  if (method === 'GET' && !['/api/hook/selftest','/api/java/probe','/api/compat/probe','/api/debug/frame_echo'].includes(path)) {
    return { name: `http:${path}`, mode: 'read', session: args.session };
  }
  if (analysisPaths.has(path)) {
    return { name: `http:${path}`, mode: 'analysis', session: args.session };
  }
  // Unclassified POST/actions are guarded writes, never silently considered read-only.
  return { name: `http:${path}`, mode: 'write', session: args.session, global: !args.session };
}
