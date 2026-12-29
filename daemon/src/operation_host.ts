import {assertSessionScope,withDeviceScope,independentDeviceScope,verifyAgentBinding,deviceRequestScope} from './agent_scope.ts';
import { join } from 'node:path';
import {DATA_DIR} from "./host_environment.ts";
import {sessions} from "./session_store.ts";
import { Operations, operationFailure, type OperationMeta, type Principal } from './operations.ts';
import { describeTool, runtimeEffectTools, type OperationSpec } from './operation_registry.ts';
import { initializeOperatorAccess } from './access_context.ts';
import { OperationError } from './execution_context.ts';
import { errorHint } from './error_codes.ts';
import { declaredResourceScope } from './operation_scope.ts';
import { postResolveNextSteps, sessionFromTargetResource, unknownExecutionHint, unknownExecutionNextSteps } from './recovery_guide.ts';

export function scopedCallback(spec:OperationSpec,fn:()=>Promise<any>):()=>Promise<any>{
  const target=spec.session?sessions.get(spec.session):undefined;
  if(target)assertSessionScope(target);
  const inherited=deviceRequestScope();
  const binding=target?.deviceBinding;
  const scope=binding?{...inherited,...(binding.serial?{serial:binding.serial}:{}),...(binding.kind==='device-runtime'?{deviceId:binding.deviceId,connectionId:binding.connectionId}:{}),package:target.package,session:target.sessionId}:{...inherited};
  // The operation may be dispatched later by a pump/microtask created inside ANOTHER request's
  // AsyncLocalStorage context; exit the caller's scope before entering this operation's captured one.
  return ()=>independentDeviceScope(scope,async()=>{if(target&&spec.mode==='write')await verifyAgentBinding(target);return fn();});
}

export const operationsRoot=join(DATA_DIR,'operations');
let coordinator: Operations | undefined;
export function targetResource(session: string) {
  const target=sessions.get(session);
  if(!target || !target.online)throw new OperationError('TARGET_OFFLINE','explicit online session required');
  return `target:${session}:${target.pid}:${target.uid}:${target.starttimeTicks || 'legacy'}`;
}
/** Resolve a known session's control resource even after it goes offline (e.g. crashed during an
 * uncertain write), strictly for control-plane inspection/resolve/release — never for write execution. */
function knownTargetResource(session: string) {
  const target=sessions.get(session);
  if(!target)throw new OperationError('TARGET_OFFLINE','unknown session; pass an observed session or explicit resource');
  return `target:${session}:${target.pid}:${target.uid}:${target.starttimeTicks || 'legacy'}`;
}
export function getOperations() { return coordinator ??= new Operations(operationsRoot,targetResource,sid=>{const target=sessions.get(sid),r=target?.route;if(r?.kind!=='device-runtime')return;assertSessionScope(target!);return {deviceId:r.target.deviceId,package:r.target.package};}); }
export function initializeOperations() { initializeOperatorAccess(operationsRoot); return getOperations(); }
export function automaticSnapshot(session: string) { return getOperations().snapshot(targetResource(session)); }
export async function runAutomatic(session: string, name: string, meta: ReturnType<typeof automaticSnapshot>, fn:()=>Promise<any>) {
  try {
    const engine=getOperations(),current=engine.snapshot(targetResource(session));
    if(current.epoch!==meta.epoch || current.hostEpoch!==meta.hostEpoch)throw new OperationError('STALE_CONTROL','automatic policy was invalidated by a control change');
    const spec={name,mode:'write' as const,session};
    const op=await engine.execute(spec,{session},
      {role:'ai',id:'host-automatic',source:'automatic'},
      {expectedRevision:current.revision,controlEpoch:meta.epoch,hostEpoch:meta.hostEpoch},scopedCallback(spec,fn));
    return responseForOperation(op);
  } catch(error) { return operationFailure(error); }
}
export function resolveSpec(spec: OperationSpec, args: any) {
  if(runtimeEffectTools.has(spec.name))spec=describeTool(spec.name,{...args,...(spec.session?{session:spec.session}:{})});
  if(spec.session)args.session=spec.session;
  if(spec.name==='capture_controls'&&spec.mode==='write'&&spec.name&&args.action!=='save'&&!spec.session)throw new OperationError('TARGET_REQUIRED','Hook control requires one explicit online session');
  if(spec.name==='hook_plans'&&spec.mode==='write'&&!spec.global&&!spec.deviceId&&!spec.session)throw new OperationError('TARGET_REQUIRED','hook plan apply/undo needs an explicit session or device');
  if(spec.mode==='write' && !spec.global && !spec.session && !spec.deviceId) {
    const scope=deviceRequestScope();
    const online=[...sessions.values()].filter(s=>s.online
      &&(!scope?.package||s.package===scope.package)
      &&(!scope?.serial||s.deviceBinding?.serial===scope.serial)
      &&(!scope?.deviceId||(s.deviceBinding?.kind==='device-runtime'&&s.deviceBinding.deviceId===scope.deviceId))
      &&(!scope?.connectionId||(s.deviceBinding?.kind==='device-runtime'&&s.deviceBinding.connectionId===scope.connectionId)));
    if(online.length!==1)throw new OperationError('TARGET_REQUIRED','choose an explicit session; targets are ambiguous or offline');
    spec={...spec,session:online[0].sessionId};
    args.session=spec.session;
  }
  return spec;
}
export function responseForOperation(op: any,transport:'mcp'|'http'='mcp') {
  const metadata={ id:op.id,taskId:op.taskId,state:op.state,resource:op.resource,mayHaveExecuted:op.mayHaveExecuted,
    cancelRequested:op.cancelRequested,inFlight:op.inFlight,revision:op.appliedRevision,controlEpoch:op.controlEpoch };
  const opSession=sessionFromTargetResource(op.resource);
  const opDeviceId=Array.isArray(op.effects)?op.effects.find((e:any)=>typeof e?.deviceId==='string')?.deviceId:undefined;
  const resolvedDeviceId=opDeviceId
    ?? (opSession ? sessions.get(opSession)?.route?.target.deviceId : undefined)
    ?? (typeof op.resource==='string' ? declaredResourceScope(op.resource)?.deviceId : undefined);
  const errMsg=typeof op.error?.message==='string'?op.error.message:'';
  const isDeviceUnresolved=/device has unresolved|unresolved side effects/i.test(errMsg);
  const unknownRecovery=op.state==='unknown'?{
    hint:unknownExecutionHint(errMsg),
    nextSteps:unknownExecutionNextSteps({
      operationId:op.id,
      resource:op.resource,
      session:opSession,
      ...(resolvedDeviceId?{deviceId:resolvedDeviceId}:{}),
      ...(isDeviceUnresolved?{deviceUnresolved:true}:{}),
    }),
  }:{};
  if(op.result!==undefined) {
    const stored=op.result;
    // Older ledgers may already contain an 8 MiB omission marker. Never present
    // one as the tool's successful response, and never replay an executed intent.
    if(stored?.omitted===true&&typeof stored.bytes==='number'&&typeof stored.sha256==='string') {
      const unknown=op.state==='unknown';
      const body={ok:false,code:unknown?'UNKNOWN_EXECUTION':'RESULT_OMITTED',
        error:'full result was not retained; inspect the operation size and hash; do not replay automatically',
        resultOmitted:true,bytes:stored.bytes,sha256:stored.sha256,...unknownRecovery};
      return {...(transport==='http'?{httpStatus:unknown?504:422,body,contentType:'application/json'}:body),_operation:metadata};
    }
    const envelope=stored && typeof stored==='object' && typeof stored.httpStatus==='number' && Object.hasOwn(stored,'body');
    const result=transport==='http' ? envelope?stored:{httpStatus:stored?.ok===false?400:200,body:stored,contentType:'application/json'} : envelope?stored.body:stored;
    const failure=op.state==='unknown'?{ok:false,code:'UNKNOWN_EXECUTION',error:'some effects remain unconfirmed; inspect the durable operation and follow nextSteps (never auto-replay)',...unknownRecovery}:{};
    return result && typeof result==='object' && !Array.isArray(result) ? {...result,...failure,_operation:metadata}
      : {ok:op.state==='succeeded',value:result,...unknownRecovery,_operation:metadata};
  }
  const isUnknownFailure = op.state === 'unknown' || op.error?.code === 'UNKNOWN_EXECUTION';
  const errExtra: Record<string, unknown> = { ...unknownRecovery };
  if (Number.isSafeInteger(op.error?.currentRevision)) errExtra.currentRevision = op.error.currentRevision;
  if (typeof op.error?.currentRuntimeToken === 'string' && op.error.currentRuntimeToken) errExtra.currentRuntimeToken = op.error.currentRuntimeToken;
  if (Number.isSafeInteger(op.error?.currentStateRevision)) errExtra.currentStateRevision = op.error.currentStateRevision;
  if (typeof op.error?.bootId === 'string' && op.error.bootId) errExtra.bootId = op.error.bootId;
  if (typeof op.error?.daemonInstanceId === 'string' && op.error.daemonInstanceId) errExtra.daemonInstanceId = op.error.daemonInstanceId;
  if (Array.isArray(op.error?.nextSteps) && op.error.nextSteps.length) {
    errExtra.nextSteps = op.error.nextSteps;
  } else if (isUnknownFailure && !errExtra.nextSteps) {
    // When a later retry failed with UNKNOWN_EXECUTION (op.state === 'failed'), op.id is the
    // rejected retry — NOT the original uncertain operation. Look up an actual unresolved Host
    // unknown operation if one exists, otherwise omit operationId so step 1 lists unknowns instead
    // of pointing the operator at the rejected retry.
    let originalUnknownId: string | undefined;
    if (op.state === 'unknown') {
      originalUnknownId = op.id;
    } else if (coordinator && typeof op.resource === 'string') {
      try {
        const snap = coordinator.snapshot(op.resource);
        originalUnknownId = snap.uncertainOperations?.[0] ?? snap.uncertainResources?.[0]?.operationId;
      } catch { /* best-effort lookup only */ }
    }
    errExtra.nextSteps = unknownExecutionNextSteps({
      ...(originalUnknownId ? { operationId: originalUnknownId } : {}),
      resource: op.resource,
      session: opSession,
      ...(resolvedDeviceId ? { deviceId: resolvedDeviceId } : {}),
      ...(isDeviceUnresolved ? { deviceUnresolved: true } : {}),
    });
  }
  const finalCode = op.error?.code || (op.state==='unknown'?'UNKNOWN_EXECUTION':'OPERATION_PENDING');
  const finalError = errMsg || 'operation has not completed';
  if (isUnknownFailure && errMsg && !errExtra.hint) errExtra.hint = unknownExecutionHint(errMsg);
  if (!errExtra.hint) {
    const h = errorHint(String(finalCode), finalError);
    if (h) errExtra.hint = h;
  }
  return {ok:false,code:finalCode,
    error:finalError,...errExtra,_operation:metadata};
}
export async function executeManaged(spec: OperationSpec,args:any,principal:Principal,fn:()=>Promise<any>,transport:'mcp'|'http'='mcp') {
  spec=resolveSpec(spec,args);
  fn=scopedCallback(spec,fn);
  if(spec.mode==='read' && !args._operation?.taskId)return fn();
  const op=await getOperations().execute(spec,args,principal,args._operation || {},fn);
  return responseForOperation(op,transport);
}

type ToolLookup=(name:string)=>{handler:(args:any)=>Promise<any>} | undefined;
export async function manageOperations(a:any,principal:Principal,lookup?:ToolLookup) {
  const engine=getOperations();
  const specFor=()=>resolveSpec(describeTool(a.tool || 'settings',a.arguments || {action:'patch',session:a.session}),a.arguments || {session:a.session});
  if(a.action==='snapshot') {
    const resource=a.resource || (!a.tool && a.session ? knownTargetResource(a.session) : engine.resource(a.tool?specFor():{name:'snapshot',mode:'read' as const,session:a.session}));
    return {ok:true,...engine.snapshot(resource),role:principal.role};
  }
  if(a.action==='create')return {ok:true,task:engine.createTask(a.title,principal)};
  const page=()=>({limit:Math.max(1,Math.min(100,Math.floor(Number(a.limit)||50))),offset:Math.max(0,Math.min(10000,Math.floor(Number(a.offset)||0)))});
  if(a.action==='list')return {ok:true,...engine.list(a.taskId,page().limit,page().offset,{q:a.q,state:a.state,owner:a.owner,hideSettingSaves:a.hideSettingSaves===true})};
  if(a.action==='get') {
    if(a.taskId) {
      return {ok:true,task:engine.getTask(a.taskId),...engine.list(a.taskId,page().limit,page().offset)};
    }
    if(a.idempotencyKey)return {ok:true,operation:engine.findOperation(String(a.idempotencyKey),principal,a.includeResult===true)};
    return {ok:true,operation:engine.getOperation(a.id,a.includeResult===true)};
  }
  if(['pause','resume','cancel','complete'].includes(a.action)) {
    if(a.id && a.action==='cancel')return {ok:true,operation:engine.cancelOperation(a.id,principal)};
    return {ok:true,task:engine.taskAction(a.taskId,a.action,principal,a._operation?.expectedTaskRevision)};
  }
  if(['takeover','release','resolve','hold'].includes(a.action)) {
    const resource=a.resource || (a.session?knownTargetResource(a.session):'host');
    const out=engine.control(a.action==='hold'?'pause':a.action,resource,principal,a._operation || {},a.acknowledge===true);
    if(a.action==='resolve') {
      const { clearResolvedRuntimeController } = await import('./runtime_gateway.ts');
      const clearedControllers=clearResolvedRuntimeController(resource);
      const postSteps=postResolveNextSteps(resource,out?.owner,a.session ?? sessionFromTargetResource(resource));
      return {
        ok:true,
        ...out,
        ...(clearedControllers>0?{clearedControllers}:{}),
        ...(out?.owner==='operator'?{hint:postSteps[0]?.title,nextSteps:postSteps}:{}),
      };
    }
    if(a.action==='release') {
      const { inspectReleasedRuntimeControllers } = await import('./runtime_gateway.ts');
      const { cleared, staleControllers } = inspectReleasedRuntimeControllers(resource, { hostEpoch: out.hostEpoch, controlEpoch: out.epoch });
      return {
        ok:true,
        ...out,
        ...(cleared>0?{clearedControllers:cleared}:{}),
        ...(staleControllers.length?{
          staleControllers,
          hint:`${staleControllers.length} active runtime session(s) retain a cached handle from the previous control epoch; call capture_controls(action="recover", session=..., disposition="retain"|"cleanup") before the next AI write on those sessions.`,
        }:{}),
      };
    }
    return {ok:true,...out};
  }
  if(a.action==='submit') {
    if(a.tool==='operations')throw new OperationError('INVALID_OPERATION','cannot recursively submit operation management');
    const tool=lookup?.(a.tool);if(!tool)throw new OperationError('UNKNOWN_TOOL','unknown operation tool');
    const args={...(a.arguments || {})},spec=resolveSpec(describeTool(a.tool,args),args);
    const operation=engine.submit(spec,args,principal,a._operation || {},scopedCallback(spec,()=>tool.handler(args)));
    return {ok:true,operation};
  }
  return operationFailure(new OperationError('INVALID_ACTION','unknown operations action'));
}
