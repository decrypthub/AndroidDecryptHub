/** The transport-neutral gateway behind all existing service.sendCmd callers. */
import {createHash} from 'node:crypto';
import {join} from 'node:path';
import {sessions} from "./session_store.ts";
import {broadcast, broadcastLive} from "./live_events.ts";
import {DATA_DIR} from "./host_environment.ts";
import {type AgentSession} from "./host_types.ts";
import {freezeDeviceBinding,withDeviceScope,deviceRequestScope,verifyAgentBinding,type RuntimeAgentDeviceBinding} from './agent_scope.ts';
import {getDevices} from './device_host.ts';
import {callDeviceCapability,requireDeviceConnection} from './device_bridge.ts';
import {DeviceError,canonicalUint64,validateRuntimeAgentParams,type RuntimeAgentTarget} from './device_protocol.ts';
import {executionContext,checkpoint,detached} from './execution_context.ts';
import type {DeviceConnection} from './transport/device_transport.ts';
import {callDeviceDataCapability,openDeviceDataConnection} from './device_data.ts';
import {RuntimeLeaseStore,type LeaseIdentity,type LeaseMetadata} from './runtime_lease_store.ts';
import {unknownExecutionHint,unknownExecutionNextSteps} from './recovery_guide.ts';

function unknownControllerError(sid:string,deviceId?:string):DeviceError{
  const s=sessions.get(sid);
  const resource=s?`target:${sid}:${s.pid}:${s.uid}:${s.starttimeTicks || 'legacy'}`:`target:${sid}`;
  const msg=`controller has unconfirmed effects (UNKNOWN_EXECUTION; fail-closed, never auto-replay). Resolve explicitly with operator credential: operations(action="snapshot", resource="${resource}") -> operations(action="resolve", resource="${resource}", acknowledge=true, _operation={expectedRevision:revision, controlEpoch:epoch, hostEpoch:hostEpoch} from snapshot), then fresh snapshot + operator operations(action="release", ...) (resolve keeps owner=operator) and capture_controls(action="recover", session="${sid}", disposition="retain"|"cleanup")`;
  const err=new DeviceError('UNKNOWN_EXECUTION',msg,true);
  Object.assign(err,{
    nextSteps:unknownExecutionNextSteps({operationId:undefined,session:sid,resource,...(deviceId?{deviceId}:{})}),
  });
  return err;
}

type Controller={handle:string;epoch:string;version:string;renewalVersion:string;expiresAt:number;leaseMs:number;hostEpoch:number;controlEpoch:number;role:'ai'|'operator';unknown?:boolean;maintenanceError?:string;renewing?:Promise<boolean>;timer?:ReturnType<typeof setTimeout>};
const controllers=new Map<string,Controller>(),queues=new Map<string,Promise<unknown>>();
const leaseStore=new RuntimeLeaseStore(join(DATA_DIR,'controller-leases'));
let controllerShutdown=false;
const dataTickets=new Map<string,{ticket:string;expiresAt:number}>();
const safeReads=new Set(['ping','maps','read','list_dir','read_file']);
const reserved=new Set(['t','id','op','target','principalId','controllerId','epoch','leaseToken','operationId','operationSeq','intentFingerprint','command']);
const targetEqual=(a:RuntimeAgentTarget,b:RuntimeAgentTarget)=>Object.keys(b).every(k=>a?.[k]===b[k]);
const isTargetGone=(code?:string)=>code==='TARGET_CHANGED'||code==='TARGET_NOT_FOUND';
function preferredLeaseMs(session:AgentSession):number{
  const advertised=Number((session.controller as any)?.maxLeaseMs);
  return Number.isInteger(advertised)&&advertised>=60000&&advertised<=120000?advertised:60000;
}
function renewWindowMs(leaseMs:number):number{
  return Math.max(20000,Math.floor(leaseMs/3));
}
function scheduleControllerMaintenance(sid:string,current:Controller,busy=false){
  if(current.timer)clearTimeout(current.timer);current.timer=undefined;
  const remaining=current.expiresAt-Date.now();
  if(controllerShutdown||controllers.get(sid)!==current||current.unknown||!sessions.get(sid)?.online||remaining<=0)return;
  const windowMs=renewWindowMs(current.leaseMs);
  const delay=busy?Math.max(1,Math.min(2000,Math.floor(remaining/2))):Math.max(1,remaining-windowMs);
  current.timer=detached(()=>setTimeout(()=>{current.timer=undefined;void detached(()=>maintainRuntimeController(sid)).then(renewed=>{if(!renewed)scheduleControllerMaintenance(sid,current);}).catch(()=>{/* Maintenance records its own terminal failure or bounded busy retry. */});},delay));current.timer.unref();
}
async function runtimeTargetOffline(sid:string,reason?:string){
  const session=sessions.get(sid),wasOnline=session?.online===true;
  if(session)session.online=false;
  forgetRuntimeController(sid);(await import('./capture_service.ts')).forgetCaptureSession(sid);
  if(session&&wasOnline)broadcast('agent.close',{sessionId:session.sessionId,package:session.package,pid:session.pid,...(reason?{reason}:{})});
}
export function runtimeControlledRead(session:AgentSession,op:string,args:Record<string,unknown>):boolean{
  const c=session.controller;
  if(c?.controlledReadOps?.includes(op))return true;
  if(typeof args.action==='string'&&c?.controlledReadActions?.[op]?.includes(args.action))return true;
  const predicate=c?.controlledReadPredicates?.[op];
  return !!predicate&&typeof predicate==='object'&&Object.entries(predicate).every(([k,v])=>Object.hasOwn(args,k)&&args[k]===v);
}
function checkedResponse(result:any,expected:RuntimeAgentTarget):any{
  const wrapped=result?.result?.target?result.result:result;
  const formatInflight=(ctrl,detail)=>{
    const parts=[
      ctrl?.inflight!==undefined?`inflight=${ctrl.inflight}`:'',
      ctrl?.asyncJobs!==undefined?`asyncJobs=${ctrl.asyncJobs}`:'',
      ctrl?.cleanupRunning!==undefined?`cleanupRunning=${ctrl.cleanupRunning}`:'',
      ctrl?.state?`state=${ctrl.state}`:'',
      detail,
    ].filter(Boolean);
    return `INFLIGHT_UNRESOLVED: an earlier synchronous or async in-flight command (such as a blocking java_call or armed trace) is still executing in the target process${parts.length?` (${parts.join(', ')})`:''}; wait for it to finish, inspect java_call_result, or cold-restart the app via analyze_app(package, forceRestart=true) if the native/JNI call is wedged`;
  };
  if(result?.state==='unknown'||result?.uncertain===true)throw new DeviceError('UNKNOWN_EXECUTION','runtime may have executed; inspect its durable operation, never replay',true);
  if(result?.state==='failed'){
    const operation=wrapped?.response?.operation,business=operation?.response;
    if(wrapped?.target&&!targetEqual(wrapped.target,expected))throw new DeviceError('TARGET_CHANGED','failed Runtime receipt belongs to another process generation',result?.mayHaveExecuted===true);
    const original=(operation?.state==='failed'||operation?.state==='partial'||operation?.state==='failed-before-dispatch')&&(business?.ok===false||business?.result?.ok===false)?(business?.error??business?.result?.error):operation?.error!==undefined?operation.error:(wrapped?.response?.ok===false||wrapped?.response?.result?.ok===false)?(wrapped?.response?.error??wrapped?.response?.result?.error):wrapped?.error!==undefined?wrapped.error:business?.result?.error??undefined;
    const extractMsg=(v)=>typeof v==='string'&&v.trim()?v.trim():typeof v?.message==='string'&&v.message.trim()?v.message.trim():undefined;
    const extractCode=(v)=>typeof v?.code==='string'&&v.code.trim()?v.code.trim():typeof v==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(v)?v:undefined;
    const inferBusinessCode=(msg)=>{if(!msg)return undefined;if(/target class not (?:found|initialized)|ClassNotFoundException/i.test(msg))return 'CLASS_NOT_FOUND';if(/target (?:method|constructor) not found/i.test(msg))return 'METHOD_NOT_FOUND';if(/ambiguous target|multiple overloads/i.test(msg))return 'AMBIGUOUS_METHOD';if(/Java method already owned|Java bridge belongs to unrevoked old controller/i.test(msg))return 'RESOURCE_OWNERSHIP';return undefined;};
    const originalMessage=extractMsg(original);
    const originalCode=extractCode(original)??inferBusinessCode(originalMessage);
    const topCode=typeof result.code==='string'&&result.code.trim()?result.code.trim():typeof result.error?.code==='string'&&result.error.code.trim()?result.error.code.trim():undefined;
    const topMessage=extractMsg(result.error)??extractMsg(result.message);
    const generic=(c)=>!c||c==='DEVICE_OPERATION_FAILED'||c==='AGENT_REJECTED';
    const code=String((!generic(topCode)?topCode:originalCode)??topCode??originalCode??(originalMessage!==undefined?'AGENT_REJECTED':'DEVICE_OPERATION_FAILED'));
    const fallbackDetail=[operation?.state?`runtimeState=${operation.state}`:'',result.operationId?`deviceOp=${result.operationId}`:'',operation?.operationId?`runtimeOp=${operation.operationId}`:''].filter(Boolean).join(', ');
    const ctrl=wrapped?.response?.controller??wrapped?.controller??result?.controller;
    const bareCodeMsg=originalMessage&&originalMessage===code?undefined:originalMessage;
    const synthesized=code==='CONTROLLER_BUSY'
      ?`runtime controller is busy or retains active/residual resources from an earlier controller epoch${fallbackDetail?` (${fallbackDetail})`:''}; recover explicitly via capture_controls(action="recover", disposition="cleanup"|"retain")`
      :code==='RESOURCE_OWNERSHIP'
        ?`RESOURCE_OWNERSHIP: target resource is still owned by an unrevoked/retained previous controller epoch${fallbackDetail?` (${fallbackDetail})`:''}; recover with disposition="cleanup" via capture_controls(action="recover", disposition="cleanup") or cold-restart the target app`
        :code==='INFLIGHT_UNRESOLVED'
          ?formatInflight(ctrl,fallbackDetail)
          :undefined;
    const message=String(bareCodeMsg??(topMessage&&topMessage!==code?topMessage:undefined)??synthesized??(originalMessage!==undefined?originalMessage:undefined)??(fallbackDetail?`device runtime operation failed without detail (${fallbackDetail})`:'device runtime operation failed without underlying reason'));
    throw Object.assign(new DeviceError(code,message,false),
      {deviceOperationId:result.operationId,runtimeOperationId:operation?.operationId,mayHaveExecuted:result.mayHaveExecuted===true});
  }
  if(!targetEqual(wrapped?.target,expected))throw new DeviceError('TARGET_CHANGED','runtime response target does not match the selected generation',result?.mayHaveExecuted===true);
  const reply=wrapped.response;
  if(!reply||typeof reply.ok!=='boolean')throw new DeviceError('AGENT_INVALID_REPLY','runtime acknowledgement is not a command result',result?.mayHaveExecuted===true);
  if(!reply.ok){
    const error=reply.error,rawMsg=typeof error==='string'?error:typeof error?.message==='string'?error.message:'runtime rejected the command';
    const inferred=/Java method already owned|Java bridge belongs to unrevoked old controller/i.test(rawMsg)?'RESOURCE_OWNERSHIP':undefined;
    const code=typeof error?.code==='string'?error.code:typeof error==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(error)?error:inferred??'AGENT_REJECTED';
    const message=code==='RESOURCE_OWNERSHIP'&&rawMsg==='RESOURCE_OWNERSHIP'
      ?'RESOURCE_OWNERSHIP: target resource is still owned by an unrevoked/retained previous controller epoch; recover with disposition="cleanup" via capture_controls(action="recover", disposition="cleanup") or cold-restart the target app'
      :code==='CONTROLLER_BUSY'&&rawMsg==='CONTROLLER_BUSY'
        ?'runtime controller is busy or retains active/residual resources from an earlier controller epoch; recover explicitly via capture_controls(action="recover", disposition="cleanup"|"retain")'
        :code==='INFLIGHT_UNRESOLVED'&&rawMsg==='INFLIGHT_UNRESOLVED'
          ?formatInflight(reply?.controller,'')
          :rawMsg;
    throw new DeviceError(code,message,false);
  }
  return reply;
}
function commandResult(reply:any,op:string):any{
  const operation=reply.operation;
  if(operation){
    if(operation.state==='unknown'||operation.state==='running')throw new DeviceError('UNKNOWN_EXECUTION','runtime effect is unsettled; not replayed',true);
    if(!operation.response)throw new DeviceError('RESULT_EXPIRED','runtime result is unavailable; do not replay the effect',true);
    return operation.response;
  }
  return reply.response??{...reply,op};
}
async function contextVersions(session:AgentSession){
  const {getOperations,targetResource}=await import('./operation_host.ts');return getOperations().snapshot(targetResource(session.sessionId));
}
/** Fixed renew-only metadata path. No callback, arbitrary method or JSON role can enter it. */
export async function maintainRuntimeController(sid:string,budgetMs=15000):Promise<boolean>{
  const session=sessions.get(sid),route=session?.route,current=controllers.get(sid);
  if(controllerShutdown||!session?.online||route?.kind!=='device-runtime'||!current)return false;
  if(current.unknown)throw unknownControllerError(sid,route.target.deviceId);
  if(current.expiresAt<=Date.now())throw new DeviceError('CONTROLLER_EXPIRED','expired controller cannot be adopted or renewed');
  const windowMs=renewWindowMs(current.leaseMs);
  if(current.expiresAt-Date.now()>windowMs)return false;
  if(current.renewing)return current.renewing;
  const job=(async()=>{
    const {getOperations,targetResource}=await import('./operation_host.ts'),engine=getOperations(),resource=targetResource(sid);
    const fence={hostEpoch:current.hostEpoch,controlEpoch:current.controlEpoch,role:current.role};
    const identity:LeaseIdentity={...fence,session:sid,target:route.target,connectionId:route.connectionId,daemonInstanceId:route.daemonInstanceId,epoch:current.epoch};
    let reserved:LeaseMetadata|undefined,dispatched=false,acknowledged=false;
    try{
      engine.validateLeaseMaintenance(resource,fence);
      const base=getDevices().connectionFor({deviceId:route.target.deviceId,connectionId:route.connectionId});
      if(base.peer.bootId!==route.target.bootId||base.peer.daemonInstanceId!==route.daemonInstanceId)throw new DeviceError('TARGET_CHANGED','renewal connection generation changed');
      if(base.peer.capabilities.deniedMethods?.includes('agent.controller.renew'))throw new DeviceError('PERMISSION_DENIED','renewal permission was not granted');
      if(base.peer.capabilities.methods['agent.controller.renew']!=='write')throw new DeviceError('CAPABILITY_UNSUPPORTED','renewal is not advertised');
      const target={deviceId:base.peer.deviceId,bootId:base.peer.bootId,daemonInstanceId:base.peer.daemonInstanceId},budget=Math.max(1,Math.min(15000,budgetMs));
      const state=await base.rpc.request('device.state',{},target,undefined,budget);
      if(!Number.isSafeInteger(state?.stateRevision)||state.stateRevision<0)throw new DeviceError('DEVICE_VERSION_REQUIRED','renewal requires an observed Device state version');
      engine.validateLeaseMaintenance(resource,fence);
      const leaseMs=current.leaseMs;
      reserved=leaseStore.reserve(identity,current.renewalVersion,leaseMs);
      engine.validateLeaseMaintenance(resource,fence);
      if(controllerShutdown||controllers.get(sid)!==current)throw new DeviceError('TARGET_CHANGED','controller was closed before lease dispatch');
      dispatched=true;
      const reply=checkedResponse(await base.rpc.request('agent.controller.renew',{target:route.target,handle:current.handle,leaseMs,expectedRenewalVersion:current.renewalVersion},target,{operationId:reserved.attemptId,expectedRevision:state.stateRevision,budgetMs:budget},budget),route.target),c=reply.controller;
      if(!canonicalUint64(c?.renewalVersion)||BigInt(c.renewalVersion)!==BigInt(current.renewalVersion)+1n||!Number.isInteger(c.expiresInMs)||c.expiresInMs<1||c.expiresInMs>leaseMs)throw new DeviceError('AGENT_INVALID_REPLY','renewal acknowledgement lacks exact version/expiry',true);
      leaseStore.settle(reserved,'acknowledged',{response:{renewalVersion:c.renewalVersion,expiresInMs:c.expiresInMs}});acknowledged=true;
      engine.validateLeaseMaintenance(resource,fence);
      current.renewalVersion=c.renewalVersion;current.expiresAt=Date.now()+c.expiresInMs;delete current.maintenanceError;scheduleControllerMaintenance(sid,current);return true;
    }catch(error){
      const code=(error as {code?:string}).code??'LEASE_METADATA_FAILED';
      let uncertain=(error as {uncertain?:boolean}).uncertain===true||dispatched&&!acknowledged&&!(error instanceof DeviceError);
      if(reserved&&!acknowledged){try{leaseStore.settle(reserved,uncertain?'unknown':'rejected',{error:{code,uncertain}});}catch{uncertain ||= dispatched;}}
      if(uncertain){current.unknown=true;if(current.timer)clearInterval(current.timer);}
      const retryable=!uncertain&&['LEASE_MAINTENANCE_BUSY','OPERATION_RUNNING','STALE_REVISION','DEVICE_OFFLINE','AGENT_TIMEOUT'].includes(code)&&current.expiresAt>Date.now();
      if(retryable)scheduleControllerMaintenance(sid,current,true);
      else{current.maintenanceError=code;if(current.timer)clearTimeout(current.timer);current.timer=undefined;}
      if(isTargetGone(code))await runtimeTargetOffline(sid,code);
      throw error;
    }
  })();
  current.renewing=job;try{return await job;}finally{if(current.renewing===job)delete current.renewing;}
}
async function mutate(method:string,params:any,session:AgentSession,budget:number){
  const ctx=executionContext.getStore();
  if(!ctx?.operationId||ctx.connectionOnly||ctx.securityOnly)throw new DeviceError('OPERATION_REQUIRED','runtime effects require the shared Host operation owner');
  const {getOperations}=await import('./operation_host.ts');
  if(getOperations().getOperation(ctx.operationId).mode!=='write')throw new DeviceError('OPERATION_REQUIRED','an analysis/read operation cannot dispatch a controller-only effect; observe and submit a write intent');
  checkpoint(session.sessionId);
  const route=session.route;if(route?.kind!=='device-runtime')throw new DeviceError('TARGET_CHANGED','not an authenticated runtime route');
  // This read observes the version for this exact step. A rejected CAS is never retried/refreshed.
  const state=await callDeviceCapability('device.state',{},route.serial,{budgetMs:budget});
  const revision=state?.stateRevision;
  if(!Number.isSafeInteger(revision)||revision<0)throw new DeviceError('DEVICE_VERSION_REQUIRED','device did not provide an observed state revision');
  return callDeviceCapability(method,params,route.serial,{expectedRevision:revision,budgetMs:budget});
}
async function ensureController(session:AgentSession,budget:number):Promise<Controller>{
  if(controllerShutdown)throw new DeviceError('HOST_CLOSED','Host is shutting down; no controller effects are accepted');
  const route=session.route;if(route?.kind!=='device-runtime')throw new DeviceError('TARGET_CHANGED','runtime route required');
  const version=await contextVersions(session);let current=controllers.get(session.sessionId);
  if(current?.unknown)throw unknownControllerError(session.sessionId,route.target.deviceId);
  if(current&&(current.hostEpoch!==version.hostEpoch||current.controlEpoch!==version.epoch))throw new DeviceError('STALE_CONTROL','Host control changed; the old runtime handle cannot be silently reused');
  if(current&&current.expiresAt<=Date.now())throw new DeviceError('CONTROLLER_EXPIRED','controller lease expired; observe and explicitly recover via capture_controls(action="recover") without restarting the target');
  if(current&&current.expiresAt-Date.now()<=renewWindowMs(current.leaseMs)){
    await maintainRuntimeController(session.sessionId,budget);
  }
  if(current)return current;
  const leaseMs=preferredLeaseMs(session);
  const status=checkedResponse(await callDeviceCapability('agent.controller.status',{target:route.target},route.serial,{budgetMs:budget}),route.target).controller;
  if(!canonicalUint64(status?.controllerVersion))throw new DeviceError('AGENT_INVALID_REPLY','controller status lacks canonical observed version');
  let reply:any;
  try{
    reply=checkedResponse(await mutate('agent.controller.claim',{target:route.target,leaseMs,expectedControllerVersion:status.controllerVersion},session,budget),route.target);
  }catch(error){
    if((error as {code?:string}).code==='CONTROLLER_BUSY'){
      const detail=`state=${status.state??'unknown'}, epoch=${status.epoch??'?'}, expiresInMs=${status.expiresInMs??0}, inflight=${status.inflight??0}, unknown=${status.unknown===true}${status.resourceVersion!==undefined?`, resourceVersion=${status.resourceVersion}`:''}`;
      throw Object.assign(new DeviceError('CONTROLLER_BUSY',`runtime controller cannot be claimed (${detail}); active lease or retained residual resources from an earlier controller epoch remain — recover via capture_controls(action="recover", session="${session.sessionId}", disposition="cleanup"|"retain")`,false),{controller:status,deviceOperationId:(error as any).deviceOperationId,runtimeOperationId:(error as any).runtimeOperationId});
    }
    throw error;
  }
  const c=reply.controller;
  if(!/^[a-f0-9]{64}$/.test(c?.handle??'')||!canonicalUint64(c?.epoch)||!canonicalUint64(c?.controllerVersion)||!canonicalUint64(c?.renewalVersion))throw new DeviceError('AGENT_INVALID_REPLY','controller claim acknowledgement is incomplete',true);
  const role=executionContext.getStore()?.principalRole;
  if(role!=='ai'&&role!=='operator')throw new DeviceError('OPERATION_REQUIRED','controller owner must come from the actual Host execution context',true);
  current={handle:c.handle,epoch:c.epoch,version:c.controllerVersion,renewalVersion:c.renewalVersion,expiresAt:Date.now()+Math.min(leaseMs,Number(c.expiresInMs)||leaseMs),leaseMs,hostEpoch:version.hostEpoch,controlEpoch:version.epoch,role};
  controllers.set(session.sessionId,current);
  // A running Host may maintain its own lease, but never re-claim/adopt after expiry or an
  // unknown. Renewal is a separately fenced, durable single metadata slot, not a business row.
  scheduleControllerMaintenance(session.sessionId,current);return current;
}
export async function claimRuntimeController(sid:string):Promise<any>{
  const s=sessions.get(sid),r=s?.route;if(!s||r?.kind!=='device-runtime')throw new DeviceError('TARGET_REQUIRED','select an authenticated Device runtime session');
  return withDeviceScope({deviceId:r.target.deviceId,connectionId:r.connectionId,package:s.package,session:sid,...(r.serial?{serial:r.serial}:{})},async()=>{const c=await ensureController(s,15000);return{ok:true,session:sid,controller:{epoch:c.epoch,expiresAt:c.expiresAt,hostEpoch:c.hostEpoch,controlEpoch:c.controlEpoch,heldByThisHost:true}};}).catch(async error=>{if(isTargetGone((error as {code?:string}).code))await runtimeTargetOffline(sid,(error as {code?:string}).code);throw error;});
}
/** Explicit observe-and-recover path for an expired (non-unknown) controller lease so analysis continues without killing the target. */
export async function recoverRuntimeController(sid:string,disposition:'retain'|'cleanup'='retain'):Promise<any>{
  if(controllerShutdown)throw new DeviceError('HOST_CLOSED','Host is shutting down; no controller effects are accepted');
  const s=sessions.get(sid),r=s?.route;if(!s||r?.kind!=='device-runtime')throw new DeviceError('TARGET_REQUIRED','select an authenticated Device runtime session');
  if(disposition!=='retain'&&disposition!=='cleanup')throw new DeviceError('INVALID_ARGUMENT','disposition must be retain or cleanup');
  const existing=controllers.get(sid);
  if(existing?.unknown)throw unknownControllerError(sid,r.target.deviceId);
  return withDeviceScope({deviceId:r.target.deviceId,connectionId:r.connectionId,package:s.package,session:sid,...(r.serial?{serial:r.serial}:{})},async()=>{
    await verifyAgentBinding(s);
    const version=await contextVersions(s);
    const role=executionContext.getStore()?.principalRole;
    if(role!=='ai'&&role!=='operator')throw new DeviceError('OPERATION_REQUIRED','controller recovery requires an authenticated Host execution context',true);
    const leaseMs=preferredLeaseMs(s);
    const status=checkedResponse(await callDeviceCapability('agent.controller.status',{target:r.target},r.serial,{budgetMs:15000}),r.target).controller;
    if(!canonicalUint64(status?.controllerVersion))throw new DeviceError('AGENT_INVALID_REPLY','controller status lacks canonical observed version');
    const hasResourceVersion=canonicalUint64(status?.resourceVersion);
    const needRecover=hasResourceVersion||(status?.state!=='idle'&&status?.state!=='unowned');
    if(needRecover&&!hasResourceVersion)throw new DeviceError('AGENT_INVALID_REPLY','controller recovery requires an observed resourceVersion');
    const reply=needRecover
      ? checkedResponse(await mutate('agent.controller.recover',{target:r.target,observedControllerVersion:status.controllerVersion,observedResourceVersion:status.resourceVersion,acknowledge:true,disposition,leaseMs},s,15000),r.target)
      : checkedResponse(await mutate('agent.controller.claim',{target:r.target,leaseMs,expectedControllerVersion:status.controllerVersion},s,15000),r.target);
    const c=reply.controller;
    if(!/^[a-f0-9]{64}$/.test(c?.handle??'')||!canonicalUint64(c?.epoch)||!canonicalUint64(c?.controllerVersion)||!canonicalUint64(c?.renewalVersion))throw new DeviceError('AGENT_INVALID_REPLY','controller recovery acknowledgement is incomplete',true);
    forgetRuntimeController(sid);
    const next:Controller={handle:c.handle,epoch:c.epoch,version:c.controllerVersion,renewalVersion:c.renewalVersion,expiresAt:Date.now()+Math.min(leaseMs,Number(c.expiresInMs)||leaseMs),leaseMs,hostEpoch:version.hostEpoch,controlEpoch:version.epoch,role};
    controllers.set(sid,next);
    scheduleControllerMaintenance(sid,next);
    return{ok:true,session:sid,recovered:true,disposition,method:needRecover?'agent.controller.recover':'agent.controller.claim',controller:{epoch:next.epoch,expiresAt:next.expiresAt,leaseMs:next.leaseMs,hostEpoch:next.hostEpoch,controlEpoch:next.controlEpoch,heldByThisHost:true}};
  }).catch(async error=>{if(isTargetGone((error as {code?:string}).code))await runtimeTargetOffline(sid,(error as {code?:string}).code);throw error;});
}
export interface SessionControlHealth {
  state: 'ready' | 'control_held' | 'unknown_execution' | 'stale_controller' | 'controller_expired';
  writableByAi: boolean;
  blockingResource?: string;
  blockingOperationId?: string;
  controllerHeldByHost: boolean;
  controllerEpoch?: string;
  expiresInMs?: number;
  hint?: string;
  recoveryStep?: { goal: string; tool: string; arguments: Record<string, unknown> };
}

/** Zero-RPC read-only preflight inspection of Host control locks and cached Runtime controller state. */
export function inspectSessionControlHealth(
  sid: string,
  snapshotResource?: (resource: string) => {
    owner: 'ai' | 'operator';
    revision: number;
    epoch: number;
    hostEpoch: number;
    paused?: boolean;
    uncertain?: string;
    unknown?: string;
    uncertainOperations?: string[];
    uncertainResources?: Array<{ resource: string; operationId: string }>;
  },
): SessionControlHealth {
  const s = sessions.get(sid);
  const current = controllers.get(sid);
  const now = Date.now();
  const base = {
    controllerHeldByHost: !!current,
    ...(current?.epoch ? { controllerEpoch: current.epoch } : {}),
    ...(current ? { expiresInMs: Math.max(0, current.expiresAt - now) } : {}),
  };
  const targetRes = s ? `target:${sid}:${s.pid}:${s.uid}:${s.starttimeTicks || 'legacy'}` : `target:${sid}`;
  if (snapshotResource) {
    const resources = ['host'];
    if (s?.route?.kind === 'device-runtime') {
      const devId = s.route.target.deviceId.toLowerCase();
      resources.push(`device:${devId}`, `app:${devId}:${s.route.target.package}`);
    }
    resources.push(targetRes);
    for (const res of resources) {
      const snap = snapshotResource(res);
      const unknownOp = snap.uncertain ?? snap.unknown ?? snap.uncertainOperations?.[0] ?? snap.uncertainResources?.[0]?.operationId;
      if (unknownOp) {
        return {
          ...base,
          state: 'unknown_execution',
          writableByAi: false,
          blockingResource: res,
          blockingOperationId: unknownOp,
          hint: `Resource "${res}" is quarantined in UNKNOWN_EXECUTION (operation ${unknownOp}); inspect the operation and resolve explicitly with operator credential before issuing new writes.`,
          recoveryStep: {
            goal: `Inspect quarantined operation ${unknownOp} on ${res} before resolving`,
            tool: 'operations',
            arguments: { action: 'get', id: unknownOp, includeResult: true },
          },
        };
      }
      if (snap.owner === 'operator' || snap.paused === true) {
        const reason = snap.owner === 'operator' ? 'Operator holds control' : 'AI writes are paused';
        return {
          ...base,
          state: 'control_held',
          writableByAi: false,
          blockingResource: res,
          hint: `${reason} on "${res}" (CONTROL_HELD); release/resume via \`adh control release --resource "${res}"\` (or operations(action="release"|"resume") with operator token) before AI writes.`,
          recoveryStep: {
            goal: `Inspect control snapshot on ${res} (release via \`adh control release --resource "${res}"\`)`,
            tool: 'operations',
            arguments: { action: 'snapshot', resource: res },
          },
        };
      }
    }
    if (current?.unknown) {
      return {
        ...base,
        state: 'unknown_execution',
        writableByAi: false,
        blockingResource: targetRes,
        hint: `Cached runtime controller for ${sid} has unconfirmed effects (UNKNOWN_EXECUTION); resolve "${targetRes}" with operator credential, then run capture_controls(action="recover", session="${sid}").`,
        recoveryStep: {
          goal: `Snapshot ${targetRes} before operator resolve + capture_controls(action="recover")`,
          tool: 'operations',
          arguments: { action: 'snapshot', resource: targetRes },
        },
      };
    }
    const tSnap = snapshotResource(targetRes);
    if (current && (current.hostEpoch !== tSnap.hostEpoch || current.controlEpoch !== tSnap.epoch)) {
      return {
        ...base,
        state: 'stale_controller',
        writableByAi: false,
        blockingResource: targetRes,
        hint: `Cached runtime controller handle on ${sid} predates a Host control epoch change (STALE_CONTROL); call capture_controls(action="recover", session="${sid}", disposition="retain") before the next write.`,
        recoveryStep: {
          goal: 'Re-synchronize stale runtime controller handle without restarting target',
          tool: 'capture_controls',
          arguments: { action: 'recover', session: sid, ...(s?.package ? { package: s.package } : {}), disposition: 'retain' },
        },
      };
    }
  } else if (current?.unknown) {
    return {
      ...base,
      state: 'unknown_execution',
      writableByAi: false,
      blockingResource: targetRes,
      hint: `Cached runtime controller for ${sid} is in UNKNOWN_EXECUTION.`,
    };
  }
  if (current && current.expiresAt <= now) {
    return {
      ...base,
      state: 'controller_expired',
      writableByAi: false,
      blockingResource: targetRes,
      hint: `Runtime controller lease on ${sid} expired (CONTROLLER_EXPIRED); call capture_controls(action="recover", session="${sid}", disposition="retain") to resume without restarting the target.`,
      recoveryStep: {
        goal: 'Recover expired runtime controller lease without restarting target',
        tool: 'capture_controls',
        arguments: { action: 'recover', session: sid, ...(s?.package ? { package: s.package } : {}), disposition: 'retain' },
      },
    };
  }
  return { ...base, state: 'ready', writableByAi: true };
}
export function runtimeControllerView(sid:string){const c=controllers.get(sid);return{heldByThisHost:!!c,expiresAt:c?.expiresAt,epoch:c?.epoch,unknown:c?.unknown===true,...(c?.maintenanceError?{maintenanceError:c.maintenanceError}:{})};}
export function forgetRuntimeController(sid:string){const c=controllers.get(sid);if(c?.timer)clearInterval(c.timer);controllers.delete(sid);for(const key of dataTickets.keys())if(JSON.parse(key)[0]===sid)dataTickets.delete(key);}
function controllerMatchesResource(sid:string,resource:string):boolean{
  const resLower=resource.toLowerCase();
  const s=sessions.get(sid);
  const targetKey=s?`target:${sid}:${s.pid}:${s.uid}:${s.starttimeTicks || 'legacy'}`:`target:${sid}`;
  const route=s?.route?.kind==='device-runtime'?s.route:undefined;
  const devLower=route?.target.deviceId.toLowerCase();
  return resource==='host'||resource===targetKey||resource===`target:${sid}`||
    (route!==undefined&&(resLower===`device:${devLower}`||resLower===`app:${devLower}:${route.target.package.toLowerCase()}`));
}
/** Clear in-memory unknown quarantine on controllers covered by an explicitly operator-resolved
 * control resource so the caller can subsequently run capture_controls(action="recover") or claim
 * a fresh lease without killing the target process. Never clears healthy leases or replays writes. */
export function clearResolvedRuntimeController(resource:string):number{
  let cleared=0;
  for(const [sid,current] of [...controllers.entries()]){
    if(!current.unknown)continue;
    if(controllerMatchesResource(sid,resource)){forgetRuntimeController(sid);cleared++;}
  }
  return cleared;
}
/** After an explicit operator control release, drop offline/expired/unknown cached controllers
 * covered by `resource` and report any live online controllers whose cached hostEpoch/controlEpoch
 * is now stale so callers immediately know to run capture_controls(action="recover"). */
export function inspectReleasedRuntimeControllers(resource:string,epochs:{hostEpoch?:number;controlEpoch?:number}):{cleared:number;staleControllers:Array<{session:string;package:string;pid:number;role:string;expiresInMs:number;hint:string}>}{
  let cleared=0;
  const staleControllers:Array<{session:string;package:string;pid:number;role:string;expiresInMs:number;hint:string}>=[];
  const now=Date.now();
  for(const [sid,current] of [...controllers.entries()]){
    if(!controllerMatchesResource(sid,resource))continue;
    const s=sessions.get(sid);
    if(current.unknown||!s?.online||current.expiresAt<=now){
      forgetRuntimeController(sid);
      cleared++;
      continue;
    }
    const hostStale=typeof epochs.hostEpoch==='number'&&current.hostEpoch!==epochs.hostEpoch;
    const ctrlStale=resource!=='host'&&typeof epochs.controlEpoch==='number'&&current.controlEpoch!==epochs.controlEpoch;
    if(hostStale||ctrlStale){
      staleControllers.push({
        session:sid,
        package:s.package,
        pid:s.pid,
        role:current.role,
        expiresInMs:Math.max(0,current.expiresAt-now),
        hint:`Call capture_controls(action="recover", session="${sid}", disposition="retain") (or \`adh control recover --session ${sid} --disposition retain\`) before the next AI write on this session.`,
      });
    }
  }
  return {cleared,staleControllers};
}
/** Best-effort exact owned cleanup, never recovery/adoption and never a forced unknown clear. */
export async function releaseRuntimeControllers():Promise<{session:string;released:boolean;code?:string}[]>{
  controllerShutdown=true;
  const {getOperations,targetResource}=await import('./operation_host.ts'),engine=getOperations();
  const rows:{session:string;released:boolean;code?:string}[]=[];
  for(const [sid,current]of controllers){
    if(current.timer)clearInterval(current.timer);
    try{
      if(current.unknown||current.renewing||queues.has(sid))throw new DeviceError('UNKNOWN_OR_INFLIGHT','unconfirmed/in-flight owner was left for explicit inspection');
      const session=sessions.get(sid),route=session?.route;if(!session?.online||route?.kind!=='device-runtime')throw new DeviceError('TARGET_OFFLINE','owned route is no longer online');
      const resource=targetResource(sid),fence={hostEpoch:current.hostEpoch,controlEpoch:current.controlEpoch,role:current.role};
      engine.validateLeaseMaintenance(resource,fence);
      const snapshot=engine.snapshot(resource);if(snapshot.active||engine.snapshot('host').active||engine.snapshot('device:'+route.target.deviceId).active)throw new DeviceError('OPERATION_RUNNING','an active Host owner was not interrupted for shutdown cleanup');
      const result=await engine.execute({name:'runtime-controller-release',mode:'write',session:sid},{session:sid,cleanup:'owned-only'},
        {role:current.role,id:'host-controller-owner',source:'host-shutdown'},
        {expectedRevision:snapshot.revision,controlEpoch:snapshot.epoch,hostEpoch:snapshot.hostEpoch},()=>withDeviceScope({deviceId:route.target.deviceId,connectionId:route.connectionId,package:session.package,session:sid,...(route.serial?{serial:route.serial}:{})},async()=>{
          await verifyAgentBinding(session);
          const status=checkedResponse(await callDeviceCapability('agent.controller.status',{target:route.target},route.serial,{budgetMs:3000}),route.target).controller;
          if(status?.epoch!==current.epoch||!canonicalUint64(status.controllerVersion))throw new DeviceError('CONTROLLER_CHANGED','observed owner does not match this exact acquired epoch');
          return checkedResponse(await mutate('agent.controller.release',{target:route.target,handle:current.handle,expectedControllerVersion:status.controllerVersion,cleanup:'owned-only'},session,3000),route.target);
        }));
      if(result.state!=='succeeded'){if(result.state==='unknown')current.unknown=true;throw new DeviceError(result.error?.code??'RELEASE_FAILED','owned release was not confirmed',result.state==='unknown');}
      forgetRuntimeController(sid);rows.push({session:sid,released:true});
    }catch(error){rows.push({session:sid,released:false,code:(error as {code?:string}).code??'RELEASE_FAILED'});}
  }
  return rows;
}
/** Trusted Host-only delegation. Never serialize this return value into a task, UI or MCP. */
export async function getRuntimeControllerDelegation(sid:string):Promise<{target:Readonly<RuntimeAgentTarget>;handle:string;epoch:string;base:DeviceConnection}>{
  const s=sessions.get(sid),r=s?.route;if(!s||r?.kind!=='device-runtime')throw new DeviceError('TARGET_REQUIRED','authenticated runtime session required');
  return withDeviceScope({deviceId:r.target.deviceId,connectionId:r.connectionId,package:s.package,session:sid,...(r.serial?{serial:r.serial}:{})},async()=>{
    await verifyAgentBinding(s);const owner=await ensureController(s,15000);return{target:r.target,handle:owner.handle,epoch:owner.epoch,base:getDevices().connectionFor({deviceId:r.target.deviceId,connectionId:r.connectionId})};
  });
}
export async function callRuntimeOwnedDevice(method:string,args:Record<string,unknown>,sid:string,budgetMs=15000):Promise<any>{
  if(Object.hasOwn(args,'handle')||Object.hasOwn(args,'target'))throw new DeviceError('INVALID_ARGUMENT','owned Device call cannot override its runtime delegation');
  const d=await getRuntimeControllerDelegation(sid),s=sessions.get(sid)!,r=s.route!;
  if(r.kind!=='device-runtime')throw new DeviceError('TARGET_CHANGED','runtime route changed');
  return withDeviceScope({deviceId:d.target.deviceId,connectionId:r.connectionId,package:d.target.package,session:sid,...(r.serial?{serial:r.serial}:{})},()=>mutate(method,{...args,target:d.target,handle:d.handle},s,budgetMs));
}
export async function readRuntimeOwnedBulk(sid:string,source:'file'|'trace',resourceId:string,fields:Record<string,unknown>,budgetMs=15000):Promise<any>{
  const s=sessions.get(sid),r=s?.route,owner=controllers.get(sid);
  if(!s||r?.kind!=='device-runtime'||!owner||owner.unknown||owner.expiresAt<=Date.now())throw new DeviceError('CONTROLLER_REQUIRED','owned bulk reads require this Host current controller, never a borrowed handle');
  return withDeviceScope({deviceId:r.target.deviceId,connectionId:r.connectionId,package:r.target.package,session:sid,...(r.serial?{serial:r.serial}:{})},async()=>{
  const version=await contextVersions(s);if(version.epoch!==owner.controlEpoch||version.hostEpoch!==owner.hostEpoch)throw new DeviceError('STALE_CONTROL','Host control changed before bulk authorization');
  const base=getDevices().connectionFor({deviceId:r.target.deviceId,connectionId:r.connectionId}),data=await openDeviceDataConnection(base);
  const key=JSON.stringify([sid,source,resourceId,data.id]);let ticket=dataTickets.get(key);
  const identity=source==='file'?{transferId:resourceId}:{traceId:resourceId};
  const authorize=async()=>{
    const result=await callDeviceCapability('agent.bulk.authorize',{target:r.target,handle:owner.handle,source,...identity},r.serial,{budgetMs});
    if(!targetEqual(result?.target,r.target)||!/^[a-f0-9]{64}$/.test(result?.dataTicket??'')||!Number.isInteger(result.expiresInMs)||result.expiresInMs<1||result.expiresInMs>30000)throw new DeviceError('AGENT_INVALID_REPLY','bulk authorization ticket is invalid');
    ticket={ticket:result.dataTicket,expiresAt:Date.now()+result.expiresInMs};if(dataTickets.size>=128)dataTickets.delete(dataTickets.keys().next().value!);dataTickets.set(key,ticket);
  };
  if(!ticket||ticket.expiresAt<=Date.now()+1000)await authorize();
  for(let attempt=0;attempt<2;attempt++){
    try{return checkedResponse(await callDeviceDataCapability('agent.bulk.read',{...fields,target:r.target,source,...identity,dataTicket:ticket!.ticket},base,budgetMs),r.target);}
    catch(error){if(attempt||!['DATA_TICKET_EXPIRED','DATA_BUDGET_EXHAUSTED'].includes((error as {code?:string}).code??''))throw error;dataTickets.delete(key);await authorize();}
  }
  throw new DeviceError('DATA_TICKET_EXPIRED','read delegation could not be renewed');
  });
}
export async function sendRuntimeCommand(session:AgentSession,op:string,args:Record<string,unknown>,timeoutMs:number):Promise<any>{
  const route=session.route;if(route?.kind!=='device-runtime')throw new DeviceError('TARGET_CHANGED','not a Device runtime session');
  if(!op||Object.keys(args).some(k=>reserved.has(k)))throw new DeviceError('INVALID_ARGUMENT','command args cannot override the runtime/controller envelope');
  if(op==='capture_drain'||op==='events_read')throw new DeviceError('UNSUPPORTED_AGENT_OPERATION','shared POP is removed; use independent bulk data');
  if(op==='qbdi_read'&&args.release!==true&&args.release!=='true')args={...args,release:false};
  // New traces always stay in the bounded owner store; a control acknowledgement is a
  // descriptor, never an unbounded instruction array. Existing Host workflows drain bulk.
  if(op==='qbdi_trace')args={...args,paged:'true'};
  const requestBytes=Buffer.byteLength(JSON.stringify({target:route.target,op,args}));
  if(requestBytes>Math.min(Number(session.caps?.limits?.maxRequestBytes)||65536,163840))throw new DeviceError('FRAME_LIMIT','runtime command exceeds negotiated request budget');
  const run=async()=>withDeviceScope({deviceId:route.target.deviceId,connectionId:route.connectionId,package:route.target.package,session:session.sessionId,...(route.serial?{serial:route.serial}:{})},async()=>{
    await verifyAgentBinding(session);checkpoint(session.sessionId);const budget=Math.max(1,Math.min(60000,timeoutMs,executionContext.getStore()?.remainingMs?.()??60000));
    if(op==='qbdi_read'&&args.release===false){
      const traceId=String(args.traceId??''),offset=String(args.offset??0),limit=Number(args.limit??128);
      const format=args.format===undefined?undefined:String(args.format);
      if(format!==undefined&&format!=='json'&&format!=='bin')throw new DeviceError('INVALID_ARGUMENT','trace bulk format must be json or bin');
      const maxLimit=format==='bin'?4096:128;
      if(!canonicalUint64(traceId)||!canonicalUint64(offset)||!Number.isInteger(limit)||limit<1||limit>maxLimit)throw new DeviceError('INVALID_ARGUMENT',`trace bulk requires an explicit trace id, offset and limit 1..${maxLimit}`);
      const reply=await readRuntimeOwnedBulk(session.sessionId,'trace',traceId,{offset,limit,...(format?{format}:{})},budget);
      const numeric=(v:unknown)=>{const n=Number(v);if(!Number.isSafeInteger(n)||n<0)throw new DeviceError('AGENT_INVALID_REPLY','legacy trace adapter cannot round a uint64 value');return n;};
      return {...reply,op:'qbdi_read',sourceOp:'bulk_read',traceId:numeric(reply.traceId),offset:numeric(reply.offset),total:numeric(reply.total),nextOffset:numeric(reply.nextOffset)};
    }
    if(safeReads.has(op)){
      if(!session.caps?.ops?.includes(op))throw new DeviceError('UNSUPPORTED_AGENT_OPERATION','Agent did not advertise this safe read');
      if(op==='read'&&session.controller?.protocol==='adh.controller/1'){
          if(args.via!==undefined&&args.via!=='auto')throw new DeviceError('UNSUPPORTED_MEMORY_BACKEND','negotiated memory bulk does not advertise a per-read backend override; use an explicit controlled mem_backend intent instead of silently changing semantics');
        const base=getDevices().connectionFor({deviceId:route.target.deviceId,connectionId:route.connectionId});
        const reqSize=Number(args.size);
        if(Number.isInteger(reqSize)&&reqSize>65536&&reqSize<=1048576&&typeof args.addr==='string'&&/^(?:0[xX])?[a-fA-F0-9]{1,16}$/.test(args.addr)){
          const startAddr=BigInt(args.addr.startsWith('0x')||args.addr.startsWith('0X')?args.addr:'0x'+args.addr);
          const parts:Buffer[]=[];
          let totalRead=0,chunks=0,firstAddrText=startAddr.toString(16);
          const chunkMax=65536;
          while(totalRead<reqSize){
            checkpoint(session.sessionId);
            const want=Math.min(chunkMax,reqSize-totalRead);
            const curAddr='0x'+(startAddr+BigInt(totalRead)).toString(16);
            try{
              const part=checkedResponse(await callDeviceDataCapability('agent.bulk.read',{target:route.target,source:'memory',addr:curAddr,size:want},base,budget),route.target);
              if(chunks===0&&typeof part.addr==='string'&&part.addr)firstAddrText=part.addr;
              const buf=typeof part.b64==='string'?Buffer.from(part.b64,'base64'):Buffer.alloc(0);
              if(buf.length===0)break;
              parts.push(buf);totalRead+=buf.length;chunks++;
              if(buf.length<want)break;
            }catch(err:any){
              if(chunks>0&&/MEMORY_UNREADABLE|unreadable/i.test(String(err?.message??err)))break;
              throw err;
            }
          }
          const combined=Buffer.concat(parts);
          return {ok:true,source:'memory',op:'read',sourceOp:'bulk_read',addr:firstAddrText,read:combined.length,size:combined.length,requested:reqSize,short:combined.length<reqSize,complete:combined.length===reqSize,chunks,consistency:'live-nonatomic',b64:combined.toString('base64')};
        }
        const reply=checkedResponse(await callDeviceDataCapability('agent.bulk.read',{target:route.target,source:'memory',addr:args.addr,size:args.size},base,budget),route.target);
        return {...reply,op:'read',sourceOp:'bulk_read'};
      }
      return checkedResponse(await callDeviceCapability('agent.request.read',{target:route.target,op,args},route.serial,{budgetMs:budget}),route.target);
    }
    if(!session.controller?.controlledOps?.includes(op))throw new DeviceError('UNSUPPORTED_AGENT_OPERATION','Agent did not advertise this controlled operation');
    const pure=runtimeControlledRead(session,op,args);
    let owner=controllers.get(session.sessionId);
    if(pure){if(!owner||owner.expiresAt<=Date.now())throw new DeviceError('CONTROLLER_REQUIRED','controlled reads require a current explicitly acquired controller handle');}
    else owner=await ensureController(session,budget);
    const method=pure?'agent.request.controlledRead':'agent.request.write',params={target:route.target,handle:owner!.handle,op,args};
    try{const wrapped=pure?await callDeviceCapability(method,params,route.serial,{budgetMs:budget}):await mutate(method,params,session,budget);return commandResult(checkedResponse(wrapped,route.target),op);}
    catch(error){if((error as {uncertain?:boolean}).uncertain&&!pure){owner!.unknown=true;if(owner!.timer)clearInterval(owner!.timer);}throw error;}
  }).catch(async error=>{if(isTargetGone((error as {code?:string}).code))await runtimeTargetOffline(session.sessionId,(error as {code?:string}).code);throw error;});
  // The independent bulk plane must not sit behind a Host control queue (nor block ping/status
  // behind a slow memory/trace reader). Its own RPC/window budgets provide backpressure.
  if(op==='read'&&session.controller?.protocol==='adh.controller/1'||op==='qbdi_read'&&args.release===false)return run();
  const previous=queues.get(session.sessionId)??Promise.resolve(),job=previous.catch(()=>{}).then(run);
  queues.set(session.sessionId,job);try{return await job;}finally{if(queues.get(session.sessionId)===job)queues.delete(session.sessionId);}
}
export async function refreshRuntimeSessions(pkg?:string,connection?:DeviceConnection):Promise<AgentSession[]>{
  const scope=deviceRequestScope(),selected=pkg??scope?.package;
  if(!selected)return [];
  const c=connection??await requireDeviceConnection(scope?.serial);
  // Signed hello.info contains the device.info envelope; hardware facts are its nested info.
  const info=c.peer.info?.info&&typeof c.peer.info.info==='object'?c.peer.info.info:{};
  if(c.peer.capabilities.deniedMethods?.includes('agent.routes'))throw new DeviceError('PERMISSION_DENIED','device connection denies runtime discovery');
  if(c.peer.capabilities.methods['agent.routes']!=='read')throw new DeviceError('CAPABILITY_UNSUPPORTED','device does not advertise runtime routes; explicit legacy mode is separate');
  const result=await c.rpc.request('agent.routes',{package:selected},{deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId});
  if(!Array.isArray(result?.routes))throw new DeviceError('AGENT_INVALID_REPLY','device runtime routes are not a list');
  if(result.routes.length>32)throw new DeviceError('FRAME_LIMIT','runtime route count exceeds bound');
  const active=new Set<string>(),out:AgentSession[]=[];
  for(const row of result.routes){
    validateRuntimeAgentParams('agent.request.read',{target:row.target,op:'ping',args:{}},c.peer);const target=Object.freeze({...row.target}) as Readonly<RuntimeAgentTarget>;
    if(target.package!==selected)throw new DeviceError('TARGET_CHANGED','route belongs to another selected app');
    const key=createHash('sha256').update(JSON.stringify([target.deviceId,target.bootId,target.agentInstanceId,c.id])).digest('hex').slice(0,24),sid='r_'+key;active.add(sid);
    let session=sessions.get(sid),created=false;
    if(session&&(session.route?.kind!=='device-runtime'||!targetEqual(session.route.target,target))){await runtimeTargetOffline(sid);throw new DeviceError('TARGET_CHANGED','discovery changed an existing Agent generation; no automatic rebinding');}
    if(!session){
      const binding:RuntimeAgentDeviceBinding={kind:'device-runtime',package:target.package,deviceId:target.deviceId,connectionId:c.id,bootId:target.bootId,daemonInstanceId:c.peer.daemonInstanceId,serial:c.serial,verifiedAt:Date.now(),assurance:'authenticated-device-runtime',target,process:{pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks,name:target.process}};
      session={sessionId:sid,pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks,package:target.package,process:target.process,abi:'?',android:'?',sdk:0,entry:'device-runtime',agentVer:String(row.agentVer??'negotiated'),connectedAt:Date.now(),lastSeen:Date.now(),online:true,mapsCount:0,regionsSample:[]};
      Object.defineProperty(session,'route',{value:Object.freeze({kind:'device-runtime',target,connectionId:c.id,daemonInstanceId:c.peer.daemonInstanceId,serial:c.serial}),enumerable:true});
      Object.defineProperty(session,'deviceBinding',{value:freezeDeviceBinding(binding),enumerable:true});sessions.set(sid,session);created=true;
    }
    session.abi=typeof row.agentAbi==='string'&&row.agentAbi?row.agentAbi:typeof info.abi==='string'?info.abi:'?';session.android=typeof info.android==='string'?info.android:'?';session.sdk=Number.isSafeInteger(info.sdk)&&info.sdk>0?info.sdk:0;
    if(row.earlyPlan!==undefined)session.earlyPlan=row.earlyPlan;
    session.online=true;session.lastSeen=Date.now();session.controller=row.controller;session.bulk=row.bulk;session.caps={ops:[...new Set([...(row.readOps??[]),...(row.controller?.controlledOps??[])])] as string[],limits:row.limits??{}};out.push(session);
    if(created)broadcast('agent.hello',session);else broadcastLive('agent.caps',{sessionId:sid,caps:session.caps});
  }
  // A bounded route probe can omit a busy process. Only a complete discovery (or a
  // direct liveness check returning TARGET_NOT_FOUND / TARGET_CHANGED) is authoritative absence.
  const unavailable=Array.isArray(result.unavailable)?result.unavailable:[];
  const procComplete=result.complete===true||result.processSnapshotComplete===true;
  for(const s of sessions.values())if(s.route?.kind==='device-runtime'&&s.route.connectionId===c.id&&s.package===selected&&!active.has(s.sessionId)){
    const transient=unavailable.some((row:any)=>row?.target?targetEqual(row.target,s.route!.target):row?.pid===s.pid);
    if(transient)continue;
    if(!procComplete){
      if(!s.online||c.peer.capabilities.methods['agent.request.read']!=='read')continue;
      try{
        await c.rpc.request('agent.request.read',{target:s.route.target,op:'ping',args:{}},{deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId},undefined,2000);
        continue;
      }catch(error){
        if(!isTargetGone((error as {code?:string}).code))continue;
      }
    }
    await runtimeTargetOffline(s.sessionId,'TARGET_NOT_FOUND');
  }
  return out;
}
