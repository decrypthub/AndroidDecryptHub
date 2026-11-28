/** The transport-neutral gateway behind all existing service.sendCmd callers. */
import {createHash} from 'node:crypto';
import {sessions,broadcast,broadcastLive,type AgentSession} from './state.ts';
import {freezeDeviceBinding,withDeviceScope,deviceRequestScope,verifyAgentBinding,type RuntimeAgentDeviceBinding} from './agent_scope.ts';
import {getDevices} from './device_host.ts';
import {callDeviceCapability,requireDeviceConnection} from './device_bridge.ts';
import {DeviceError,canonicalUint64,validateRuntimeAgentParams,type RuntimeAgentTarget} from './device_protocol.ts';
import {executionContext,checkpoint} from './execution_context.ts';
import type {DeviceConnection} from './transport/device_transport.ts';
import {callDeviceDataCapability,openDeviceDataConnection} from './device_data.ts';

type Controller={handle:string;epoch:string;version:string;renewalVersion:string;expiresAt:number;hostEpoch:number;controlEpoch:number;unknown?:boolean;timer?:ReturnType<typeof setInterval>};
const controllers=new Map<string,Controller>(),queues=new Map<string,Promise<unknown>>();
const dataTickets=new Map<string,{ticket:string;expiresAt:number}>();
const safeReads=new Set(['ping','maps','read','list_dir','read_file']);
const reserved=new Set(['t','id','op','target','principalId','controllerId','epoch','leaseToken','operationId','operationSeq','intentFingerprint','command']);
const targetEqual=(a:RuntimeAgentTarget,b:RuntimeAgentTarget)=>Object.keys(b).every(k=>a?.[k]===b[k]);
export function runtimeControlledRead(session:AgentSession,op:string,args:Record<string,unknown>):boolean{
  const c=session.controller;
  if(c?.controlledReadOps?.includes(op))return true;
  if(typeof args.action==='string'&&c?.controlledReadActions?.[op]?.includes(args.action))return true;
  const predicate=c?.controlledReadPredicates?.[op];
  return !!predicate&&typeof predicate==='object'&&Object.entries(predicate).every(([k,v])=>Object.hasOwn(args,k)&&args[k]===v);
}
function checkedResponse(result:any,expected:RuntimeAgentTarget):any{
  const wrapped=result?.result?.target?result.result:result;
  if(result?.state==='unknown'||result?.uncertain===true)throw new DeviceError('UNKNOWN_EXECUTION','runtime may have executed; inspect its durable operation, never replay',true);
  if(result?.state==='failed')throw new DeviceError(String(result.code??result.error?.code??'DEVICE_OPERATION_FAILED'),String(result.error?.message??'device runtime operation failed'),result?.uncertain===true);
  if(!targetEqual(wrapped?.target,expected))throw new DeviceError('TARGET_CHANGED','runtime response target does not match the selected generation',result?.mayHaveExecuted===true);
  const reply=wrapped.response;
  if(!reply||typeof reply.ok!=='boolean')throw new DeviceError('AGENT_INVALID_REPLY','runtime acknowledgement is not a command result',result?.mayHaveExecuted===true);
  if(!reply.ok)throw new DeviceError(String(reply.error??'AGENT_REJECTED'),'runtime rejected the command: '+String(reply.error??'unknown'),false);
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
  const route=session.route;if(route?.kind!=='device-runtime')throw new DeviceError('TARGET_CHANGED','runtime route required');
  const version=await contextVersions(session);let current=controllers.get(session.sessionId);
  if(current?.unknown)throw new DeviceError('UNKNOWN_EXECUTION','controller has unconfirmed effects; inspect the original operation instead of renewing or claiming',true);
  if(current&&(current.hostEpoch!==version.hostEpoch||current.controlEpoch!==version.epoch))throw new DeviceError('STALE_CONTROL','Host control changed; the old runtime handle cannot be silently reused');
  if(current&&current.expiresAt<=Date.now())throw new DeviceError('CONTROLLER_EXPIRED','controller lease expired; observe and explicitly recover, no automatic claim');
  if(current&&current.expiresAt-Date.now()<15000){
    const r=checkedResponse(await mutate('agent.controller.renew',{target:route.target,handle:current.handle,leaseMs:60000,expectedRenewalVersion:current.renewalVersion},session,budget),route.target),c=r.controller;
    if(!canonicalUint64(c?.renewalVersion))throw new DeviceError('AGENT_INVALID_REPLY','renewal version missing',true);
    current={...current,renewalVersion:c.renewalVersion,expiresAt:Date.now()+Math.min(60000,Number(c.expiresInMs)||60000)};controllers.set(session.sessionId,current);
  }
  if(current)return current;
  const status=checkedResponse(await callDeviceCapability('agent.controller.status',{target:route.target},route.serial,{budgetMs:budget}),route.target).controller;
  if(!canonicalUint64(status?.controllerVersion))throw new DeviceError('AGENT_INVALID_REPLY','controller status lacks canonical observed version');
  const reply=checkedResponse(await mutate('agent.controller.claim',{target:route.target,leaseMs:60000,expectedControllerVersion:status.controllerVersion},session,budget),route.target),c=reply.controller;
  if(!/^[a-f0-9]{64}$/.test(c?.handle??'')||!canonicalUint64(c?.epoch)||!canonicalUint64(c?.controllerVersion)||!canonicalUint64(c?.renewalVersion))throw new DeviceError('AGENT_INVALID_REPLY','controller claim acknowledgement is incomplete',true);
  current={handle:c.handle,epoch:c.epoch,version:c.controllerVersion,renewalVersion:c.renewalVersion,expiresAt:Date.now()+Math.min(60000,Number(c.expiresInMs)||60000),hostEpoch:version.hostEpoch,controlEpoch:version.epoch};
  controllers.set(session.sessionId,current);
  // A running Host may maintain its own lease, but never re-claim/adopt after expiry or an
  // unknown. Host epoch/CAS checks still fence the automatic maintenance operation.
  const boundVersion=version;
  current.timer=setInterval(()=>{
    const active=controllers.get(session.sessionId);if(!active||active.unknown||!session.online){if(active?.timer)clearInterval(active.timer);return;}
    void import('./operation_host.ts').then(({runAutomatic})=>runAutomatic(session.sessionId,'runtime-controller-renew',boundVersion,async()=>{
      await withDeviceScope({deviceId:route.target.deviceId,connectionId:route.connectionId,package:session.package,session:session.sessionId,...(route.serial?{serial:route.serial}:{})},()=>ensureController(session,15000));return {ok:true};
    })).then(result=>{if(result.ok===false&&active.timer)clearInterval(active.timer);}).catch(()=>{if(active.timer)clearInterval(active.timer);});
  },25000);current.timer.unref();return current;
}
export async function claimRuntimeController(sid:string):Promise<any>{
  const s=sessions.get(sid),r=s?.route;if(!s||r?.kind!=='device-runtime')throw new DeviceError('TARGET_REQUIRED','select an authenticated Device runtime session');
  return withDeviceScope({deviceId:r.target.deviceId,connectionId:r.connectionId,package:s.package,session:sid,...(r.serial?{serial:r.serial}:{})},async()=>{const c=await ensureController(s,15000);return{ok:true,session:sid,controller:{epoch:c.epoch,expiresAt:c.expiresAt,hostEpoch:c.hostEpoch,controlEpoch:c.controlEpoch,heldByThisHost:true}};});
}
export function runtimeControllerView(sid:string){const c=controllers.get(sid);return{heldByThisHost:!!c,expiresAt:c?.expiresAt,epoch:c?.epoch,unknown:c?.unknown===true};}
export function forgetRuntimeController(sid:string){const c=controllers.get(sid);if(c?.timer)clearInterval(c.timer);controllers.delete(sid);}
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
  if(op==='capture_drain'||op==='events_read')throw new DeviceError('UNSUPPORTED_AGENT_OPERATION','shared POP is explicit legacy only; use independent bulk data');
  if(op==='qbdi_read'&&args.release!==true&&args.release!=='true')args={...args,release:false};
  const requestBytes=Buffer.byteLength(JSON.stringify({target:route.target,op,args}));
  if(requestBytes>Math.min(Number(session.caps?.limits?.maxRequestBytes)||65536,65536))throw new DeviceError('FRAME_LIMIT','runtime command exceeds negotiated request budget');
  const run=async()=>withDeviceScope({deviceId:route.target.deviceId,connectionId:route.connectionId,package:route.target.package,session:session.sessionId,...(route.serial?{serial:route.serial}:{})},async()=>{
    await verifyAgentBinding(session);checkpoint(session.sessionId);const budget=Math.max(1,Math.min(60000,timeoutMs,executionContext.getStore()?.remainingMs?.()??60000));
    if(op==='qbdi_read'&&args.release===false){
      const traceId=String(args.traceId??''),offset=String(args.offset??0),limit=Number(args.limit??128);
      if(!canonicalUint64(traceId)||!canonicalUint64(offset)||!Number.isInteger(limit)||limit<1||limit>128)throw new DeviceError('INVALID_ARGUMENT','trace bulk requires an explicit trace id, offset and limit 1..128');
      const reply=await readRuntimeOwnedBulk(session.sessionId,'trace',traceId,{offset,limit},budget);
      const numeric=(v:unknown)=>{const n=Number(v);if(!Number.isSafeInteger(n)||n<0)throw new DeviceError('AGENT_INVALID_REPLY','legacy trace adapter cannot round a uint64 value');return n;};
      return {...reply,op:'qbdi_read',sourceOp:'bulk_read',traceId:numeric(reply.traceId),offset:numeric(reply.offset),total:numeric(reply.total),nextOffset:numeric(reply.nextOffset)};
    }
    if(safeReads.has(op)){
      if(!session.caps?.ops?.includes(op))throw new DeviceError('UNSUPPORTED_AGENT_OPERATION','Agent did not advertise this safe read');
      if(op==='read'&&session.controller?.protocol==='adh.controller/1'){
        const base=getDevices().connectionFor({deviceId:route.target.deviceId,connectionId:route.connectionId});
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
  });
  const previous=queues.get(session.sessionId)??Promise.resolve(),job=previous.catch(()=>{}).then(run);
  queues.set(session.sessionId,job);try{return await job;}finally{if(queues.get(session.sessionId)===job)queues.delete(session.sessionId);}
}
export async function refreshRuntimeSessions(pkg?:string,connection?:DeviceConnection):Promise<AgentSession[]>{
  const scope=deviceRequestScope(),selected=pkg??scope?.package;
  if(!selected)return [];
  const c=connection??await requireDeviceConnection(scope?.serial);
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
    if(!session){
      const binding:RuntimeAgentDeviceBinding={kind:'device-runtime',package:target.package,deviceId:target.deviceId,connectionId:c.id,bootId:target.bootId,daemonInstanceId:c.peer.daemonInstanceId,serial:c.serial,verifiedAt:Date.now(),assurance:'authenticated-device-runtime',target,process:{pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks,name:target.process}};
      session={sessionId:sid,pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks,package:target.package,process:target.process,abi:String(c.peer.info?.abi??'?'),android:String(c.peer.info?.android??'?'),sdk:Number(c.peer.info?.sdk)||0,entry:'device-runtime',agentVer:String(row.agentVer??'negotiated'),connectedAt:Date.now(),lastSeen:Date.now(),online:true,mapsCount:0,regionsSample:[]};
      Object.defineProperty(session,'route',{value:Object.freeze({kind:'device-runtime',target,connectionId:c.id,daemonInstanceId:c.peer.daemonInstanceId,serial:c.serial}),enumerable:true});
      Object.defineProperty(session,'deviceBinding',{value:freezeDeviceBinding(binding),enumerable:true});sessions.set(sid,session);created=true;
    }
    session.online=true;session.lastSeen=Date.now();session.controller=row.controller;session.bulk=row.bulk;session.caps={ops:[...new Set([...(row.readOps??[]),...(row.controller?.controlledOps??[])])] as string[],limits:row.limits??{}};out.push(session);
    if(created)broadcast('agent.hello',session);else broadcastLive('agent.caps',{sessionId:sid,caps:session.caps});
  }
  for(const s of sessions.values())if(s.route?.kind==='device-runtime'&&s.route.connectionId===c.id&&s.package===selected&&!active.has(s.sessionId)){s.online=false;forgetRuntimeController(s.sessionId);broadcast('agent.close',{sessionId:s.sessionId,package:s.package,pid:s.pid});}
  return out;
}
