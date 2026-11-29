import {deviceOperationPackage,deviceOperationResource} from './operation_scope.ts';
// Authenticated Device capabilities are the one business transport. ADB is used
// only by the explicit USB connection adapter, never as a rejected-call fallback.
import type {DeviceConnection} from './transport/device_transport.ts';
import {deviceRequestScope,assertRequestedTarget,validDeviceSerial,AgentScopeError} from './agent_scope.ts';
import {DeviceError,deviceMethodMode} from './device_protocol.ts';
import {createHash} from 'node:crypto';
import {checkpoint,executionContext,type ExecutionContext} from './execution_context.ts';
import {hasTrustedPanelIntent} from './panel_intent.ts';

const bootSerial=process.env.ANDROID_SERIAL||process.env.ADH_SERIAL||'';
export function deviceSerial():string{return deviceRequestScope()?.serial??bootSerial;}
/** Metadata partition, not an ADB serial. LAN never invents a serial value. */
export function deviceCacheKey(serial?:string):string{
  const scope=deviceRequestScope();return scope?.deviceId?'device:'+scope.deviceId:'serial:'+(serial??deviceSerial());
}
export function deviceAdbPrefix(serial=deviceSerial()):string[]{
  if(!validDeviceSerial(serial))throw new AgentScopeError('DEVICE_REQUIRED','请先选择已连接的设备');
  assertRequestedTarget(serial);return ['-s',serial];
}
const registry=async()=> (await import('./device_host.ts')).getDevices();
const connecting=new Map<string,Promise<DeviceConnection>>();
const known=new Map<string,DeviceConnection>();
const keyForRequest=():object|undefined=>executionContext.getStore()??deviceRequestScope();
type Observation={id:string;deviceId:string;bootId:string;daemonInstanceId:string};
const observed=new WeakMap<object,Map<string,Observation>>();
const implicitConnections=new WeakMap<ExecutionContext,Observation>();
const steps=new WeakMap<ExecutionContext,number>();
function peerTarget(c:DeviceConnection){return {deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId};}
function note(c:DeviceConnection){
  const key=keyForRequest();
  if(key){
    const values=observed.get(key)??new Map<string,Observation>(),prior=values.get(c.peer.deviceId),value={id:c.id,...peerTarget(c)};
    if(prior&&(prior.id!==value.id||prior.bootId!==value.bootId||prior.daemonInstanceId!==value.daemonInstanceId))throw new DeviceError('TARGET_CHANGED','同一操作的设备连接/代际已变化，未重绑');
    values.set(value.deviceId,value);observed.set(key,values);
  }
  if(c.serial)known.set(c.serial,c);
}

/** Select one registered, authenticated connection. A pinned dead connection is
 * an error, not permission to choose another link. Only unpinned USB reads may
 * bootstrap a first connection by their already explicit serial. */
export async function requireDeviceConnection(serial?:string):Promise<DeviceConnection>{
  const scope=deviceRequestScope() as (ReturnType<typeof deviceRequestScope>&{deviceId?:string;connectionId?:string});
  const selector={...(scope?.deviceId?{deviceId:scope.deviceId}:{}),...(scope?.connectionId?{connectionId:scope.connectionId}:{}),
    ...((serial||(!scope?.deviceId&&!scope?.connectionId?deviceSerial():''))?{serial:serial||deviceSerial()}:{})};
  if(selector.serial)assertRequestedTarget(selector.serial);
  const devices=await registry();
  const ctx=executionContext.getStore(),implicit=!selector.serial&&!selector.deviceId&&!selector.connectionId;
  const previous=ctx&&implicit?implicitConnections.get(ctx):undefined;
  if(previous)return devices.connectionFor({deviceId:previous.deviceId,connectionId:previous.id});
  try{const c=devices.connectionFor(selector);if(ctx&&implicit)implicitConnections.set(ctx,{id:c.id,...peerTarget(c)});return c;}catch(error){
    if((error as any).code!=='DEVICE_OFFLINE'||selector.deviceId||selector.connectionId||!selector.serial)throw error;
    if(devices.hasConnectionHistory({serial:selector.serial}))throw error;
    return connectDevice(selector.serial);
  }
}
export async function connectDevice(serial:string):Promise<DeviceConnection>{
  if(!validDeviceSerial(serial))throw new AgentScopeError('DEVICE_REQUIRED','需要明确的 USB 串号');
  assertRequestedTarget(serial);
  const devices=await registry();
  try{return devices.connectionFor({serial});}catch(error){if((error as any).code!=='DEVICE_OFFLINE')throw error;}
  let job=connecting.get(serial);
  if(!job){job=(async()=>{const connected=await devices.connect(serial);const c=devices.connectionFor({deviceId:connected.deviceId,connectionId:connected.connectionId});known.set(serial,c);return c;})().finally(()=>connecting.delete(serial));connecting.set(serial,job);}
  return job;
}
export function deviceRpcLive(serial:string):boolean{return !!connecting.get(serial)||!!known.get(serial)&&!known.get(serial)!.rpc.stream.destroyed;}
export async function dropDevice(serial:string):Promise<boolean>{
  const devices=await registry();let c:DeviceConnection;
  try{c=devices.connectionFor({serial});}catch(error){if((error as any).code==='DEVICE_OFFLINE')return false;throw error;}
  await devices.disconnect(c.peer.deviceId,c.id);
  // A concurrent explicit reconnect may already have installed a new generation.
  // Completing the old close must not erase that replacement's live cache.
  if(known.get(serial)===c)known.delete(serial);return true;
}
export async function deviceRpc(serial:string):Promise<DeviceConnection>{
  return requireDeviceConnection(serial);
}
function validateCapability(c:DeviceConnection,method:string){
  const mode=deviceMethodMode(method);
  if(c.peer.capabilities.deniedMethods?.includes(method))throw new DeviceError('PERMISSION_DENIED','当前连接未获此能力授权');
  if(c.peer.capabilities.methods[method]!==mode)throw new DeviceError('CAPABILITY_UNSUPPORTED','设备未提供所需能力；未尝试旧通道或 ADB');
  return mode;
}

/** Host operation context is mandatory for mutations. The local panel marker
 * can create only its pre-existing, server-whitelisted ordinary intent; it is
 * not operator/manage authentication and never overrides a held P1 control. */
export async function callDeviceCapability(method:string,params:any,serial?:string,options:{expectedRevision?:number;budgetMs?:number;connectionId?:string}={}):Promise<any>{
  if(method.startsWith('files.')||method==='process.control'||method==='runtime.diagnostics'||method==='rootWatch.start')
    assertRequestedTarget(serial,typeof params?.package==='string'?params.package:params?.target?.package);
  const c=await requireDeviceConnection(serial);const mode=validateCapability(c,method);
  if(options.connectionId!==undefined&&c.id!==options.connectionId)throw new DeviceError('TARGET_CHANGED','分块传输的设备连接已变化；未重绑');
  const target=peerTarget(c);const budget=Math.min(options.budgetMs??15000,60000,executionContext.getStore()?.remainingMs?.()??60000);
  if(mode==='read'){
    checkpoint();
    const dataMethod=new Set(['applications.list','applications.icon','applications.metadata','files.list','files.read','rootWatch.read','agent.bulk.events','agent.bulk.read']).has(method);
    const result=dataMethod?await (await import('./device_data.ts')).callDeviceDataCapability(method,params,c,budget):await c.rpc.request(method,params,target,undefined,budget);
    note(c);return result;
  }
  const ctx=executionContext.getStore();
  if(!ctx?.operationId){
    if(!hasTrustedPanelIntent(method))throw new DeviceError('OPERATION_REQUIRED','设备写入必须进入共享 Host 操作层');
    const {getOperations}=await import('./operation_host.ts');const engine=getOperations(),packageName=deviceOperationPackage(method,params),resource=deviceOperationResource(c.peer.deviceId,method,params),snap=engine.snapshot(resource);
    const previous=keyForRequest(),proof=previous?observed.get(previous)?.get(c.peer.deviceId):undefined;
    if(!proof)throw new DeviceError('DEVICE_OBSERVATION_REQUIRED','写入前需要在同一请求观察设备版本');
    const op=await engine.execute({name:'panel_device',mode:'write',deviceId:c.peer.deviceId,package:packageName},{method,params},
      {role:'ai',id:'panel-device',source:'same-origin-panel'},
      {expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch},async()=>{
        const nested=keyForRequest();if(nested)observed.set(nested,new Map([[proof.deviceId,proof]]));
        return callDeviceCapability(method,params,serial,options);
      });
    if(op.state==='succeeded')return op.result;
    throw new DeviceError(op.error?.code||'DEVICE_OPERATION_FAILED',op.error?.message||'设备操作未确认，请查看操作记录',op.state==='unknown');
  }
  checkpoint();
  if(ctx.connectionOnly||ctx.securityOnly&&method!=='rootWatch.stop')throw new DeviceError('OPERATION_REQUIRED','恢复/撤权上下文不可执行普通设备写入');
  const scope=deviceRequestScope();const pinned=scope?.session;
  if(ctx.resource!=='device:'+c.peer.deviceId&&ctx.resource!==deviceOperationResource(c.peer.deviceId,method,params)){
    const {sessions}=await import("./session_store.ts");const session=pinned?sessions.get(pinned):undefined;
    const route=(session as any)?.route;
    const matches=route?.kind==='device-runtime'
      ? route.connectionId===c.id&&route.target.deviceId===target.deviceId&&route.target.bootId===target.bootId&&route.daemonInstanceId===target.daemonInstanceId
      : false;
    const hostOrchestration=ctx.resource==='host'; // global coordinator already locks all child resources;
    // an implicit unique connection was frozen above, and the observed proof below is mandatory.
    if(!hostOrchestration&&(!pinned||!ctx.resource?.startsWith('target:'+pinned+':')||!matches))
      throw new DeviceError('TARGET_CHANGED','Host 操作未绑定此设备与进程代际');
  }
  const key=keyForRequest(),proof=key?observed.get(key)?.get(c.peer.deviceId):undefined;
  if(!proof||proof.id!==c.id||proof.deviceId!==target.deviceId||proof.bootId!==target.bootId||proof.daemonInstanceId!==target.daemonInstanceId)
    throw new DeviceError('TARGET_CHANGED','设备连接或代际已变化；需要重新观察，不自动重绑写入');
  if(!Number.isSafeInteger(options.expectedRevision)||options.expectedRevision!<0)throw new DeviceError('DEVICE_VERSION_REQUIRED','需要已观察的设备状态版本');
  const step=(steps.get(ctx)??0)+1;steps.set(ctx,step);
  const operationId=ctx.operationId+'-d'+step;
  const runtimeTarget=params?.target?.agentInstanceId?Object.fromEntries(['deviceId','bootId','package','process','pid','uid','starttimeTicks','agentInstanceId'].map(key=>[key,params.target[key]])):undefined;
  const effect=ctx.dispatched({kind:'device',action:method,session:pinned,deviceId:c.peer.deviceId,deviceOperationId:operationId,deviceTarget:target,...(runtimeTarget?{runtimeTarget:runtimeTarget as import('./device_protocol.ts').RuntimeAgentTarget}:{})});
  let acknowledged=false;
  try{
    const result=await c.rpc.request(method,params,target,{operationId,expectedRevision:options.expectedRevision,budgetMs:budget},budget);
    const uncertain=result?.state==='unknown'||result?.uncertain===true;
    ctx.acknowledged(uncertain,effect,result?.state==='failed');
    acknowledged=true;
    if(uncertain)throw new DeviceError('UNKNOWN_EXECUTION','设备可能已执行；不会重放、换通道或自动恢复',true);
    return result;
  }catch(error){if(!acknowledged)ctx.acknowledged(error instanceof DeviceError?error.uncertain:true,effect,true);throw error;}
}

export async function deviceIcon(serial:string,pkg:string):Promise<Buffer|'none'|null>{
  const reply=await callDeviceCapability('applications.icon',{package:pkg,size:96,format:'png'},serial||undefined);
  if(reply?.missing===true)return 'none';
  if(reply?.missing!==false||reply.format!=='png'||typeof reply.base64!=='string')throw new DeviceError('INVALID_REPLY','设备图标格式无效');
  const body=Buffer.from(reply.base64,'base64');
  if(body.toString('base64')!==reply.base64||reply.sha256!==createHash('sha256').update(body).digest('hex'))throw new DeviceError('INVALID_REPLY','设备图标校验失败');
  return body;
}
export async function deviceApplications(serial:string):Promise<any[]>{
  const all:any[]=[];let offset=0,revision:number|undefined;
  for(let page=0;page<100;page++){
    const reply=await callDeviceCapability('applications.list',{offset,limit:500,...(revision!==undefined?{revision}:{})},serial||undefined);
    if(!Array.isArray(reply?.applications)||!Number.isSafeInteger(reply.revision))throw new DeviceError('INVALID_REPLY','应用目录快照格式无效');
    if(revision!==undefined&&reply.revision!==revision)throw new DeviceError('TARGET_CHANGED','分页时应用目录已变化');
    revision=reply.revision;all.push(...reply.applications);
    if(reply.nextOffset===null)return all;
    if(!Number.isInteger(reply.nextOffset)||reply.nextOffset<=offset||reply.applications.length===0)throw new DeviceError('INVALID_REPLY','应用目录游标没有前进');
    offset=reply.nextOffset;
  }
  throw new DeviceError('PAGE_LIMIT','应用目录分页超限');
}
export async function deviceScopeGet(serial:string):Promise<any|null>{return callDeviceCapability('scope.get',{},serial||undefined);}
export async function deviceScopeReplace(serial:string,document:unknown,scopeRevision:string,expectedRevision:number):Promise<any|null>{
 return callDeviceCapability('scope.replace',{document,scopeRevision},serial||undefined,{expectedRevision});
}
export async function deviceState(serial:string):Promise<any|null>{return callDeviceCapability('device.state',{},serial||undefined);}
export async function deviceProcesses(serial:string,pkg:string):Promise<{rows:any[];complete:boolean;total:number}|null>{
  const rows:any[]=[];let offset=0,complete=true,total=0;
  for(let page=0;page<50;page++){
    const reply=await callDeviceCapability('processes.list',{package:pkg,offset,limit:200},serial||undefined);
    if(!Array.isArray(reply?.processes)||!Number.isSafeInteger(reply.total)||typeof reply.complete!=='boolean')throw new DeviceError('INVALID_REPLY','进程快照格式无效');
    rows.push(...reply.processes);total=reply.total;complete&&=reply.complete;
    if(reply.nextOffset===null)return {rows,complete,total};
    if(!Number.isInteger(reply.nextOffset)||reply.nextOffset<=offset||reply.processes.length===0)throw new DeviceError('INVALID_REPLY','进程目录游标没有前进');
    offset=reply.nextOffset;
  }
  throw new DeviceError('PAGE_LIMIT','进程分页超限');
}
export async function deviceProcessControl(serial:string,pkg:string,action:'open'|'stop'|'restart',expected:unknown[],expectedRevision:number):Promise<any|null>{
 return callDeviceCapability('process.control',{package:pkg,action,expectedProcesses:expected},serial||undefined,{expectedRevision,budgetMs:20000});
}
