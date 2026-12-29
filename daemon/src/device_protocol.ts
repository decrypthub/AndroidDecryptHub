// Shared device-domain wire contract. Mirrors device/core DeviceRpc; conformance tests pin both.
import { createHash, createPublicKey, verify } from 'node:crypto';
import type { Duplex } from 'node:stream';
import { randomUUID } from 'node:crypto';
import { OperationError } from './execution_context.ts';

export const DEVICE_PROTOCOL='adh.device/1', DEVICE_SOCKET='adh_device_rpc_v1';
export const DEVICE_BOOTSTRAP='/data/adb/adh/device-rpc/usb-access.json';
export const DEVICE_FRAME_MAX=1024*1024;
export const DEVICE_WRITABLE_MAX=4*1024*1024;
export const DEVICE_DATA_METHODS=new Set(['applications.list','applications.icon','applications.metadata','files.list','files.read','rootWatch.read','agent.bulk.events','agent.bulk.read']);
export const DEVICE_READ_METHODS=new Set(['device.info','device.capabilities','device.state','device.metrics','module.status','scope.get','applications.list','applications.icon','applications.metadata','processes.list','certificates.list','operations.get','operations.reconcile','runtime.diagnostics','runtime.oopMaps','runtime.oopMemoryRead','rootWatch.status','rootWatch.read','rootWatch.authorize','files.list','files.read','lan.status','early.prepare','early.status','hooks.migration.preview','agent.capture.snapshot','agent.routes','agent.request.read','agent.events.read','agent.controller.status','agent.operations.get','agent.request.controlledRead','agent.bulk.events','agent.bulk.read','agent.bulk.authorize']);
export const DEVICE_WRITE_METHODS=new Set(['scope.patch','scope.replace','process.control','runtime.thaw','files.writeText','rootWatch.prepare','rootWatch.start','rootWatch.stop','certificates.put','certificates.delete','operations.resolve','lan.configure','early.stage','early.revoke','hooks.migration.apply','hooks.migration.rollback','agent.controller.claim','agent.controller.renew','agent.controller.release','agent.controller.recover','agent.request.write']);
export const uuid=(value:unknown):value is string=>typeof value==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(value);
export class DeviceError extends OperationError {}
export function deviceFail(code:string,message:string,uncertain=false):never{throw new DeviceError(code,message,uncertain);}
export function deviceMethodMode(method:string){if(DEVICE_READ_METHODS.has(method))return 'read';if(DEVICE_WRITE_METHODS.has(method))return 'write';return deviceFail('UNSUPPORTED_METHOD','device method is not supported; no shell/ADB fallback was attempted');}
export const DEVICE_STDIO_COMMAND='CLASSPATH=/data/adb/modules/adh/daemon.apk app_process /system/bin com.adh.daemon.device.DeviceRpcRelay --base64';
export interface Bootstrap {schemaVersion:1;deviceId:string;identityFingerprint:string;token:string;stdioVersion?:number}
export interface DevicePeer {deviceId:string;bootId:string;daemonInstanceId:string;identityFingerprint:string;info:any;capabilities:{methods:Record<string,string>;[key:string]:any};protocol:string}
/** A runtime route is an observed process generation, never a Host session or an ADB serial. */
export interface RuntimeAgentTarget {deviceId:string;bootId:string;package:string;process:string;pid:number;uid:number;starttimeTicks:string;agentInstanceId:string}
export interface RuntimeAgentRead {target:RuntimeAgentTarget;op:string;args:Record<string,unknown>}
export interface RuntimeAgentEventsRead {target:RuntimeAgentTarget;afterSeq:string;limit:number}
const runtimePackage=(value:unknown)=>typeof value==='string'&&value.length<=255&&/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(value);
export const canonicalUint64=(value:unknown):value is string=>typeof value==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(value)&&BigInt(value)<=18446744073709551615n;
/** Only envelope checks belong here. Device/Agent own the authoritative operation allowlist. */
export function validateRuntimeAgentParams(method:string,params:any,peer:Pick<DevicePeer,'deviceId'|'bootId'>):void {
  if(!method.startsWith('agent.'))return;
  if(!params||typeof params!=='object'||Array.isArray(params))deviceFail('INVALID_ARGUMENT','runtime capability params must be an object');
  if(method==='agent.routes'){
    if(!runtimePackage(params.package))deviceFail('INVALID_ARGUMENT','agent.routes requires an explicit Android package');
    return;
  }
  const target=params.target;
  if(!target||typeof target!=='object'||Array.isArray(target)||!uuid(target.deviceId)||!uuid(target.bootId)||!runtimePackage(target.package)||typeof target.process!=='string'||!target.process.length||target.process.length>511||!Number.isSafeInteger(target.pid)||target.pid<1||target.pid>2147483647||!Number.isSafeInteger(target.uid)||target.uid<0||target.uid>2147483647||typeof target.starttimeTicks!=='string'||!/^\d{1,24}$/.test(target.starttimeTicks)||typeof target.agentInstanceId!=='string'||!/^[a-f0-9]{32}$/.test(target.agentInstanceId))deviceFail('INVALID_ARGUMENT','runtime target requires deviceId, bootId, package, process (1..511), pid, uid, starttimeTicks (1..24 digits) and agentInstanceId');
  if(target.deviceId!==peer.deviceId||target.bootId!==peer.bootId)deviceFail('TARGET_CHANGED','runtime target belongs to another device or boot; no automatic rebinding');
  if(method==='agent.events.read'||method==='agent.bulk.events'){
    if(Object.keys(params).length!==3||Object.keys(params).some(key=>!['target','afterSeq','limit'].includes(key))||!canonicalUint64(params.afterSeq)||!Number.isInteger(params.limit)||params.limit<1||params.limit>8)deviceFail('INVALID_ARGUMENT','agent event reads require exactly target, canonical uint64 afterSeq string and integer limit 1..8');
    return;
  }
  const exact=(keys:string[])=>{if(Object.keys(params).some(key=>!keys.includes(key)))deviceFail('INVALID_ARGUMENT','unrecognized runtime envelope field');};
  const handle=()=>{if(typeof params.handle!=='string'||!/^[a-f0-9]{64}$/.test(params.handle))deviceFail('INVALID_ARGUMENT','opaque controller handle is required');};
  const lease=()=>{if(!Number.isInteger(params.leaseMs)||params.leaseMs<1000||params.leaseMs>120000)deviceFail('INVALID_ARGUMENT','controller lease must be 1000..120000 ms');};
  if(method==='agent.capture.snapshot'){exact(['target']);if(Object.keys(params).length!==1||Object.keys(target).length!==8)deviceFail('INVALID_ARGUMENT','snapshot requires only the complete target');return;}
  if(method==='agent.controller.status'){exact(['target']);return;}
  if(method==='agent.operations.get'){exact(['target','operationId']);if(typeof params.operationId!=='string'||!/^[\w-]{1,128}$/.test(params.operationId))deviceFail('INVALID_ARGUMENT','explicit original operation id required');return;}
  if(method==='agent.controller.claim'){exact(['target','leaseMs','expectedControllerVersion']);lease();if(!canonicalUint64(params.expectedControllerVersion))deviceFail('INVALID_ARGUMENT','observed controller version required');return;}
  if(method==='agent.controller.renew'){exact(['target','handle','leaseMs','expectedRenewalVersion']);handle();lease();if(!canonicalUint64(params.expectedRenewalVersion))deviceFail('INVALID_ARGUMENT','observed renewal version required');return;}
  if(method==='agent.controller.release'){exact(['target','handle','expectedControllerVersion','cleanup']);handle();if(!canonicalUint64(params.expectedControllerVersion)||params.cleanup!=='owned-only')deviceFail('INVALID_ARGUMENT','release requires observed version and owned-only cleanup');return;}
  if(method==='agent.controller.recover'){exact(['target','observedControllerVersion','observedResourceVersion','acknowledge','disposition','leaseMs']);lease();if(!canonicalUint64(params.observedControllerVersion)||!canonicalUint64(params.observedResourceVersion)||params.acknowledge!==true||!['retain','cleanup'].includes(params.disposition))deviceFail('INVALID_ARGUMENT','recovery requires observed controller/resource versions and explicit acknowledgement');return;}
  if(method==='agent.bulk.authorize'){
    handle();const source=params.source;exact(['target','handle','source',source==='file'?'transferId':'traceId']);
    if(source!=='file'&&source!=='trace'||source==='file'&&!/^[a-f0-9]{64}$/.test(params.transferId)||source==='trace'&&!canonicalUint64(params.traceId))deviceFail('INVALID_ARGUMENT','bulk authorization requires an exact file or trace source');return;
  }
  if(method==='agent.bulk.read'){
    if(params.source==='memory'){
      exact(['target','source','addr','size']);if(typeof params.addr!=='string'||!/^(?:0x)?[a-f0-9]{1,16}$/i.test(params.addr)||!Number.isInteger(params.size)||params.size<1||params.size>65536)deviceFail('INVALID_ARGUMENT','memory bulk requires a hex address and 1..65536 bytes');
    }else if(params.source==='file'||params.source==='trace'){
      const file=params.source==='file';
      const hasFormat=!file&&params.format!==undefined;
      exact(['target','source','dataTicket','offset',...(file?['transferId','size']:['traceId','limit',...(hasFormat?['format']:[])])]);
      if(hasFormat&&params.format!=='json'&&params.format!=='bin')deviceFail('INVALID_ARGUMENT','trace bulk format must be json or bin');
      const maxTraceLimit=params.format==='bin'?4096:128;
      if(!/^[a-f0-9]{64}$/.test(params.dataTicket??'')||!canonicalUint64(params.offset)||file&&(!/^[a-f0-9]{64}$/.test(params.transferId??'')||!Number.isInteger(params.size)||params.size<1||params.size>65536)||!file&&(!canonicalUint64(params.traceId)||!Number.isInteger(params.limit)||params.limit<1||params.limit>maxTraceLimit))deviceFail('INVALID_ARGUMENT','bulk file/trace source requires a bounded offset and data ticket');
    }else deviceFail('UNSUPPORTED_SOURCE','bulk source was not negotiated');return;
  }
  if(method==='agent.request.controlledRead'||method==='agent.request.write'){exact(['target','handle','op','args']);handle();}
  else exact(['target','op','args']);
  if(typeof params.op!=='string'||!/^[a-z][a-z0-9_]{0,63}$/.test(params.op)||!params.args||typeof params.args!=='object'||Array.isArray(params.args))deviceFail('INVALID_ARGUMENT','runtime read requires an explicit op and args object');
  if(['t','id','op','target','principalId','controllerId','epoch','leaseToken','operationId','operationSeq','intentFingerprint','command'].some(key=>Object.hasOwn(params.args,key)))deviceFail('INVALID_ARGUMENT','runtime args cannot replace reserved dispatch/controller fields');
}
export function parseBootstrap(raw:string):Bootstrap {
  let value:any;try{if(Buffer.byteLength(raw)>8192)throw Error();value=JSON.parse(raw);}catch{deviceFail('INVALID_BOOTSTRAP','USB bootstrap could not be parsed; credential content is never logged');}
  if(!value||value.schemaVersion!==1||!uuid(value.deviceId)||!/^[a-f0-9]{64}$/.test(value.identityFingerprint)||!/^[a-f0-9]{64}$/.test(value.token))deviceFail('INVALID_BOOTSTRAP','invalid USB bootstrap metadata');
  return value;
}
export function verifyHello(reply:any,bootstrap:Bootstrap,id:string,nonce:string):DevicePeer {
  try{
    for(const key of ['publicKey','payload','signature'])if(typeof reply[key]!=='string'||reply[key].length>65536||Buffer.from(reply[key],'base64').toString('base64')!==reply[key])throw Error();
    const der=Buffer.from(reply.publicKey,'base64');if(createHash('sha256').update(der).digest('hex')!==bootstrap.identityFingerprint)throw Error();
    const key=createPublicKey({key:der,type:'spki',format:'der'});if(key.asymmetricKeyType!=='rsa')throw Error();
    const payload=Buffer.from(reply.payload,'base64');if(!verify('sha256',payload,key,Buffer.from(reply.signature,'base64')))throw Error();
    const peer=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(payload));
    if(peer.protocol!==DEVICE_PROTOCOL||peer.requestId!==id||peer.clientNonce!==nonce||!uuid(peer.deviceId)||peer.deviceId!==bootstrap.deviceId||peer.identityFingerprint!==bootstrap.identityFingerprint||!uuid(peer.bootId)||!uuid(peer.daemonInstanceId))throw Error();
    if(!peer.capabilities?.methods||typeof peer.capabilities.methods!=='object')throw Error();
    for(const [method,mode]of Object.entries(peer.capabilities.methods))if(deviceMethodMode(method)!==mode)throw Error();
    return peer;
  }catch{deviceFail('IDENTITY_UNVERIFIED','device hello signature, challenge or capability contract did not match the selected installation identity');}
}
export function deviceFrame(value:unknown):Buffer {const data=Buffer.from(JSON.stringify(value));if(!data.length||data.length>DEVICE_FRAME_MAX)deviceFail('FRAME_LIMIT','device request exceeds frame limit');const header=Buffer.alloc(4);header.writeUInt32BE(data.length);return Buffer.concat([header,data]);}

/** Stream-only RPC; never reconnects or replays. Authentication is negotiated by the adapter. */
export class DeviceRpcClient {
  readonly stream:Duplex;
  private pending=new Map<string,{resolve:(value:any)=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout>;write:boolean}>();
  /** Local transport scheduling only; no wire field or authority. */
  get pendingCount(){return this.pending.size;}
  private header=Buffer.allocUnsafe(4);private headerBytes=0;
  private body?:Buffer;private bodyBytes=0;private dead=false;
  private failure?:Readonly<{code:string;at:number;streamCode?:string}>;
  /** Bounded local diagnostics only: never retain frames, tokens, errors or payloads. */
  get closedReason(){return this.failure;}
  constructor(stream:Duplex,onClose:()=>void=()=>{}) {
    this.stream=stream;
    stream.on('data',(chunk:Buffer)=>{
      // Allocate each bounded frame once, copying each fragment once (no quadratic concat).
      let offset=0;
      while(offset<chunk.length&&!this.dead){
        if(!this.body){const n=Math.min(4-this.headerBytes,chunk.length-offset);chunk.copy(this.header,this.headerBytes,offset,offset+n);this.headerBytes+=n;offset+=n;if(this.headerBytes<4)return;
          const size=this.header.readUInt32BE();if(size<1||size>DEVICE_FRAME_MAX){this.fail('FRAME_LIMIT');return;}this.body=Buffer.allocUnsafe(size);this.bodyBytes=0;}
        const n=Math.min(this.body.length-this.bodyBytes,chunk.length-offset);chunk.copy(this.body,this.bodyBytes,offset,offset+n);this.bodyBytes+=n;offset+=n;if(this.bodyBytes<this.body.length)return;
        let value:any;try{
          value=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(this.body));
          if(value===null||typeof value!=='object'||Array.isArray(value)||Object.getPrototypeOf(value)!==Object.prototype||value.protocol!==DEVICE_PROTOCOL||typeof value.id!=='string'||typeof value.ok!=='boolean')throw new Error('invalid envelope');
        }catch{this.fail('INVALID_FRAME');return;}
        this.body=undefined;this.bodyBytes=0;this.headerBytes=0;
        const entry=this.pending.get(value.id);if(!entry)continue;this.pending.delete(value.id);clearTimeout(entry.timer);
        if(value.ok)entry.resolve(value.result);else entry.reject(new DeviceError(String(value.error?.code||'DEVICE_ERROR'),String(value.error?.message||'device rejected request'),value.error?.uncertain===true));
      }
    });
    // Read EOF is terminal even when an ADB shell-v2 Duplex keeps stdin writable.
    // Otherwise an idle-closed DATA relay looks live and every future read times out.
    stream.on('end',()=>this.fail(this.headerBytes||this.body?'INVALID_FRAME':'DEVICE_DISCONNECTED'));
    stream.on('error',(error:NodeJS.ErrnoException)=>this.fail('DEVICE_DISCONNECTED',error.code));stream.on('close',()=>{this.fail('DEVICE_DISCONNECTED');onClose();});
  }
  request(method:string,params:any,target?:any,meta?:any,budgetMs=15000,id:string=randomUUID()):Promise<any>{
    if(this.dead||this.stream.destroyed)return Promise.reject(new DeviceError('DEVICE_DISCONNECTED','device channel is closed'));
    if(!Number.isInteger(budgetMs)||budgetMs<1||budgetMs>60000)return Promise.reject(new DeviceError('INVALID_ARGUMENT','device request budget must be 1..60000 ms'));
    if(this.pending.has(id))return Promise.reject(new DeviceError('DUPLICATE_REQUEST','request id is already in flight'));
    if(this.pending.size>=32)return Promise.reject(new DeviceError('RPC_BUSY','too many pending device requests'));
    const write=DEVICE_WRITE_METHODS.has(method),frame=deviceFrame({protocol:DEVICE_PROTOCOL,id,method,params,...(target?{target}:{}),...(meta?{meta}:{})});
    // Timeouts remove RPC entries, not Node's writable queue. Refuse before dispatch so a
    // stalled socket cannot accumulate a new frame on each timeout (nor uncertain writes).
    if(this.stream.writableLength+frame.length>DEVICE_WRITABLE_MAX)return Promise.reject(new DeviceError('RPC_BACKPRESSURE','device writable byte budget exhausted; request was not dispatched'));
    return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{this.pending.delete(id);reject(new DeviceError('DEVICE_RPC_TIMEOUT','device reply deadline expired; execution was not stopped or replayed',write));},budgetMs);
      this.pending.set(id,{resolve,reject,timer,write});this.stream.write(frame,error=>{if(error)this.fail('DEVICE_DISCONNECTED');});
    });
  }
  private fail(code:string,streamCode?:string){if(this.dead)return;this.dead=true;this.body=undefined;this.failure=Object.freeze({code,at:Date.now(),...(typeof streamCode==='string'&&/^[A-Z0-9_]{1,48}$/.test(streamCode)?{streamCode}:{})});for(const entry of this.pending.values()){clearTimeout(entry.timer);entry.reject(new DeviceError(code,'device stream closed; no requests were replayed',entry.write));}this.pending.clear();this.stream.destroy();}
  close(){this.fail('DEVICE_DISCONNECTED');}
}
