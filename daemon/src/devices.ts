import {deviceOperationResource} from './operation_scope.ts';
import {existsSync,readFileSync} from 'node:fs';
import {atomicWriteJson} from './storage.ts';
import {randomUUID} from 'node:crypto';
import {AdbDeviceTransport} from './transport/adb_device.ts';
import {LanDeviceTransport} from './transport/lan_device.ts';
import type {DeviceConnection} from './transport/device_transport.ts';
import {DeviceError,deviceFail,deviceMethodMode,uuid,validateRuntimeAgentParams,DEVICE_DATA_METHODS,type DevicePeer} from './device_protocol.ts';
import {checkpoint,executionContext,detached} from './execution_context.ts';
import {log} from './host_environment.ts';
import {errorHint} from './error_codes.ts';
import {postResolveNextSteps,unknownExecutionNextSteps} from './recovery_guide.ts';

interface DeviceRecord {deviceId:string;identityFingerprint:string;lastPeer:DevicePeer;lastSeen:number;lanEndpoint?:{address:string;port:number}}
interface BaseHeartbeat {timer?:ReturnType<typeof setInterval>;inFlight:boolean;stopped:boolean}
interface ConnectionDiagnostic {registeredAt:number;heartbeat:{lastSentAt?:number;lastSuccessAt?:number;lastStateRevision?:number;lastErrorCode?:string};closed?:{source:'heartbeat'|'transport'|'disconnect'|'shutdown';code:string;at:number}}
/** Device identity is persistent; transport connections are deliberately ephemeral and replaceable. */
export class Devices {
  private file:string;readonly adapter:AdbDeviceTransport;private generationChanged:(deviceId:string)=>void;
  private readonly lanOwner=randomUUID();readonly lan:LanDeviceTransport;
  private records:Record<string,DeviceRecord>={};
  private connections=new Map<string,DeviceConnection>();
  private dataChannels=new Map<DeviceConnection,Promise<DeviceConnection>>();
  private dataClosing=new WeakMap<DeviceConnection,ReturnType<DeviceConnection['close']>>();
  private closeData(data:DeviceConnection){let job=this.dataClosing.get(data);if(!job){job=Promise.resolve().then(()=>data.close());this.dataClosing.set(data,job);}return job;}
  private heartbeats=new Map<DeviceConnection,BaseHeartbeat>();
  private diagnostics=new WeakMap<DeviceConnection,ConnectionDiagnostic>();
  private dataPeers=new WeakMap<DeviceConnection,DeviceConnection>();
  private noteClose(base:DeviceConnection,source:NonNullable<ConnectionDiagnostic['closed']>['source'],code:string){
    const diagnostic=this.diagnostics.get(base);
    if(diagnostic&&!diagnostic.closed){
      const reason=/^[A-Z0-9_]{1,48}$/.test(code)?code:'DEVICE_DISCONNECTED';
      diagnostic.closed={source,code:reason,at:Date.now()};
      log(`[devices] connection closed id=${base.id} device=${base.peer.deviceId} transport=${base.transport} source=${source} code=${reason}`);
    }
  }
  private baseClosing=new WeakMap<DeviceConnection,ReturnType<DeviceConnection['close']>>();
  private stopHeartbeat(base:DeviceConnection){const state=this.heartbeats.get(base);if(state){state.stopped=true;if(state.timer)clearInterval(state.timer);this.heartbeats.delete(base);}}
  private closeBase(base:DeviceConnection){
    this.stopHeartbeat(base);let job=this.baseClosing.get(base);
    if(!job){
      const pending=this.dataChannels.get(base);
      job=Promise.resolve().then(async()=>{
        let cleanup:Awaited<ReturnType<DeviceConnection['close']>>|undefined,failure:unknown;
        try{cleanup=await base.close();}catch(error){failure=error;}
        // An authentication already in progress also belongs to this exact base. Await its
        // bounded handshake, then close it even if the base's close event happened earlier.
        const data=await pending?.catch(()=>undefined);
        if(data)try{const result=await this.closeData(data);if(!result.confirmed)failure??=new DeviceError('FORWARD_CLEANUP_UNCONFIRMED','owned data cleanup was not confirmed',true);}catch(error){failure??=error;}
        if(this.dataChannels.get(base)===pending)this.dataChannels.delete(base);
        if(failure)throw failure;return cleanup!;
      });this.baseClosing.set(base,job);
    }return job;
  }
  /** Keep only the already authenticated CONTROL stream alive. Device state is plane-neutral;
   * no operation/actor, controller authority, reconnect, target rebinding or business replay. */
  private startHeartbeat(base:DeviceConnection){
    if(this.heartbeats.has(base))return;
    const target=Object.freeze({deviceId:base.peer.deviceId,bootId:base.peer.bootId,daemonInstanceId:base.peer.daemonInstanceId}),fingerprint=base.peer.identityFingerprint,connectionId=base.id;
    const state:BaseHeartbeat={inFlight:false,stopped:false};this.heartbeats.set(base,state);
    const diagnostic:ConnectionDiagnostic={registeredAt:Date.now(),heartbeat:{}};this.diagnostics.set(base,diagnostic);
    const samePeer=()=>base.peer.deviceId===target.deviceId&&base.peer.bootId===target.bootId&&base.peer.daemonInstanceId===target.daemonInstanceId&&base.peer.identityFingerprint===fingerprint;
    const poll=async()=>{
      if(state.stopped||state.inFlight)return;
      if(this.connections.get(connectionId)!==base||base.rpc.stream.destroyed){this.stopHeartbeat(base);return;}
      // The Device serves CONTROL serially. Its socket read timeout is not running while a
      // real request executes; never queue a 4s probe behind (and abort) a long business call.
      if(base.rpc.pendingCount>0)return;
      state.inFlight=true;
      try{
        if(base.id!==connectionId||!samePeer())deviceFail('TARGET_CHANGED','heartbeat never follows another authenticated connection/generation');
        if(base.peer.capabilities.deniedMethods?.includes('device.state')||base.peer.capabilities.methods['device.state']!=='read')deviceFail('PERMISSION_DENIED','neutral keepalive is not granted');
        diagnostic.heartbeat.lastSentAt=Date.now();
        const result=await base.rpc.request('device.state',{},target,undefined,4000);
        if(state.stopped)return;
        if(base.id!==connectionId||!samePeer()||this.connections.get(connectionId)!==base)deviceFail('TARGET_CHANGED','connection generation changed during keepalive');
        if(!Number.isSafeInteger(result?.stateRevision)||result.stateRevision<0)deviceFail('INVALID_REPLY','neutral keepalive did not return a state version');
        diagnostic.heartbeat.lastSuccessAt=Date.now();
        diagnostic.heartbeat.lastStateRevision=result.stateRevision;
      }catch(error){
        const code=(error as {code?:string}).code??'HEARTBEAT_FAILED';diagnostic.heartbeat.lastErrorCode=/^[A-Z0-9_]{1,48}$/.test(code)?code:'HEARTBEAT_FAILED';
        if(!state.stopped){this.noteClose(base,'heartbeat',diagnostic.heartbeat.lastErrorCode);this.stopHeartbeat(base);try{await this.closeBase(base);}catch{/* The owned transport cleanup is unconfirmed, never retried on another link. */}finally{base.rpc.close();}}
      }finally{state.inFlight=false;}
    };
    state.timer=setInterval(()=>{void detached(poll);},10000);state.timer.unref();
    base.rpc.stream.once('close',()=>{
      this.noteClose(base,'transport',base.rpc.closedReason?.code??'DEVICE_DISCONNECTED');
      const active=this.heartbeats.has(base);this.stopHeartbeat(base);
      if(active)void detached(()=>this.closeBase(base)).catch(()=>{});
    });
  }
  constructor(file:string,adapter=new AdbDeviceTransport(),generationChanged:(deviceId:string)=>void=()=>{},lan=new LanDeviceTransport()) {
    this.file=file;this.adapter=adapter;this.generationChanged=generationChanged;
    this.lan=lan;
    if(existsSync(file)){
      const value=JSON.parse(readFileSync(file,'utf8'));if(!value||value.schemaVersion!==1||!value.devices||Array.isArray(value.devices)||typeof value.devices!=='object')deviceFail('DEVICE_REGISTRY_CORRUPT','authoritative device registry cannot be rebuilt automatically');
      for(const [id,record]of Object.entries(value.devices) as [string,DeviceRecord][]){if(!uuid(id)||id!==record.deviceId||!/^[a-f0-9]{64}$/.test(record.identityFingerprint))deviceFail('DEVICE_REGISTRY_CORRUPT','invalid saved device identity');}
      this.records=value.devices;
    }
  }
  list(){return {adbEnabled:process.env.ADH_LAN_ONLY!=='1',devices:Object.values(this.records).map(record=>{
    const conns=[...this.connections.values()].filter(c=>c.peer.deviceId===record.deviceId);
    const liveRevs=conns.filter(c=>!c.rpc.stream.destroyed).map(c=>this.diagnostics.get(c)?.heartbeat.lastStateRevision).filter((v):v is number=>typeof v==='number'&&Number.isSafeInteger(v));
    const lastStateRevision=liveRevs.length?Math.max(...liveRevs):null;
    return {deviceId:record.deviceId,identityFingerprint:record.identityFingerprint,lastSeen:record.lastSeen,lastKnown:record.lastPeer,lanEndpoint:record.lanEndpoint,
      online:conns.some(c=>!c.rpc.stream.destroyed),lastStateRevision,connections:conns.map(c=>this.connectionView(c))};
  }),
    legacyAgentAssociation:'unverified; no session is assigned by ADB serial',discoveryIsExplicit:true,
    stateRevisionNote:'lastStateRevision is the latest keepalive observation; for an authoritative live stateRevision before device writes, call devices(action="info", deviceId=...)'};}
  private connectionView(c:DeviceConnection){const data=this.dataPeers.get(c),online=!c.rpc.stream.destroyed;return {connectionId:c.id,transport:c.transport,usbMode:c.transport==='adb'?(c.usbMode||'forward'):undefined,adbLink:c.transport==='adb'?(c.adbLink||'unknown'):undefined,serial:c.serial,transportId:c.transportId,address:c.address,port:c.transport==='lan'?c.port:undefined,tlsVersion:c.tlsVersion,deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId,identityVerified:true,online,active:online,diagnostics:{...this.diagnostics.get(c),rpc:c.rpc.closedReason,data:data?{connectionId:data.id,online:!data.rpc.stream.destroyed,rpc:data.rpc.closedReason}:undefined}};}
  private pruneDeadConnections(deviceId:string,keepClosed=2){
    const closed=[...this.connections.values()].filter(c=>c.peer.deviceId===deviceId&&c.rpc.stream.destroyed);
    if(closed.length<=keepClosed)return;
    closed.sort((a,b)=>(this.diagnostics.get(a)?.closed?.at??0)-(this.diagnostics.get(b)?.closed?.at??0));
    for(const dead of closed.slice(0,closed.length-keepClosed))this.connections.delete(dead.id);
  }
  async discover(transport='adb'){
    if(transport==='lan')return {transports:Object.values(this.records).filter(r=>r.lanEndpoint).map(r=>({transport:'lan',deviceId:r.deviceId,...r.lanEndpoint,state:'last-known; not probed'})),...this.list()};
    if(transport!=='adb')deviceFail('UNSUPPORTED_TRANSPORT','only adb and explicit LAN are implemented');return {transports:await this.adapter.discover(),...this.list()};
  }
  async connect(serial:string,transportId?:string,expectedDeviceId?:string,usbMode:'forward'|'stdio'='forward'){
    const existing=[...this.connections.values()].filter(c=>
      !c.rpc.stream.destroyed&&!this.baseClosing.has(c)&&c.transport==='adb'&&c.serial===serial&&
      (c.usbMode||'forward')===usbMode&&(!transportId||!c.transportId||c.transportId===transportId)&&
      (!expectedDeviceId||c.peer.deviceId===expectedDeviceId));
    if(existing.length===1){
      const current=existing[0];
      return {ok:true,reused:true,...this.connectionView(current),identity:current.peer};
    }
    const connection=await this.adapter.connect(serial,transportId,undefined,usbMode);
    return this.register(connection,expectedDeviceId);
  }
  async connectLan(deviceId:string|undefined,address?:string,port?:number){
    const record=deviceId?this.records[deviceId]:undefined;
    const endpoint={address:address??record?.lanEndpoint?.address,port:port??record?.lanEndpoint?.port};
    const ctx=executionContext.getStore();checkpoint();const effect=ctx?.dispatched({kind:'lan',action:'TLS connection.open'});
    try{const result=await this.register(await this.lan.connect(record?.lastPeer,this.lanOwner,endpoint.address!,endpoint.port!),deviceId);ctx?.acknowledged(false,effect);return result;}
    catch(error){ctx?.acknowledged((error as any).uncertain===true,effect,true);throw error;}
  }
  private async register(connection:DeviceConnection,expectedDeviceId?:string){
    // Keep closed handles for explicit, verified forward cleanup; never silently reconnect.
    try{
      if(expectedDeviceId&&connection.peer.deviceId!==expectedDeviceId)deviceFail('DEVICE_MISMATCH','USB endpoint is another device; no target operations were attempted');
      const id=connection.peer.deviceId,previous=this.records[id];
      if(previous&&previous.identityFingerprint!==connection.peer.identityFingerprint)deviceFail('IDENTITY_COLLISION','saved device id has a different installation key; refusing silent replacement');
      const live=[...this.connections.values()].filter(c=>c.peer.deviceId===id&&!c.rpc.stream.destroyed);
      if(live.some(c=>c.peer.bootId!==connection!.peer.bootId||c.peer.daemonInstanceId!==connection!.peer.daemonInstanceId))deviceFail('IDENTITY_COLLISION','same device id claims two live boot/daemon generations');
      checkpoint();
      if(previous&&(previous.lastPeer.bootId!==connection.peer.bootId||previous.lastPeer.daemonInstanceId!==connection.peer.daemonInstanceId))this.generationChanged(id);
      const candidate={...this.records,[id]:{...previous,deviceId:id,identityFingerprint:connection.peer.identityFingerprint,lastPeer:connection.peer,lastSeen:Date.now(),...(connection.transport==='lan'?{lanEndpoint:{address:connection.address!,port:connection.port}}:{})}};
      atomicWriteJson(this.file,{schemaVersion:1,devices:candidate});this.records=candidate;this.connections.set(connection.id,connection);this.startHeartbeat(connection);this.pruneDeadConnections(id);
      log(`[devices] connection opened id=${connection.id} device=${id} transport=${connection.transport}${connection.serial?` serial=${connection.serial}`:''}`);
      return {ok:true,reused:false,...this.connectionView(connection),identity:connection.peer};
    }catch(error){try{if(!(await connection.close()).confirmed)throw Error();}catch{throw new DeviceError('FORWARD_CLEANUP_UNCONFIRMED','device registration failed and owned forward cleanup is unconfirmed',true);}throw error;}
  }
  async reconcile(deviceId:string,operationIds:string[],connectionId?:string){
    if(!Array.isArray(operationIds)||operationIds.length<1||operationIds.length>100||operationIds.some(id=>typeof id!=='string'||!/^[\w-]{1,128}$/.test(id)))deviceFail('INVALID_ARGUMENT','select 1..100 recorded Host operation ids');
    return this.call({deviceId,connectionId,method:'operations.reconcile',params:{operationIds}});
  }
  private connection(deviceId:string,connectionId?:string,includeClosed=false){
    if(!uuid(deviceId))deviceFail('DEVICE_REQUIRED','select a verified deviceId, not an ADB serial');
    const matches=[...this.connections.values()].filter(c=>c.peer.deviceId===deviceId&&(includeClosed||!c.rpc.stream.destroyed)&&(!connectionId||c.id===connectionId));
    if(!matches.length){
      const live=connectionId?[...this.connections.values()].filter(c=>c.peer.deviceId===deviceId&&!c.rpc.stream.destroyed):[];
      if(live.length)deviceFail('DEVICE_OFFLINE',`selected connectionId ${connectionId} is offline/expired (live connectionId: ${live.map(c=>c.id).join(', ')}); refresh process_list or reselect the active connection`);
      deviceFail('DEVICE_OFFLINE','device has no verified active connection; no ADB fallback was attempted');
    }
    if(matches.length!==1)deviceFail('CONNECTION_AMBIGUOUS',`select connectionId explicitly (${matches.map(c=>`${c.id}:${c.transport}`).join(', ')}); writes never fail over or replay`);return matches[0];
  }
  /** Resolve an already authenticated live handle only. No connect, probing, dispatch or failover. */
  connectionFor(selector:{deviceId?:string;connectionId?:string;serial?:string}={}):DeviceConnection {
    if(selector.deviceId!==undefined&&!uuid(selector.deviceId))deviceFail('DEVICE_REQUIRED','select a verified deviceId');
    if(selector.connectionId!==undefined&&(!selector.connectionId||typeof selector.connectionId!=='string'))deviceFail('INVALID_ARGUMENT','connectionId must be a nonempty string');
    if(selector.serial!==undefined&&(!selector.serial||typeof selector.serial!=='string'))deviceFail('INVALID_ARGUMENT','serial must be a nonempty string');
    const matches=[...this.connections.values()].filter(c=>!c.rpc.stream.destroyed&&
      (selector.deviceId===undefined||c.peer.deviceId===selector.deviceId)&&
      (selector.connectionId===undefined||c.id===selector.connectionId)&&
      (selector.serial===undefined||c.serial===selector.serial));
    if(!matches.length){
      if(selector.connectionId){
        const live=[...this.connections.values()].filter(c=>!c.rpc.stream.destroyed&&(selector.deviceId===undefined||c.peer.deviceId===selector.deviceId));
        if(live.length)deviceFail('DEVICE_OFFLINE',`session binding connectionId ${selector.connectionId} is offline/expired (live connectionId: ${live.map(c=>c.id).join(', ')}); refresh process_list to rebind`);
      }
      deviceFail('DEVICE_OFFLINE','selected device connection is not live and authenticated; no fallback was attempted');
    }
    if(matches.length!==1)deviceFail('CONNECTION_AMBIGUOUS',`select one authenticated device connection explicitly (${matches.map(c=>`${c.id}:${c.transport}`).join(', ')}); no failover`);
    return matches[0];
  }
  /** A later read may not turn a prior authenticated failure into an implicit reconnect. */
  hasConnectionHistory(selector:{serial:string}){return [...this.connections.values()].some(c=>c.serial===selector.serial);}
  /** Independently authenticated read/data stream, intentionally not a selectable control handle. */
  async openDataConnection(selector:{deviceId:string;connectionId:string}):Promise<DeviceConnection> {
    const base=this.connectionFor(selector);
    const existingPeer=this.dataPeers.get(base);
    if(existingPeer&&(existingPeer.rpc.stream.destroyed||existingPeer.rpc.closedReason)){
      this.invalidateDataConnection(base,existingPeer);
    }
    let job=this.dataChannels.get(base);
    if(this.baseClosing.has(base))deviceFail('DEVICE_OFFLINE','the selected base is closing; no replacement data stream was opened');
    if(!job){
      job=this.openFreshDataConnection(base);this.dataChannels.set(base,job);
      job.then(data=>{
        this.dataPeers.set(base,data);
        const onBaseClose=()=>{void detached(()=>this.closeData(data)).catch(()=>{});if(this.dataChannels.get(base)===job)this.dataChannels.delete(base);};
        const onDataClose=()=>{base.rpc.stream.off('close',onBaseClose);if(this.dataChannels.get(base)===job)this.dataChannels.delete(base);if(this.dataPeers.get(base)===data)this.dataPeers.delete(base);void detached(()=>this.closeData(data)).catch(()=>{});};
        data.rpc.stream.once('close',onDataClose);
        data.rpc.stream.once('end',onDataClose);
        // A peer-initiated socket event can run in the already-completed connect/read ALS
        // context. Exact owned transport cleanup is lifecycle work, not a new business effect;
        // do not poison its cached Promise with that old operation's checkpoint failure.
        base.rpc.stream.once('close',onBaseClose);
        if(data.rpc.stream.destroyed||data.rpc.closedReason)onDataClose();
        if(base.rpc.stream.destroyed||this.baseClosing.has(base))void detached(()=>this.closeData(data)).catch(()=>{});
      },()=>{if(this.dataChannels.get(base)===job)this.dataChannels.delete(base);});
    }
    const data=await job;if(data.rpc.stream.destroyed||data.rpc.closedReason){this.invalidateDataConnection(base,data);deviceFail('DEVICE_OFFLINE','pinned independent data stream closed; this read was not replayed');}return data;
  }
  /** Tear down a wedged read-only data stream (e.g. after DEVICE_RPC_TIMEOUT) so the next read opens a fresh channel without disturbing the control connection. */
  invalidateDataConnection(base:DeviceConnection,data:DeviceConnection){
    if(this.dataPeers.get(base)===data){this.dataPeers.delete(base);this.dataChannels.delete(base);}
    void detached(()=>this.closeData(data)).catch(()=>{});
  }
  private async openFreshDataConnection(base:DeviceConnection):Promise<DeviceConnection>{
    let data:DeviceConnection;
    if(base.transport==='adb')data=await this.adapter.connect(base.serial!,base.transportId,undefined,base.usbMode??'forward');
    else{
      data=await this.lan.connect(base.peer,this.lanOwner,base.address!,base.port);
    }
    if(data===base||data.rpc===base.rpc||data.id===base.id||data.peer.deviceId!==base.peer.deviceId||data.peer.bootId!==base.peer.bootId||data.peer.daemonInstanceId!==base.peer.daemonInstanceId||data.peer.identityFingerprint!==base.peer.identityFingerprint||base.rpc.stream.destroyed){
      try{await this.closeData(data);}catch{/* Preserve the identity failure, never touch the control stream. */}
      deviceFail('TARGET_CHANGED','independent data stream has a different authenticated installation or generation');
    }
    return data;
  }
  async disconnect(deviceId:string,connectionId?:string){
    const c=this.connection(deviceId,connectionId,true),ctx=executionContext.getStore();checkpoint();const effect=ctx?.dispatched({kind:'device',action:'connection.close'});
    try{this.noteClose(c,'disconnect','LOCAL_CLOSE');const cleanup=await this.closeBase(c);if(!cleanup.confirmed)throw Error();ctx?.acknowledged(false,effect);return {ok:true,connectionId:c.id,cleanup};}
    catch{ctx?.acknowledged(true,effect,true);throw new DeviceError('FORWARD_CLEANUP_UNCONFIRMED','device connection closed but its owned forward cleanup is unconfirmed',true);}
  }
  async call(args:{deviceId:string;connectionId?:string;method:string;params?:any;bootId?:string;daemonInstanceId?:string;expectedDeviceRevision?:number;budgetMs?:number}){
    const c=this.connection(args.deviceId,args.connectionId),mode=deviceMethodMode(args.method);
    if(args.budgetMs!==undefined&&(!Number.isInteger(args.budgetMs)||args.budgetMs<1||args.budgetMs>60000))deviceFail('INVALID_ARGUMENT','device budget must be an integer in 1..60000 ms');
    if(args.params!==undefined&&(!args.params||Array.isArray(args.params)||typeof args.params!=='object'))deviceFail('INVALID_ARGUMENT','device params must be an object');
    if(c.peer.capabilities.deniedMethods?.includes(args.method))deviceFail('PERMISSION_DENIED','connection is not permitted for this capability');
    if(c.peer.capabilities.methods[args.method]!==mode)deviceFail('CAPABILITY_UNSUPPORTED','connected device does not advertise this capability; no fallback');
    validateRuntimeAgentParams(args.method,args.params,c.peer);
    const ctx=executionContext.getStore();checkpoint();
    if(mode==='write'){
      if(!ctx?.operationId)deviceFail('OPERATION_REQUIRED','device mutations must enter the shared Host operation coordinator');
      if(ctx.connectionOnly)deviceFail('OPERATION_REQUIRED','connection recovery cannot dispatch device mutations');
      if(ctx.securityOnly&&!(args.method==='early.revoke'||args.method==='lan.configure'&&args.params?.enabled===false||args.method==='rootWatch.stop'))deviceFail('OPERATION_REQUIRED','quarantined security control can only revoke cache, disable LAN or stop an exact owned rootWatch');
      if(ctx.resource!=='device:'+args.deviceId&&ctx.resource!==deviceOperationResource(args.deviceId,args.method,args.params))deviceFail('TARGET_CHANGED','Host operation is bound to another resource; no cross-device dispatch');
      if(args.bootId!==c.peer.bootId||args.daemonInstanceId!==c.peer.daemonInstanceId)deviceFail('TARGET_CHANGED','send the observed device bootId and daemonInstanceId; no automatic rebinding');
      if(!Number.isSafeInteger(args.expectedDeviceRevision)||args.expectedDeviceRevision < 0)deviceFail('DEVICE_VERSION_REQUIRED','send the observed device stateRevision');
      if(['operations.resolve','agent.controller.recover'].includes(args.method)&&ctx.principalRole!=='operator')deviceFail('OPERATOR_REQUIRED','only an authenticated Host operator can explicitly recover unknown device/runtime effects');
    }
    const budget=Math.min(60000,Math.max(1,Math.floor(args.budgetMs||15000)),ctx?.remainingMs?.()??60000);
    const target={deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId};
    const meta=mode==='write'?{operationId:ctx!.operationId,expectedRevision:args.expectedDeviceRevision,actor:ctx!.principalRole,budgetMs:budget}:undefined;
    const effect=mode==='write'?ctx?.dispatched({kind:'device',action:args.method}):undefined;
    try{
      const data=mode==='read'&&DEVICE_DATA_METHODS.has(args.method)?await this.openDataConnection({deviceId:c.peer.deviceId,connectionId:c.id}):undefined;
      if(data&&(data.peer.capabilities.deniedMethods?.includes(args.method)||data.peer.capabilities.methods[args.method]!=='read'))deviceFail('PERMISSION_DENIED','independent data connection does not grant this read');
      const result=await (data?.rpc??c.rpc).request(args.method,args.params||{},target,meta,budget);
      const uncertain=result.state==='unknown'||result.uncertain===true;
      const failed=result.state==='failed'||result.ok===false;
      const shouldLift=uncertain||result.state==='failed'||(args.method==='agent.events.read'&&result.ok===false);
      if(mode==='write')ctx?.acknowledged(uncertain,effect,result.state==='failed');
      const rawErr=(result as any).error;
      const errMsg=typeof rawErr==='string'&&rawErr?rawErr:typeof rawErr?.message==='string'?rawErr.message:typeof (result as any).message==='string'?(result as any).message:'';
      const errCode=typeof (result as any).code==='string'&&(result as any).code? (result as any).code
        :typeof rawErr?.code==='string'&&rawErr.code?rawErr.code
        :uncertain?'UNKNOWN_EXECUTION':result.state==='failed'?'DEVICE_OPERATION_FAILED':undefined;
      const effectiveCode=uncertain?'UNKNOWN_EXECUTION':errCode;
      const topHint=effectiveCode?errorHint(String(effectiveCode),errMsg):undefined;
      const failureFields=shouldLift?{
        ...(effectiveCode?{code:effectiveCode}:{}),
        ...(errMsg?{error:errMsg}:{}),
        ...(topHint?{hint:topHint}:{}),
        ...(Number.isSafeInteger((result as any).currentStateRevision)?{currentStateRevision:(result as any).currentStateRevision}:{}),
        ...((uncertain||errCode==='UNKNOWN_EXECUTION')?{nextSteps:unknownExecutionNextSteps({operationId:ctx?.operationId??(typeof args.params?.operationId==='string'?args.params.operationId:undefined),deviceId:c.peer.deviceId,...(errCode==='UNKNOWN_EXECUTION'&&/unresolved side effects/i.test(errMsg)?{deviceUnresolved:true}:{})})}:{}),
      }:{};
      const deviceResolveNote=!uncertain&&!failed&&args.method==='operations.resolve'
        ?{
          hint:`Device unknown operation resolved; because this ran with operator credential, Host control on device:${c.peer.deviceId} may now be operator-held — run \`adh control release --resource device:${c.peer.deviceId} --operator --json\` before resuming AI writes.`,
          nextSteps:postResolveNextSteps('device:'+c.peer.deviceId,'operator'),
        }
        :{};
      return {ok:!uncertain&&!failed,deviceId:c.peer.deviceId,bootId:c.peer.bootId,connectionId:c.id,result,
        ...failureFields,
        ...deviceResolveNote,
        ...(uncertain?{code:'UNKNOWN_EXECUTION',uncertain:true}:{})};
    }catch(error){if(mode==='write')ctx?.acknowledged((error as any).uncertain===true,effect,true);throw error;}
  }
  async closeAll(){
    for(const base of this.heartbeats.keys())this.stopHeartbeat(base);
    const data=await Promise.all([...this.dataChannels.values()].map(job=>job.catch(()=>undefined))),results=[];
    for(const c of data)if(c)results.push(await this.closeData(c));
    for(const c of this.connections.values()){this.noteClose(c,'shutdown','LOCAL_CLOSE');results.push(await this.closeBase(c));}
    this.connections.clear();this.dataChannels.clear();return results;
  }
  close(){for(const base of this.heartbeats.keys())this.stopHeartbeat(base);for(const c of this.connections.values()){this.noteClose(c,'shutdown','LOCAL_CLOSE');c.rpc.close();void detached(()=>this.closeBase(c)).catch(()=>{});}this.connections.clear();}
}
