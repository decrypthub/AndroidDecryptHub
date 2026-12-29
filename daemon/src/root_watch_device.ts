import {mkdirSync,openSync,writeSync,fsyncSync,closeSync} from 'node:fs';
import {join,dirname,resolve} from 'node:path';
import {DeviceError,type RuntimeAgentTarget} from './device_protocol.ts';
import {callDeviceCapability,requireDeviceConnection} from './device_bridge.ts';
import {callDeviceDataCapability} from './device_data.ts';
import {withDeviceScope,independentDeviceScope} from './agent_scope.ts';
import {detached} from './execution_context.ts';
import {scanJsonlSync} from './jsonl_stream.ts';
import {normalizeRootWatch, projectRootSample, type RootWatchTarget} from "./root_watch_model.ts";
import type {DeviceConnection} from './transport/device_transport.ts';
import {atomicWriteJson} from './storage.ts';
import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';

interface DeviceRun {id:string;sid:string;base:DeviceConnection;target:Readonly<RuntimeAgentTarget>;file:string;afterSeq:number;status:any;ticket?:string;ticketExpires?:number;pending?:Promise<void>;timer?:ReturnType<typeof setInterval>;archiveError?:string;sha256?:string}
const runs=new Map<string,DeviceRun>();
const scope=(r:DeviceRun)=>({deviceId:r.base.peer.deviceId,connectionId:r.base.id,package:String(r.target.package),session:r.sid,...(r.base.serial?{serial:r.base.serial}:{})});
const ordinary=(r:DeviceRun,fn:()=>Promise<any>)=>detached(()=>independentDeviceScope(scope(r),fn));
function observed(result:any){if(result?.state!=='succeeded'||!result.result||result.uncertain)throw new DeviceError(result?.code||'UNKNOWN_EXECUTION','collector effect was not confirmed; inspect its Device operation, never retry',result?.state==='unknown'||result?.uncertain===true);return result.result;}
function get(id:string){const r=runs.get(id);if(!r)throw new DeviceError('TRANSFER_EXPIRED','collector is not attached to this Host lifetime; retained PC artifact is not deleted and absence does not prove non-execution');return r;}
export const isDeviceRootWatchRun=(id:string)=>runs.has(id);

export async function prepareDeviceRootWatch(serial?:string){
 const base=await requireDeviceConnection(serial);
 return withDeviceScope({deviceId:base.peer.deviceId,connectionId:base.id,...(base.serial?{serial:base.serial}:{})},async()=>{
  const state=await callDeviceCapability('device.state',{},base.serial);
  return {...observed(await callDeviceCapability('rootWatch.prepare',{},base.serial,{expectedRevision:state.stateRevision,budgetMs:45000})),deviceId:base.peer.deviceId,via:'device'};
 });
}
export async function startDeviceRootWatch(target:RootWatchTarget,args:Record<string,any>,dataDir:string){
 const spec=normalizeRootWatch(args);const {getRuntimeControllerDelegation,callRuntimeOwnedDevice}=await import('./runtime_gateway.ts');
 const delegation=await getRuntimeControllerDelegation(target.sessionId);
 const value=observed(await callRuntimeOwnedDevice('rootWatch.start',{spec},target.sessionId,15000));
 if(!/^[a-f0-9-]{36}$/.test(value.id??'')||Object.entries(delegation.target).some(([key,expected])=>value.target?.[key]!==expected))throw new DeviceError('INVALID_REPLY','collector acknowledgement target/id mismatch',true);
 const file=join(resolve(dataDir),'root-watch',value.id+'.jsonl');mkdirSync(dirname(file),{recursive:true});
 // A new run never truncates an existing retained artifact.
 const fd=openSync(file,'wx',0o600);fsyncSync(fd);closeSync(fd);
 const run:DeviceRun={id:value.id,sid:target.sessionId,base:delegation.base,target:delegation.target,file,afterSeq:0,status:value};runs.set(run.id,run);
 atomicWriteJson(file+'.provenance.json',{schemaVersion:1,id:run.id,target:run.target,deviceId:run.base.peer.deviceId,bootId:run.base.peer.bootId,source:'rootWatch',createdAt:Date.now(),complete:false});
 const tick=()=>ordinary(run,()=>sync(run)).catch(error=>{run.archiveError=String(error?.message||error);if(run.timer)clearInterval(run.timer);});
 run.timer=setInterval(()=>{void tick();},100);run.timer.unref();void tick();
 return {...spec,...value,via:'device',session:run.sid,output:file,identityScope:'Authenticated Device runtime generation and controller; bounded fixed collector'};
}
async function sync(run:DeviceRun):Promise<void>{
 if(run.pending)return run.pending;
 if(run.sha256&&!run.status.running&&!run.status.hasMore)return;
 if(run.archiveError)throw new DeviceError('ARCHIVE_FAILED',run.archiveError);
 const job=(async()=>{
  if(!run.ticket||Date.now()>=(run.ticketExpires??0)){
   const allowed=await callDeviceCapability('rootWatch.authorize',{id:run.id},run.base.serial);
   if(!/^[a-f0-9]{64}$/.test(allowed?.dataTicket??'')||!Number.isFinite(allowed.expiresInMs)||allowed.expiresInMs<=0||allowed.expiresInMs>30000)throw new DeviceError('INVALID_REPLY','collector data ticket invalid');
   run.ticket=allowed.dataTicket;run.ticketExpires=Date.now()+allowed.expiresInMs-1000;
  }
  const read=()=>callDeviceDataCapability('rootWatch.read',{id:run.id,ticket:run.ticket,afterSeq:run.afterSeq,limit:8},run.base);
  let page;
  try{page=await read();}catch(error){
    if(!['DATA_TICKET_EXPIRED','DATA_BUDGET_EXHAUSTED'].includes((error as any)?.code))throw error;
    const allowed=await callDeviceCapability('rootWatch.authorize',{id:run.id},run.base.serial);
    if(!/^[a-f0-9]{64}$/.test(allowed?.dataTicket??'')||!Number.isFinite(allowed.expiresInMs)||allowed.expiresInMs<=0||allowed.expiresInMs>30000)throw new DeviceError('INVALID_REPLY','collector data ticket invalid');
    run.ticket=allowed.dataTicket;run.ticketExpires=Date.now()+allowed.expiresInMs-1000;
    page=await read(); // one READ-only reauthorization, never another start/prepare
  }
  if(page?.id!==run.id||!Array.isArray(page.events)||page.events.length>8||!Number.isSafeInteger(page.nextSeq)||page.nextSeq<run.afterSeq||typeof page.hasMore!=='boolean')throw new DeviceError('INVALID_REPLY','collector data page invalid');
  let seq=run.afterSeq;const lines:string[]=[];
  for(const event of page.events){if(!Number.isSafeInteger(event?.seq)||event.seq<=seq||event.seq>8192)throw new DeviceError('SOURCE_CONFLICT','collector sequence is not increasing');seq=event.seq;lines.push(JSON.stringify(event)+'\n');}
  if(seq!==page.nextSeq||page.hasMore&&!lines.length)throw new DeviceError('INVALID_REPLY','collector cursor did not match committed records');
  if(lines.length){
   const bytes=Buffer.from(lines.join(''));const fd=openSync(run.file,'a',0o600);
   try{let at=0;while(at<bytes.length){const n=writeSync(fd,bytes,at,bytes.length-at);if(n<=0)throw new Error('artifact append did not progress');at+=n;}fsyncSync(fd);}finally{closeSync(fd);}
  }
  // Never acknowledge in-memory cursor before the PC file fsync succeeds.
  run.afterSeq=seq;run.status=page;
  if(!page.running&&!page.hasMore){
   if(run.timer)clearInterval(run.timer);
   const digest=createHash('sha256');for await(const chunk of createReadStream(run.file))digest.update(chunk);run.sha256=digest.digest('hex');
   atomicWriteJson(run.file+'.provenance.json',{schemaVersion:1,id:run.id,target:run.target,source:'rootWatch',committedSeq:run.afterSeq,sha256:run.sha256,complete:page.complete===true,finishedAt:Date.now()});
  }
 })();
 run.pending=job;try{await job;}catch(error){run.archiveError=String((error as Error).message);if(run.timer)clearInterval(run.timer);throw error;}finally{if(run.pending===job)run.pending=undefined;}
}
export async function statusDeviceRootWatch(id:string){
 const run=get(id);try{await ordinary(run,()=>sync(run));}catch{ /* preserve committed PC data, explicitly incomplete */ }
 return {...run.status,output:run.file,sha256:run.sha256,committedSeq:run.afterSeq,via:'device',complete:run.status?.complete===true&&!run.archiveError,...(run.archiveError?{archiveError:run.archiveError,complete:false}:{}),deviceId:run.base.peer.deviceId};
}
export async function readDeviceRootWatch(id:string,args:Record<string,any>){
 const run=get(id),state=await statusDeviceRootWatch(id);const after=args.afterSeq??0,limit=args.limit??8;
 if(!Number.isSafeInteger(after)||after<0||after>8192||!Number.isSafeInteger(limit)||limit<1||limit>32)throw new DeviceError('INVALID_ARGUMENT',`collector page outside budget: afterSeq must be integer 0..8192 (got ${JSON.stringify(after)}) and limit must be integer 1..32 (got ${JSON.stringify(limit)})`);
 const selected:any[]=[];
 for(const line of scanJsonlSync(run.file,{strict:true,maxLineBytes:512*1024})){const record=JSON.parse(line.text);if(record.seq>after){selected.push(record);if(selected.length>limit)break;}}
 const page=selected.slice(0,limit);return {...state,events:page.map(record=>projectRootSample(record,args)),nextSeq:page.at(-1)?.seq??after,hasMore:selected.length>limit};
}
export async function stopDeviceRootWatch(id:string){
 const run=get(id);return withDeviceScope(scope(run),async()=>{
  const state=await callDeviceCapability('device.state',{},run.base.serial);
  observed(await callDeviceCapability('rootWatch.stop',{id},run.base.serial,{expectedRevision:state.stateRevision}));
  return statusDeviceRootWatch(id);
 });
}
