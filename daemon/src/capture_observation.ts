import {performance} from 'node:perf_hooks';
import {withDeviceScope,verifyAgentBinding} from './agent_scope.ts';
import {callDeviceCapability} from './device_bridge.ts';
import {runtimeControllerView} from './runtime_gateway.ts';
import {DeviceError} from './device_protocol.ts';
import {validCaptureSnapshot,type CaptureObservation} from '../../shared/capture_snapshot.ts';

/** Only this fixed method may cross the observation adapter. No generic command callback. */
export class CaptureObserver {
 private cache=new Map<string,{value:CaptureObservation;at:number}>();
 private call:(session:any)=>Promise<any>;private now:()=>number;private mono:()=>number;
 constructor(call:(session:any)=>Promise<any>,now=()=>Date.now(),mono=()=>performance.now()){this.call=call;this.now=now;this.mono=mono;}
 async read(session:any):Promise<CaptureObservation>{
  const r=session?.route;if(r?.kind!=='device-runtime')throw new DeviceError('TARGET_REQUIRED','explicit authenticated Runtime target required');
  const key=JSON.stringify(Object.keys(r.target).sort().map(k=>[k,r.target[k]])),cached=this.cache.get(key),start=this.mono();
  try{
   if(!session.online)throw new DeviceError('TARGET_OFFLINE','observation route is offline');
   const result=await this.call(session),elapsed=Math.max(0,this.mono()-start);
   if(!result?.target||Object.keys(r.target).some(k=>r.target[k]!==result.target[k])||Object.keys(result.target).length!==Object.keys(r.target).length)throw new DeviceError('TARGET_CHANGED','snapshot belongs to another complete target generation');
   if(result.protocol!=='adh.capture.snapshot/1'||result.response?.ok!==true){throw new DeviceError(String(result?.response?.error??'AGENT_INVALID_REPLY'),'snapshot unavailable; no control fallback');}
   const snapshot=result.response.snapshot;
   if(!validCaptureSnapshot(snapshot)||!Number.isSafeInteger(result.sampleAgeMs)||result.sampleAgeMs<0)throw new DeviceError('AGENT_INVALID_REPLY','invalid capture snapshot or age');
   const local=runtimeControllerView(session.sessionId),ageMs=result.sampleAgeMs+elapsed;
   const owned=local.heldByThisHost&&!local.unknown&&(local.expiresAt??0)>this.now()&&local.epoch===snapshot.controller.epoch&&snapshot.controller.state==='held';
   const value:CaptureObservation={freshness:ageMs<=5000?'fresh':'historical',snapshot,authority:owned?'owned':snapshot.controller.state==='held'?'readonly-other':'readonly',receivedAt:this.now(),ageMs,rpcCount:1};
   this.cache.delete(key);this.cache.set(key,{value:structuredClone(value),at:this.mono()});
   while(this.cache.size>128)this.cache.delete(this.cache.keys().next().value!);
   return value;
  }catch(error){
   const code=(error as {code?:string}).code??'OBSERVATION_UNAVAILABLE';
   // Revocation, identity, schema and unsupported failures never reveal a cached snapshot.
   const historical=['TARGET_OFFLINE','DEVICE_OFFLINE','DEVICE_DISCONNECTED','CONNECTION_CLOSED','AGENT_UNAVAILABLE','AGENT_TIMEOUT','TIMEOUT','SNAPSHOT_BUSY'].includes(code)&&cached;
   if(!historical){this.cache.delete(key);return {freshness:'unavailable',snapshot:null,authority:'unavailable',rpcCount:session.online?1:0,code};}
   return {...structuredClone(cached.value),freshness:'historical',authority:'unavailable',ageMs:(cached.value.ageMs??0)+Math.max(0,this.mono()-cached.at),rpcCount:session.online?1:0,code};
  }
 }
}
const observer=new CaptureObserver(async session=>{
 const r=session.route;
 return withDeviceScope({deviceId:r.target.deviceId,connectionId:r.connectionId,package:r.target.package,session:session.sessionId,...(r.serial?{serial:r.serial}:{})},async()=>{
  await verifyAgentBinding(session);
  return callDeviceCapability('agent.capture.snapshot',{target:r.target},r.serial,{budgetMs:5000,connectionId:r.connectionId});
 });
});
export const observeCaptureSession=(session:any)=>observer.read(session);
