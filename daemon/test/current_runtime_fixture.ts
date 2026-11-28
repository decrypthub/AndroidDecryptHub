import {Duplex} from 'node:stream';
import {createHash} from 'node:crypto';
import {sessions} from "../src/session_store.ts";
import {setDevicesForTests} from '../src/device_host.ts';
import {DeviceError} from '../src/device_protocol.ts';
import {forgetRuntimeController} from '../src/runtime_gateway.ts';

// Test-only current Device/Runtime responder. Commands are objects, not TCP frames.
export const fixtureReplies=new Map<string,{resolve:(value:any)=>void;reject:(error:Error)=>void}>();
const connections=new Map<string,any>(),events=new Map<string,any[]>();let sequence=0;
const bootId='22222222-2222-4222-9222-222222222222',daemonInstanceId='33333333-3333-4333-9333-333333333333';
const ops=['compat_probe','art_dexfiles','write','native_call','native_hook','capture_policy','capture_families','capture_start','capture_stop','capture_methods','java_capture','java_hook','detect_modules','scan','hook','trigger','dump_dex','unpack','jni_env_hook'];
const methods=Object.fromEntries(['device.state','scope.get','applications.list','agent.request.read','agent.request.controlledRead','agent.controller.status','agent.bulk.events'].map(m=>[m,'read']).concat(['agent.controller.claim','agent.controller.renew','agent.request.write','agent.controller.release'].map(m=>[m,'write'])));
function connection(serial:string){
 const existing=connections.get(serial);if(existing)return existing;
 const hash=createHash('sha256').update(serial).digest('hex'),deviceId=`${hash.slice(0,8)}-${hash.slice(8,12)}-4${hash.slice(13,16)}-9${hash.slice(17,20)}-${hash.slice(20,32)}`;
 const stream=new Duplex({read(){},write(_c,_e,cb){cb();}});let revision=0;
 const c:any={id:'fixture-'+serial,transport:'adb',serial,peer:{protocol:'adh.device/1',deviceId,bootId,daemonInstanceId,capabilities:{methods},info:{}},rpc:{stream,request:async(method:string,params:any,_target:any,_meta:any,budget=15000)=>{
  if(method==='device.state')return {stateRevision:revision};
  if(method==='scope.get')return {document:{version:2,mode:'allowlist',packages:[...new Set([...sessions.values()].map(s=>s.package))]},scopeRevision:'fixture-scope',stateRevision:revision};
  if(method==='applications.list')return {applications:[...new Set([...sessions.values()].map(s=>s.package))].map(p=>({p,l:p,s:false})),revision:1,nextOffset:null};
  const target=params.target,s=[...sessions.values()].find(s=>s.route?.kind==='device-runtime'&&s.route.target.agentInstanceId===target?.agentInstanceId);
  if(!s)throw new DeviceError('TARGET_REQUIRED','fixture target is absent');
  const envelope=(response:any)=>({target,response:{t:'cmdResult',id:'fixture-response',ok:true,...response}});
  if(method==='agent.controller.status')return envelope({controller:{controllerVersion:'0',state:'unowned'}});
  if(method==='agent.controller.claim'||method==='agent.controller.renew'){revision++;return {state:'succeeded',stateRevision:revision,result:envelope({controller:{handle:'a'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})};}
  if(method==='agent.bulk.events'){
   const rows=events.get(s.sessionId)??[],after=Number(params.afterSeq),selected=rows.slice(after,after+8),next=after+selected.length;
   return envelope({ok:true,afterSeq:String(after),nextSeq:String(next),headSeq:String(rows.length),oldestSeq:rows.length?'1':'0',records:selected,gaps:[],more:next<rows.length,dropped:{busy:'0',overwritten:'0'}});
  }
  const command=params.command??{op:params.op,args:params.args},id='fixture-command-'+(++sequence);
  let timer:any;
  const result=await new Promise<any>((resolve,reject)=>{
   fixtureReplies.set(id,{resolve,reject});timer=setTimeout(()=>{fixtureReplies.delete(id);reject(new DeviceError('DEVICE_RPC_TIMEOUT','fixture command deadline',method==='agent.request.write'));},budget);timer.unref();
   const responder=runtimeFixtures.get(s.sessionId);if(!responder){reject(new DeviceError('DEVICE_DISCONNECTED','fixture disconnected',true));return;}
   try{responder.execute({...command.args,t:'cmd',id,op:command.op});}catch(error){reject(error);}
  }).finally(()=>{clearTimeout(timer);fixtureReplies.delete(id);});
  if(method==='agent.request.write'){revision++;return {state:'succeeded',stateRevision:revision,result:envelope({operation:{state:'succeeded',response:result}})};}
  return envelope(method==='agent.request.controlledRead'?{response:result}:result);
 }}};
 connections.set(serial,c);return c;
}
function select(selector:any={}){const candidates=[...connections.values()].filter(c=>(!selector.serial||selector.serial===c.serial)&&(!selector.deviceId||selector.deviceId===c.peer.deviceId)&&(!selector.connectionId||selector.connectionId===c.id));if(candidates.length!==1)throw new DeviceError('DEVICE_OFFLINE','fixture connection absent/ambiguous');return candidates[0];}
function install(){setDevicesForTests({connectionFor:select,openDataConnection:async(selector:any)=>select(selector),hasConnectionHistory:()=>true}as any);}
class RuntimeFixtures extends Map<string,{execute:(command:any)=>void}>{
 set(sid:string,responder:{execute:(command:any)=>void}){
  const s=sessions.get(sid);if(!s)throw Error('create the fixture session first');forgetRuntimeController(sid);
  const serial=s.deviceBinding?.serial||'current-fixture',c=connection(serial),target={deviceId:c.peer.deviceId,bootId,package:s.package,process:s.process||s.package,pid:s.pid,uid:s.uid,starttimeTicks:s.starttimeTicks||'1',agentInstanceId:createHash('sha256').update(sid+':'+(++sequence)).digest('hex').slice(0,32)};
  (s as any).route={kind:'device-runtime',connectionId:c.id,serial,daemonInstanceId,target,readOps:['ping','maps','read','list_dir','read_file'],controller:{protocol:'adh.controller/1',controlledOps:ops,controlledReadActions:Object.fromEntries(ops.map(op=>[op,['status','list','read','peek']]))}}as any;
  (s as any).deviceBinding={kind:'device-runtime',deviceId:c.peer.deviceId,connectionId:c.id,serial,bootId,daemonInstanceId,package:s.package,target,process:{pid:s.pid,uid:s.uid,starttimeTicks:s.starttimeTicks||'1',name:s.process||s.package}}as any;
  s.caps={...(s.caps??{}),ops:[...new Set([...(s.caps?.ops??[]),'ping','maps','read','list_dir','read_file'])]};
  s.controller=(s.route as any).controller;
  install();return super.set(sid,responder);
 }
 delete(sid:string){forgetRuntimeController(sid);events.delete(sid);return super.delete(sid);}
 clear(){for(const id of this.keys())forgetRuntimeController(id);super.clear();events.clear();for(const c of connections.values())c.rpc.stream.destroy();connections.clear();}
 disconnect(sid:string,reason:string){for(const pending of fixtureReplies.values())pending.reject(new DeviceError('DEVICE_DISCONNECTED',reason,true));this.delete(sid);}
}
export const runtimeFixtures=new RuntimeFixtures();
export function seedRuntimeCaptures(sid:string,captures:any[]){events.set(sid,captures.map((payload,index)=>({seq:String(index+1),kind:'native',payload})));}
