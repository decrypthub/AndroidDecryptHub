import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {DeviceRpcClient,deviceFrame,DEVICE_PROTOCOL,type RuntimeAgentTarget} from '../src/device_protocol.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {refreshRuntimeSessions,forgetRuntimeController} from '../src/runtime_gateway.ts';
import {captureControlAction,emptyCaptureConfig} from '../src/capture_controls.ts';
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';
import {sessions} from "../src/session_store.ts";
import {forgetCaptureSession} from "../src/capture_service.ts";
import {MCP_MAP} from '../src/mcp.ts';
const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:'a'.repeat(32),package:'com.adh.controlwirefixture',process:'com.adh.controlwirefixture',pid:44,uid:10001,starttimeTicks:'77'};

test('real CaptureControls -> shared gateway preserves the original failed select receipt and never replays an apply',async()=>{
 const root=mkdtempSync(join(tmpdir(),'adh-controls-wire-')),frames:any[]=[];let revision=0,connects=0,adb=0;
 const methods={'agent.routes':'read','device.state':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.request.controlledRead':'read','agent.request.write':'write','agent.bulk.events':'read'};
 const native={ok:true,catalog:'native-capture/3',revision:'2',on:false,methods:Array.from({length:14},(_,i)=>({id:'native.fixture'+i,families:16,requested:true,requires:[],ownedSlots:0,changedSlots:0,unreadableSlots:0,state:'not-armed'}))};
 const java={ok:true,catalog:'',revision:'2',on:false,settling:false,discovered:false,truncated:false,methods:[]as any[]};
 const policy='d=0,h=0,s=0,a=0,t=0,e=0,y=0';
 function connection(data:boolean):AdbConnection{
  let stream:Duplex;
  stream=new Duplex({read(){},write(bytes,_encoding,done){
   const f=JSON.parse(bytes.subarray(4).toString());frames.push(f);done();const reply=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
   const wrapped=(response:any)=>({target,response:{t:'cmdResult',id:f.id,ok:true,...response}});
   if(data){assert.equal(f.method,'agent.bulk.events');reply(wrapped({op:'events_read',afterSeq:f.params.afterSeq,nextSeq:f.params.afterSeq,headSeq:f.params.afterSeq,oldestSeq:'0',records:[],gaps:[],more:false,dropped:{busy:'0',overwritten:'0'}}));return;}
   if(f.method==='agent.routes')reply({routes:[{target,agentAbi:'arm64-v8a',readOps:[],controller:{protocol:'adh.controller/1',controlledOps:['capture_stop','capture_methods','java_capture','capture_policy','capture_start'],controlledReadActions:{capture_methods:['status'],java_capture:['status'],capture_policy:['status']}},bulk:{protocol:'adh.bulk/1'}}]});
   else if(f.method==='device.state')reply({stateRevision:revision});
   else if(f.method==='agent.controller.status')reply(wrapped({controller:{controllerVersion:'0',resourceVersion:'0'}}));
   else if(f.method==='agent.controller.claim')reply({operationId:f.meta.operationId,state:'succeeded',stateRevision:++revision,result:wrapped({controller:{handle:'c'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})});
   else if(f.method==='agent.request.controlledRead')reply(wrapped({op:'controller_dispatch',response:f.params.op==='capture_methods'?native:f.params.op==='java_capture'?java:{ok:true,policy}}));
   else if(f.method==='agent.request.write'){
    let result:any;
    if(f.params.op==='java_capture'&&f.params.args.action==='discover'){java.discovered=true;java.catalog='java-crypto/1:fixture';java.revision='3';java.methods=[{id:'java.fixture.digest',families:1,requires:[],requested:false,active:false,state:'not-installed'}];result=java;}
    else if(f.params.op==='capture_stop')result={ok:true,on:false,pendingSlots:0,javaPending:0};
    else if(f.params.op==='capture_methods'){
     assert.deepEqual(f.params.args,{action:'set',catalog:'native-capture/3',revision:'2',selection:'0'.repeat(14)});
     result={...native,ok:false,error:'INVALID_REQUEST'};
    }else throw Error('a failed select must not continue/replay another Runtime effect: '+f.params.op);
    const record=wrapped({op:'controller_dispatch',ok:result.ok,operation:{operationId:f.meta.operationId,state:result.ok?'succeeded':'failed',response:result}});
    reply({operationId:f.meta.operationId,state:result.ok?'succeeded':'failed',mayHaveExecuted:true,stateRevision:++revision,result:record});
   }else throw Error('unexpected control method '+f.method);
  }});
  const rpc=new DeviceRpcClient(stream);return{id:data?'controls-data':'controls-base',transport:'adb',serial:'fixture-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{abi:'wrong-envelope-level',sdk:999,info:{model:'fixture',abi:'arm64-v8a',android:'15',sdk:35,binderProtocol:21}},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
 }
 const base=connection(false),adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('no ADB in CaptureControls wire fixture');});adapter.connect=async()=>++connects===1?base:connection(true);
 const devices=new Devices(join(root,'devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);let sid='';
 try{
  const [session]=await refreshRuntimeSessions(target.package,base);sid=session.sessionId;assert.equal(session.abi,'arm64-v8a');assert.equal(session.sdk,35);assert.equal(session.android,'15');
  const scope={session:sid,deviceId:target.deviceId,connectionId:base.id,serial:base.serial,package:target.package};
  const invoke=async(action:string,extra:any={})=>{const s=getOperations().snapshot(targetResource(sid));const args={...scope,action,...extra,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch,...(action==='apply'?{idempotencyKey:'wire-failed-apply-once'}:{})}};return executeManaged({name:'capture_controls',mode:'write',session:sid},args,{role:'ai',id:'controls-wire',source:'test'},()=>captureControlAction(args));};
  assert.equal((await invoke('claim')).controller.epoch,'1');const discovered=await invoke('discover');assert.equal(discovered.runtime.java.discovered,true);
  const config=emptyCaptureConfig();config.features.digest={enabled:true,methods:['java.fixture.digest']};
  const args={expectedRevision:discovered.revision,runtimeToken:discovered.runtime.token,config};
  const failed=await invoke('apply',args);assert.equal(failed.ok,false);assert.equal(failed.state,'failed');assert.equal(failed.stage,'select');assert.equal(failed.code,'INVALID_REQUEST');assert.equal(failed.automaticRetry,false);assert.equal(failed._operation.mayHaveExecuted,true);
  assert.deepEqual(failed.receipts.map((r:any)=>r.op),['host-drain','capture_stop','capture_methods']);const receipt=failed.receipts.at(-1);assert.equal(receipt.code,'INVALID_REQUEST');assert.equal(receipt.mayHaveExecuted,true);assert.equal(receipt.deviceOperationId,receipt.runtimeOperationId);assert.ok(receipt.deviceOperationId.startsWith(failed._operation.id+'-d'));
  const count=frames.filter(f=>f.method==='agent.request.write').length;const repeated=await invoke('apply',args);assert.equal(repeated._operation.id,failed._operation.id);assert.equal(repeated.code,'INVALID_REQUEST');assert.equal(frames.filter(f=>f.method==='agent.request.write').length,count,'same Host intent returns retained failure; no apply/stop/set replay');
  const observed=await captureControlAction({...scope,action:'get'});assert.ok('lastIntent'in observed);assert.equal(observed.lastIntent.stage,'select');assert.equal(observed.lastIntent.code,'INVALID_REQUEST');assert.equal(native.revision,'2');assert.equal(java.methods[0].active,false);assert.equal(adb,0);
  for(const name of ['capture_start','capture_stop']){const tool=MCP_MAP.get(name)!;assert.match(tool.description,/独立|journal/);assert.doesNotMatch(tool.description,/EVP\/SSL pointer|resets the agent ring/);}
 }finally{forgetCaptureSession(sid);forgetRuntimeController(sid);sessions.delete(sid);await devices.closeAll();devices.close();rmSync(root,{recursive:true,force:true});}
});

test('#3: capture_controls get/discover token matches apply even after live connection rotation (A -> B)',async()=>{
 const root=mkdtempSync(join(tmpdir(),'adh-controls-token-'));let revision=0,connects=0,activeBase='conn-A';
 const methods={'agent.routes':'read','device.state':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.request.controlledRead':'read','agent.request.write':'write','agent.bulk.events':'read'};
 const native={ok:true,catalog:'native-capture/3',revision:'2',on:false,methods:[
  {id:'native.SSL_write',families:16,requested:false,requires:[],ownedSlots:0,changedSlots:0,unreadableSlots:0,state:'not-armed',active:false,authorized:true},
  {id:'native.SSL_read',families:16,requested:false,requires:[],ownedSlots:0,changedSlots:0,unreadableSlots:0,state:'not-armed',active:false,authorized:true},
 ]};
 const java={ok:true,catalog:'java-crypto/1:fixture',revision:'2',on:false,settling:false,discovered:true,truncated:false,methods:[
  {id:'java.fixture.digest',families:1,requires:[],requested:false,active:false,state:'not-installed'},
 ]};
 let policy='d=0,h=0,s=0,a=0,t=0,e=0,y=0';
 function makeConn(id:string,data:boolean):AdbConnection{
  let stream:Duplex;
  stream=new Duplex({read(){},write(bytes,_enc,done){
   const f=JSON.parse(bytes.subarray(4).toString());done();const reply=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
   const wrapped=(response:any)=>({target,response:{t:'cmdResult',id:f.id,ok:true,...response}});
   if(data){reply(wrapped({op:'events_read',afterSeq:f.params.afterSeq,nextSeq:f.params.afterSeq,headSeq:f.params.afterSeq,oldestSeq:'0',records:[],gaps:[],more:false,dropped:{busy:'0',overwritten:'0'}}));return;}
   if(f.method==='agent.routes')reply({routes:[{target,agentAbi:'arm64-v8a',readOps:[],controller:{protocol:'adh.controller/1',controlledOps:['capture_stop','capture_methods','java_capture','capture_policy','capture_start'],controlledReadActions:{capture_methods:['status'],java_capture:['status'],capture_policy:['status']}},bulk:{protocol:'adh.bulk/1'}}]});
   else if(f.method==='device.state')reply({stateRevision:revision});
   else if(f.method==='agent.controller.status')reply(wrapped({controller:{controllerVersion:'0',resourceVersion:'0'}}));
   else if(f.method==='agent.controller.claim')reply({operationId:f.meta.operationId,state:'succeeded',stateRevision:++revision,result:wrapped({controller:{handle:'c'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})});
   else if(f.method==='agent.request.controlledRead')reply(wrapped({op:'controller_dispatch',response:f.params.op==='capture_methods'?native:f.params.op==='java_capture'?java:{ok:true,policy}}));
   else if(f.method==='agent.request.write'){
    let result:any={ok:true};
    if(f.params.op==='capture_stop')result={ok:true,on:false,pendingSlots:0,javaPending:0};
    else if(f.params.op==='capture_methods'){
     const sel=String(f.params.args.selection||'');
     native.revision=String(Number(native.revision)+1);
     native.methods.forEach((m,i)=>{m.requested=sel[i]==='1';});
     result={...native,ok:true};
    }else if(f.params.op==='java_capture'&&f.params.args.action==='set'){
     const sel=String(f.params.args.selection||'');
     java.revision=String(Number(java.revision)+1);
     java.methods.forEach((m,i)=>{m.requested=sel[i]==='1';});
     result={...java,ok:true};
    }else if(f.params.op==='capture_policy'){
     const changed=policy!==f.params.args.families;
     policy=f.params.args.families;
     if(changed){native.revision=String(Number(native.revision)+1);java.revision=String(Number(java.revision)+1);}
     result={ok:true,policy};
    }else if(f.params.op==='capture_start'){
     native.on=true;
     native.methods.forEach(m=>{if(m.requested){m.state='installed';m.active=true;m.ownedSlots=1;}});
     result={ok:true,on:true,sslWrite:1,sslRead:1,sys:{}};
    }
    const record=wrapped({op:'controller_dispatch',ok:result.ok,operation:{operationId:f.meta.operationId,state:'succeeded',response:result}});
    reply({operationId:f.meta.operationId,state:'succeeded',mayHaveExecuted:true,stateRevision:++revision,result:record});
   }else throw Error('unexpected method '+f.method);
  }});
  const rpc=new DeviceRpcClient(stream);
  return{id,transport:'adb',serial:'fixture-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{info:{model:'fixture',abi:'arm64-v8a',android:'15',sdk:35,binderProtocol:21}},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
 }
 const connA=makeConn('conn-A',false),connB=makeConn('conn-B',false);
 const adapter=new AdbDeviceTransport(async()=>{throw Error('no ADB');});
 adapter.connect=async()=>{connects++;if(connects===1)return connA;if(connects===2)return connB;return makeConn(`data-${activeBase}-${connects}`,true);};
 const devices=new Devices(join(root,'devices.json'),adapter);
 await devices.connect('fixture-phone');setDevicesForTests(devices);let sidA='',sidB='';
 try{
  const [sessionA]=await refreshRuntimeSessions(target.package,connA);sidA=sessionA.sessionId;
  const invoke=async(sid:string,action:string,mode:'read'|'write',extra:any={})=>{
   const s=getOperations().snapshot(targetResource(sid));
   const args={session:sid,action,...extra,...(mode==='write'?{_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch}}:{})};
   return executeManaged({name:'capture_controls',mode,session:sid},args,{role:'ai',id:'token-test',source:'test'},()=>captureControlAction(args));
  };
  await invoke(sidA,'claim','write');
  // 1. Read token via `get` (read path, no explicit deviceId/connectionId) while bound to conn-A
  const gotOnA=await invoke(sidA,'get','read');
  assert.equal(gotOnA.ok,true);assert.ok(gotOnA.runtime?.token);
  // Also verify `get` with explicit deviceId+connectionId produces the exact same token
  const gotExplicit=await invoke(sidA,'get','read',{deviceId:target.deviceId,connectionId:connA.id});
  assert.equal(gotExplicit.runtime.token,gotOnA.runtime.token);
  // 2. Rotate live connection from conn-A -> conn-B (simulating ADB forward drop + reconnect)
  activeBase='conn-B';
  await devices.disconnect(target.deviceId,connA.id);
  await devices.connect('fixture-phone');
  const [sessionB]=await refreshRuntimeSessions(target.package,connB);sidB=sessionB.sessionId;
  assert.equal(sessions.get(sidB)?.route?.kind==='device-runtime'&&sessions.get(sidB)?.route?.connectionId,connB.id);
  await invoke(sidB,'claim','write');
  const gotOnB=await invoke(sidB,'get','read');
  assert.equal(gotOnB.runtime.token,gotOnA.runtime.token,'runtimeToken must remain identical across connection rotation for the same process generation');
  // 3. Apply on conn-B using the token obtained via `get` on conn-A — must NOT hit STALE_CAPTURE_RUNTIME
  const cfg=emptyCaptureConfig();
  cfg.features.tls={enabled:true,methods:['native.SSL_write','native.SSL_read']};
  const applied=await invoke(sidB,'apply','write',{expectedRevision:gotOnA.revision,runtimeToken:gotOnA.runtime.token,config:cfg,confirmRisk:true});
  assert.equal(applied.ok,true,`expected apply to succeed after reconnect, got: ${JSON.stringify({code:applied.code,error:applied.error,stage:applied.stage})}`);
  assert.equal(applied.applied,true);
 }finally{for(const id of [sidA,sidB])if(id){forgetCaptureSession(id);forgetRuntimeController(id);sessions.delete(id);}await devices.closeAll();devices.close();getOperations().close();rmSync(root,{recursive:true,force:true});}
});
