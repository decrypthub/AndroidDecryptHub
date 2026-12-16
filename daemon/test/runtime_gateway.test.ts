import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient,deviceFrame,type RuntimeAgentTarget} from '../src/device_protocol.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {refreshRuntimeSessions,forgetRuntimeController,runtimeControllerView} from '../src/runtime_gateway.ts';
import {sendCmd} from "../src/runtime_commands.ts";
import {sessions} from "../src/session_store.ts";
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';
import {withDeviceScope} from '../src/agent_scope.ts';
const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:'c'.repeat(32),package:'com.adh.gatewayfixture',process:'com.adh.gatewayfixture',pid:21,uid:10001,starttimeTicks:'444'};
test('actual service gateway routes existing read/write handlers without a socket, stable Host intent deduplicates and no failure falls back',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-gateway-')),frames:any[]=[],business:string[]=[];let revision=0,dropWrite=false,discovery:any,writeReply:any;
  const methods={'agent.routes':'read','device.state':'read','agent.request.read':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.controller.renew':'write','agent.request.controlledRead':'read','agent.request.write':'write'};
  const controller={protocol:'adh.controller/1',controlledOps:['native_hook','capture_methods','jni_env_hook'],controlledReadActions:{capture_methods:['status']}};
  let stream:Duplex;
  stream=new Duplex({read(){},write(data,_encoding,done){
    const f=JSON.parse(data.subarray(4).toString());frames.push(f);done();let result:any;
    const response=(value:any)=>({target,response:{t:'cmdResult',id:'runtime-id',ok:true,...value}});
    if(f.method==='agent.routes')result=discovery??{complete:true,routes:[{target,readOps:['ping','read','maps','list_dir','read_file'],controller,limits:{maxRequestBytes:65536}}]};
    else if(f.method==='device.state')result={stateRevision:revision};
    else if(f.method==='agent.request.read')result=response({op:f.params.op,pong:true});
    else if(f.method==='agent.controller.status')result=response({controller:{controllerVersion:'0',state:'unowned'}});
    else if(f.method==='agent.controller.claim'){revision++;result={state:'succeeded',stateRevision:revision,result:response({controller:{handle:'a'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})};}
    else if(f.method==='agent.request.controlledRead')result=response({response:{ok:true,op:f.params.op,methods:[]}});
    else if(f.method==='agent.request.write'){
      business.push(f.meta.operationId);if(dropWrite)return;
      const reply=writeReply??{ok:true,op:f.params.op,hookId:31};
      revision++;result={state:reply.ok?'succeeded':'failed',stateRevision:revision,result:response({operation:{state:reply.ok?'succeeded':'failed',response:reply}})};
    }else throw Error('unexpected method '+f.method);
    queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
  }});
  const rpc=new DeviceRpcClient(stream),connection:AdbConnection={id:'gateway-control',transport:'adb',serial:'fixture-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  let adb=0;const adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('forbidden ADB fallback');});adapter.connect=async()=>connection;
  const devices=new Devices(join(dir,'devices.json'),adapter);await devices.connect('fixture-phone');setDevicesForTests(devices);
  let sid='';
  try{
    const [session]=await refreshRuntimeSessions(target.package,connection);sid=session.sessionId;
    assert.equal(session.route?.kind,'device-runtime');assert.equal(session.online,true);assert.equal(session.route?.kind,'device-runtime');
    assert.equal((await sendCmd(sid,'ping')).pong,true);
    await assert.rejects(()=>sendCmd(sid,'capture_methods',{action:'status'}),(e:any)=>e.code==='CONTROLLER_REQUIRED');
    await assert.rejects(()=>sendCmd(sid,'native_hook',{action:'add'}),(e:any)=>e.code==='OPERATION_REQUIRED');
    const engine=getOperations(),snapshot=engine.snapshot(targetResource(sid)),args={session:sid,_operation:{expectedRevision:snapshot.revision,controlEpoch:snapshot.epoch,hostEpoch:snapshot.hostEpoch,idempotencyKey:'gateway-hook-once'}};
    const execute=()=>executeManaged({name:'native_hook',mode:'write',session:sid},args,{role:'ai',id:'fixture-ai',source:'test'},()=>sendCmd(sid,'native_hook',{action:'add'}));
    const first=await execute();assert.equal(first.ok,true);assert.equal(first.hookId,31);assert.equal(business.length,1);
    const repeated=await execute();assert.equal(repeated.hookId,31);assert.equal(business.length,1);
    const nextWrite=(key:string)=>{
      const s=engine.snapshot(targetResource(sid));
      return executeManaged({name:'jni_env_hook',mode:'write',session:sid},{session:sid,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch,idempotencyKey:key}},{role:'ai',id:'fixture-ai',source:'test'},()=>sendCmd(sid,'jni_env_hook',{action:'install'}));
    };
    writeReply={ok:true,op:'jni_env_hook',slots:Array.from({length:228},(_,slot)=>({slot,detail:'x'.repeat(200)}))};
    assert.ok(JSON.stringify(writeReply).length>32768);
    const large=await nextWrite('gateway-large-receipt');
    assert.equal(large.ok,true);assert.equal(large.slots.length,228);assert.equal(large._operation.state,'succeeded');assert.equal(session.online,true);
    for(const message of ['fixture Method.invoke refusal','fixture retired-address refusal']){
      writeReply={ok:false,op:'jni_env_hook',error:message};
      const rejected=await nextWrite('gateway-refused-'+business.length);
      assert.equal(rejected.ok,false);assert.equal(rejected.code,'AGENT_REJECTED');assert.equal(rejected.error,message);
      assert.equal(rejected._operation.state,'failed');assert.equal(session.online,true);
    }
    writeReply=undefined;
    const expiry=runtimeControllerView(sid).expiresAt;
    for(const partial of [{routes:[],complete:false,unavailable:[{pid:target.pid,code:'AGENT_TIMEOUT'}]},{routes:[],complete:true,unavailable:[{pid:target.pid,code:'AGENT_BUSY'}]},{routes:[]}]){
      discovery=partial;assert.deepEqual(await refreshRuntimeSessions(target.package,connection),[]);assert.equal(session.online,true);assert.equal(runtimeControllerView(sid).heldByThisHost,true);assert.equal(runtimeControllerView(sid).expiresAt,expiry);
    }
    discovery=undefined;
    assert.equal((await sendCmd(sid,'capture_methods',{action:'status'})).methods.length,0);
    await assert.rejects(()=>sendCmd(sid,'capture_drain'),(e:any)=>e.code==='UNSUPPORTED_AGENT_OPERATION');
    await assert.rejects(()=>withDeviceScope({deviceId:'00000000-0000-4000-8000-000000000009'},()=>sendCmd(sid,'ping')),(e:any)=>e.code==='DEVICE_SESSION_UNVERIFIED');
    const now=engine.snapshot(targetResource(sid));dropWrite=true;
    const unknown=await executeManaged({name:'native_hook',mode:'write',session:sid},{session:sid,_operation:{expectedRevision:now.revision,controlEpoch:now.epoch,hostEpoch:now.hostEpoch,idempotencyKey:'gateway-lost-ack'}},{role:'ai',id:'fixture-ai',source:'test'},()=>sendCmd(sid,'native_hook',{action:'add'},30));
    assert.equal(unknown._operation.state,'unknown');assert.equal(business.length,5);assert.equal(adb,0);assert.equal(session.route?.kind,'device-runtime');
    assert.equal(frames.filter(f=>f.method==='agent.controller.claim').length,1);
    discovery={routes:[],complete:true,unavailable:[]};await refreshRuntimeSessions(target.package,connection);assert.equal(session.online,false);assert.equal(runtimeControllerView(sid).heldByThisHost,false);
  }finally{forgetRuntimeController(sid);devices.close();sessions.delete(sid);getOperations().close();rmSync(dir,{recursive:true,force:true});}
});
