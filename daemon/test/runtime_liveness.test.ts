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
import {refreshRuntimeSessions,forgetRuntimeController} from '../src/runtime_gateway.ts';
import {sendCmd} from '../src/runtime_commands.ts';
import {sessions} from '../src/session_store.ts';
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';
import {MCP_TOOLS} from '../src/mcp.ts';
import {stopRuntimeDataReceivers} from '../src/capture_service.ts';

const target:RuntimeAgentTarget={
  deviceId:'00000000-0000-4000-8000-000000000011',
  bootId:'00000000-0000-4000-8000-000000000012',
  agentInstanceId:'d'.repeat(32),
  package:'com.adh.livenessfixture',
  process:'com.adh.livenessfixture',
  pid:12756,
  uid:10001,
  starttimeTicks:'900',
};

test('A.1/A.2/A.3: TARGET_NOT_FOUND evicts dead session on command, sibling-incomplete refresh and argless process_list; CONTROLLER_BUSY includes observed status',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-liveness-'));
  const methods={'agent.routes':'read','device.state':'read','scope.get':'read','agent.request.read':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.request.write':'write'};
  const controller={protocol:'adh.controller/1',controlledOps:['java_hook']};
  const restartedTarget:RuntimeAgentTarget={...target,agentInstanceId:'f'.repeat(32),pid:23787,starttimeTicks:'1450'};
  let discovery:any,pingError:string|null=null,claimBusy=false,routeCalls=0,scopePackages:string[]=[];
  let stream:Duplex;
  stream=new Duplex({read(){},write(data,_encoding,done){
    const f=JSON.parse(data.subarray(4).toString());done();
    const response=(value:any)=>({target,response:{t:'cmdResult',id:'runtime-id',ok:true,...value}});
    if(f.method==='scope.get'){
      queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result:{document:{version:2,mode:'allowlist',packages:scopePackages}}})));
      return;
    }
    if(f.method==='agent.routes'){
      routeCalls++;
      const result=discovery??{complete:true,routes:[{target,readOps:['ping'],controller,limits:{maxRequestBytes:65536}}],unavailable:[]};
      queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
      return;
    }
    if(f.method==='device.state'){
      queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result:{stateRevision:5}})));
      return;
    }
    if(f.method==='agent.controller.status'){
      queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result:response({controller:{controllerVersion:'3',resourceVersion:'7',state:'residual',epoch:'1',expiresInMs:0,inflight:0,unknown:false}})})));
      return;
    }
    if(f.method==='agent.controller.claim'&&claimBusy){
      queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result:{state:'failed',code:'CONTROLLER_BUSY',operationId:'dev-busy-1',result:{target,response:{}}}})));
      return;
    }
    if(f.method==='agent.request.read'){
      if(pingError){
        queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:false,error:{code:pingError,message:'Agent process exited before dispatch'}})));
        return;
      }
      queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result:response({op:f.params.op,pong:true})})));
      return;
    }
    throw Error('unexpected method '+f.method);
  }});
  const rpc=new DeviceRpcClient(stream),connection:AdbConnection={id:'gateway-liveness',transport:'adb',serial:'fixture-phone-liveness',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000014',identityFingerprint:'e'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  const adapter=new AdbDeviceTransport(async()=>{throw Error('forbidden ADB fallback');});adapter.connect=async()=>connection;
  const devices=new Devices(join(dir,'devices.json'),adapter);await devices.connect('fixture-phone-liveness');setDevicesForTests(devices);
  let sid='';
  try{
    const [session]=await refreshRuntimeSessions(target.package,connection);sid=session.sessionId;
    assert.equal(session.online,true);

    // A.3: CONTROLLER_BUSY from claim includes observed status & recovery command
    claimBusy=true;
    const engine=getOperations(),snap=engine.snapshot(targetResource(sid));
    const busyRes=await executeManaged({name:'java_hook',mode:'write',session:sid},{session:sid,_operation:{expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch,idempotencyKey:'busy-claim-1'}},{role:'ai',id:'fixture-ai',source:'test'},()=>sendCmd(sid,'java_hook',{action:'hook'}));
    assert.equal(busyRes.ok,false);
    assert.equal(busyRes.code,'CONTROLLER_BUSY');
    assert.match(busyRes.error,/state=residual, epoch=1/);
    assert.match(busyRes.error,/resourceVersion=7/);
    assert.match(busyRes.error,/capture_controls\(action="recover"/);
    assert.equal(session.online,true);

    // A.2: incomplete routes with a sibling pid in unavailable + transient ping timeout keeps session online
    discovery={complete:false,routes:[],unavailable:[{pid:23327,code:'AGENT_UNAVAILABLE'}]};
    pingError='AGENT_TIMEOUT';
    await refreshRuntimeSessions(target.package,connection);
    assert.equal(session.online,true);

    // A.2 + P2-8: argless process_list() refreshes known packages, evicts dead session on TARGET_NOT_FOUND,
    // defaults to online-only, and exposes offline history when includeHistory:true.
    pingError='TARGET_NOT_FOUND';
    const beforeRoutes=routeCalls;
    const processList=MCP_TOOLS.find(t=>t.name==='process_list')!;
    const rows=await processList.handler({});
    assert.ok(routeCalls>beforeRoutes,'argless process_list must refresh known package');
    assert.equal(rows.find((r:any)=>r.sessionId===sid),undefined,'default process_list omits offline sessions');
    assert.equal(session.online,false);
    const historyRows=await processList.handler({includeHistory:true});
    const row=historyRows.find((r:any)=>r.sessionId===sid);
    assert.equal(row?.online,false,'includeHistory:true returns offline historical sessions');

    // A.2 regression: after previous session is offline, restarting the app into a new PID is
    // rediscovered immediately by argless process_list({}) without passing package.
    discovery={complete:true,routes:[{target:restartedTarget,readOps:['ping'],controller,limits:{maxRequestBytes:65536}}],unavailable:[]};
    const afterRestart=await processList.handler({});
    const restartedRow=afterRestart.find((r:any)=>r.pid===restartedTarget.pid);
    assert.ok(restartedRow,'argless process_list must rediscover restarted runtime after old session went offline');
    assert.equal(restartedRow.online,true);
    const restartedSid=restartedRow.sessionId;

    // A.2 allowlist discovery: even with an empty session map, argless process_list({}) discovers running scope.json packages.
    sessions.delete(sid);
    sessions.delete(restartedSid);
    scopePackages=[target.package];
    const fromScope=await processList.handler({});
    const scopedRow=fromScope.find((r:any)=>r.pid===restartedTarget.pid);
    assert.ok(scopedRow,'argless process_list must discover running allowlisted scope.json packages');
    assert.equal(scopedRow.online,true);
    sessions.delete(scopedRow.sessionId);

    // A.1: direct sendCmd receiving TARGET_NOT_FOUND also marks session offline immediately
    sessions.set(sid,session);
    session.online=true;
    await assert.rejects(()=>sendCmd(sid,'ping'),(e:any)=>e.code==='TARGET_NOT_FOUND');
    assert.equal(session.online,false);
  }finally{stopRuntimeDataReceivers();forgetRuntimeController(sid);devices.close();sessions.delete(sid);getOperations().close();rmSync(dir,{recursive:true,force:true});}
});
