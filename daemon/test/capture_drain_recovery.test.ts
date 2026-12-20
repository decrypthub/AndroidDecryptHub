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
import {callDeviceDataCapability} from '../src/device_data.ts';
import {startRuntimeCaptureLoop,drainSession,setCapture,forgetCaptureSession} from '../src/capture_service.ts';
import {sendCmd} from '../src/runtime_commands.ts';
import {sessions} from '../src/session_store.ts';
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';

const target:RuntimeAgentTarget={
  deviceId:'00000000-0000-4000-8000-000000000044',
  bootId:'00000000-0000-4000-8000-000000000045',
  agentInstanceId:'4'.repeat(32),
  package:'com.adh.drainrecovery',
  process:'com.adh.drainrecovery',
  pid:404,
  uid:10044,
  starttimeTicks:'4444',
};

test('#4: stalled read-only data stream is invalidated on DEVICE_RPC_TIMEOUT so subsequent drain recovers without killing control; capture_stop emits warning when drain fails',async()=>{
  const root=mkdtempSync(join(tmpdir(),'adh-drain-recovery-'));
  const methods={
    'agent.routes':'read','device.state':'read','agent.request.read':'read',
    'agent.controller.status':'read','agent.controller.claim':'write',
    'agent.request.write':'write','agent.bulk.events':'read',
  };
  let revision=0,connects=0,dataOpens=0,dataCloses=0;
  function makeConn(data:boolean,stallAll:boolean):AdbConnection{
    const id=data?`data-${++dataOpens}`:'ctrl-1';
    let stream:Duplex;
    stream=new Duplex({read(){},write(bytes,_enc,done){
      const f=JSON.parse(bytes.subarray(4).toString());done();
      if(data&&stallAll)return; // Simulate wedged/half-open data forward that never replies
      const reply=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
      const wrapped=(response:any)=>({target,response:{t:'cmdResult',id:f.id,ok:true,...response}});
      if(data){
        reply(wrapped({op:'events_read',afterSeq:f.params.afterSeq,nextSeq:f.params.afterSeq,headSeq:f.params.afterSeq,oldestSeq:'0',records:[],gaps:[],more:false,dropped:{busy:'0',overwritten:'0'}}));
        return;
      }
      if(f.method==='agent.routes')reply({routes:[{target,agentAbi:'arm64-v8a',readOps:['ping'],controller:{protocol:'adh.controller/1',controlledOps:['capture_stop']},bulk:{protocol:'adh.bulk/1'}}]});
      else if(f.method==='device.state')reply({stateRevision:revision});
      else if(f.method==='agent.request.read')reply(wrapped({op:f.params.op,pong:true}));
      else if(f.method==='agent.controller.status')reply(wrapped({controller:{controllerVersion:'0',resourceVersion:'0'}}));
      else if(f.method==='agent.controller.claim')reply({operationId:f.meta.operationId,state:'succeeded',stateRevision:++revision,result:wrapped({controller:{handle:'e'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})});
      else if(f.method==='agent.request.write')reply({operationId:f.meta.operationId,state:'succeeded',mayHaveExecuted:true,stateRevision:++revision,result:wrapped({op:'controller_dispatch',ok:true,operation:{operationId:f.meta.operationId,state:'succeeded',response:{ok:true,op:'capture_stop',on:false,pendingSlots:0,javaPending:0}}})});
      else throw Error('unexpected method '+f.method);
    }});
    const rpc=new DeviceRpcClient(stream);
    return{
      id,transport:'adb',serial:'drain-phone',port:0,
      peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000046',identityFingerprint:'d'.repeat(64),info:{info:{abi:'arm64-v8a',android:'15',sdk:35}},capabilities:{methods}},
      rpc,
      close:async()=>{if(data)dataCloses++;rpc.close();return{removed:true,confirmed:true};},
    };
  }
  const base=makeConn(false,false);
  const adapter=new AdbDeviceTransport(async()=>{throw Error('no ADB');});
  adapter.connect=async()=>{
    connects++;
    if(connects===1)return base;
    // First data channel stalls forever; second data channel is healthy
    return makeConn(true,dataOpens===0);
  };
  const devices=new Devices(join(root,'devices.json'),adapter);
  await devices.connect('drain-phone');
  setDevicesForTests(devices);
  let sid='';
  try{
    const [session]=await refreshRuntimeSessions(target.package,base);
    sid=session.sessionId;
    // 1. First data read on wedged data-1 times out honestly AND invalidates data-1 (while control ping stays fast)
    await assert.rejects(
      ()=>callDeviceDataCapability('agent.bulk.events',{target,afterSeq:'0',limit:8},base,120),
      (e:any)=>e.code==='DEVICE_RPC_TIMEOUT',
    );
    assert.equal(dataOpens,1);
    assert.equal((await sendCmd(sid,'ping')).pong,true,'control channel remains completely healthy');
    // 2. Very next read / drainSession automatically opens healthy data-2 and succeeds (no permanent per-session poison!)
    const receiver=startRuntimeCaptureLoop(sid);
    receiver.pause();
    const okRead=await callDeviceDataCapability('agent.bulk.events',{target,afterSeq:'0',limit:8},base,1000);
    assert.equal(okRead.response.ok,true);
    assert.equal(dataOpens,2,'stale wedged data-1 was replaced with fresh data-2');
    assert.ok(dataCloses>=1,'wedged data-1 was closed');
    // 3. Verify capture_stop surfaces top-level warning + drainError when pre-stop drain fails
    forgetCaptureSession(sid); // no registered capture loop -> drainSession returns ok:false
    const snap=getOperations().snapshot(targetResource(sid));
    const stopped=await executeManaged(
      {name:'capture_stop',mode:'write',session:sid},
      {session:sid,_operation:{expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch}},
      {role:'ai',id:'drain-test',source:'test'},
      ()=>setCapture(sid,false),
    );
    assert.equal(stopped.ok,true);
    assert.equal(stopped.drainedOk,false);
    assert.match(String(stopped.warning||''),/pre-stop event drain failed/);
    assert.ok(stopped.drainError);
  }finally{
    forgetCaptureSession(sid);forgetRuntimeController(sid);sessions.delete(sid);
    await devices.closeAll();devices.close();getOperations().close();
    rmSync(root,{recursive:true,force:true});
  }
});
