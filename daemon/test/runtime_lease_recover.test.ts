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
import {refreshRuntimeSessions,forgetRuntimeController,recoverRuntimeController} from '../src/runtime_gateway.ts';
import {sendCmd} from '../src/runtime_commands.ts';
import {sessions} from '../src/session_store.ts';
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';

test('explicit recoverRuntimeController restores an expired 120s lease with retain disposition without restarting target',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-lease-recover-')),now=Date.now;let offset=0,revision=0,epoch=0,recoverCalls=0;
  const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000011',bootId:'00000000-0000-4000-8000-000000000012',agentInstanceId:'b'.repeat(32),package:'com.adh.recoverfixture',process:'com.adh.recoverfixture',pid:202,uid:10001,starttimeTicks:'500'};
  const methods={'agent.routes':'read','device.state':'read','agent.request.read':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.controller.renew':'write','agent.controller.recover':'write','agent.controller.release':'write','agent.request.write':'write'};
  let stream:Duplex;
  stream=new Duplex({read(){},write(buffer,_encoding,done){
    const f=JSON.parse(buffer.subarray(4).toString());done();
    const response=(value:any)=>({target,response:{t:'cmdResult',id:'fixture',ok:true,...value}});
    const emit=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
    if(f.method==='agent.routes')emit({routes:[{target,readOps:['ping'],controller:{protocol:'adh.controller/1',maxLeaseMs:120000,controlledOps:['native_hook']}}]});
    else if(f.method==='device.state')emit({stateRevision:revision});
    else if(f.method==='agent.controller.status')emit(response({controller:{state:epoch?'expired':'idle',epoch:String(epoch),controllerVersion:String(epoch+1),resourceVersion:'3'}}));
    else if(f.method==='agent.controller.claim'){epoch++;assert.equal(f.params.leaseMs,120000);emit({state:'succeeded',stateRevision:++revision,result:response({controller:{handle:'c'.repeat(64),epoch:String(epoch),controllerVersion:String(epoch+1),renewalVersion:'0',expiresInMs:120000}})});}
    else if(f.method==='agent.controller.recover'){recoverCalls++;epoch++;assert.equal(f.params.disposition,'retain');assert.equal(f.params.acknowledge,true);assert.equal(f.params.leaseMs,120000);emit({state:'succeeded',stateRevision:++revision,result:response({controller:{handle:'d'.repeat(64),epoch:String(epoch),controllerVersion:String(epoch+1),renewalVersion:'0',expiresInMs:120000}})});}
    else if(f.method==='agent.request.write')emit({state:'succeeded',stateRevision:++revision,result:response({operation:{state:'succeeded',response:{ok:true,hookId:7}}})});
    else throw Error('unexpected fixture RPC '+f.method);
  }});
  const rpc=new DeviceRpcClient(stream),base:AdbConnection={id:'recover-control',transport:'adb',serial:'fixture-recover-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000013',identityFingerprint:'e'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  const adapter=new AdbDeviceTransport(async()=>{throw Error('no ADB');});adapter.connect=async()=>base;
  const devices=new Devices(join(dir,'devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);
  let sid='';
  Date.now=()=>now()+offset;
  try{
    sid=(await refreshRuntimeSessions(target.package,base))[0].sessionId;
    const runWrite=async(name:string,fn:()=>Promise<any>)=>{const s=getOperations().snapshot(targetResource(sid));return executeManaged({name,mode:'write',session:sid},{session:sid,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch}},{role:'ai',id:'recover-test',source:'test'},fn);};
    assert.equal((await runWrite('native_hook',()=>sendCmd(sid,'native_hook',{action:'add'},15000))).ok,true);
    offset+=125000;
    const expiredRes=await runWrite('native_hook',()=>sendCmd(sid,'native_hook',{action:'add'},15000));
    assert.equal(expiredRes.ok,false);assert.equal(expiredRes.code,'CONTROLLER_EXPIRED');
    const rec=await runWrite('capture_controls',()=>recoverRuntimeController(sid,'retain'));
    assert.equal(rec.ok,true);assert.equal(rec.recovered,true);assert.equal(rec.method,'agent.controller.recover');assert.equal(recoverCalls,1);
    assert.equal((await runWrite('native_hook',()=>sendCmd(sid,'native_hook',{action:'add'},15000))).ok,true);
  }finally{Date.now=now;if(sid){forgetRuntimeController(sid);sessions.delete(sid);}await devices.closeAll();devices.close();getOperations().close();rmSync(dir,{recursive:true,force:true});}
});
