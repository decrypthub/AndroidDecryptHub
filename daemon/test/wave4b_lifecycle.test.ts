import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import {join} from 'node:path';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {DeviceRpcClient,deviceFrame,DEVICE_PROTOCOL} from '../src/device_protocol.ts';
import {DATA_DIR} from '../src/host_environment.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {refreshRuntimeSessions} from '../src/runtime_gateway.ts';
import {startRuntimeCaptureLoop,drainSession} from '../src/capture_service.ts';
import {sessions} from '../src/session_store.ts';
import {pruneSessions,OFFLINE_RETENTION_MS} from '../src/state.ts';
import {captureHistory} from '../src/capture_store.ts';
const target={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',package:'com.adh.lifecycle',process:'com.adh.lifecycle',pid:1,uid:10001,starttimeTicks:'44',agentInstanceId:'d'.repeat(32)};

test('partial discovery retains a receiver; definitive absence, generation loss and prune close/unregister it',async()=>{
 let discovery:any={complete:true,routes:[{target,readOps:['ping']}]};let count=0,changed=false;
 function connection(){const stream=new Duplex({read(){},write(bytes,_encoding,done){const f=JSON.parse(bytes.subarray(4).toString());done();queueMicrotask(()=>{
  if(changed&&f.method==='agent.bulk.events')stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:false,error:{code:'TARGET_CHANGED',message:'gone'}}));
  else stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result:f.method==='agent.routes'?discovery:{target,response:{ok:true,afterSeq:f.params.afterSeq,nextSeq:f.params.afterSeq,headSeq:f.params.afterSeq,oldestSeq:'0',records:[],gaps:[],more:false,dropped:{busy:'0',overwritten:'0'}}}}));
 });}}),rpc=new DeviceRpcClient(stream);return{id:'lifecycle-'+(++count),transport:'adb' as const,serial:'fixture-life',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods:{'agent.routes':'read','agent.bulk.events':'read','device.state':'read'}}},rpc,close:async()=>{rpc.close();return{confirmed:true,removed:true};}};}
 const base=connection(),adapter=new AdbDeviceTransport(async()=>{throw Error('no real ADB');});let first=true;adapter.connect=async()=>{if(first){first=false;return base;}return connection();};
 const devices=new Devices(join(DATA_DIR,'lifecycle-devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);let sid='';
 try{
  const [s]=await refreshRuntimeSessions(target.package,base);sid=s.sessionId;const listeners=base.rpc.stream.listenerCount('close'),receiver=startRuntimeCaptureLoop(sid);
  discovery={routes:[],complete:false,unavailable:[{pid:target.pid,code:'AGENT_BUSY'}]};await refreshRuntimeSessions(target.package,base);assert.equal(s.online,true);assert.notEqual(receiver.health.state,'closed');
  discovery={routes:[],complete:true,unavailable:[]};await refreshRuntimeSessions(target.package,base);assert.equal(s.online,false);assert.equal(receiver.health.state,'closed');assert.equal((await drainSession(sid)).ok,false);assert.equal(base.rpc.stream.listenerCount('close'),listeners);
  discovery={complete:true,routes:[{target,readOps:['ping']}]};await refreshRuntimeSessions(target.package,base);const pruned=startRuntimeCaptureLoop(sid);s.online=false;s.connectedAt=s.lastSeen=Date.now()-OFFLINE_RETENTION_MS-10;assert.ok(pruneSessions().includes(sid));assert.equal(pruned.health.state,'closed');assert.equal((await drainSession(sid)).ok,false);
  const [again]=await refreshRuntimeSessions(target.package,base);const lost=startRuntimeCaptureLoop(again.sessionId);changed=true;await assert.rejects(lost.poll(),(e:any)=>e.code==='TARGET_CHANGED');assert.equal(lost.health.state,'closed');assert.equal(again.online,false);assert.equal((await drainSession(again.sessionId)).ok,false);
 }finally{sessions.delete(sid);await devices.closeAll();devices.close();captureHistory.close();}
});
