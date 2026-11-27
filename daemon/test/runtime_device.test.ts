import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient,deviceFrame,deviceMethodMode,validateRuntimeAgentParams,type DevicePeer,type RuntimeAgentTarget} from '../src/device_protocol.ts';
import {describeTool} from '../src/operation_registry.ts';

const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',package:'com.fixture.one',process:'com.fixture.one:worker',pid:71,uid:10001,starttimeTicks:'1234',agentInstanceId:'a'.repeat(32)};
const params=()=>({target:{...target},op:'ping',args:{}});
async function fixture(methods:Record<string,string>={'agent.routes':'read','agent.request.read':'read'},deniedMethods:string[]=[],reply=true){
  const root=mkdtempSync(join(tmpdir(),'adh-runtime-host-')),frames:any[]=[],adb:string[][]=[];
  let stream:Duplex;
  stream=new Duplex({read(){},write(data,_encoding,done){
    const frame=JSON.parse(data.subarray(4).toString());frames.push(frame);done();
    if(reply)queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:frame.id,ok:true,result:{ok:true,response:{ok:true,pong:true},stateRevision:0}})));
  }});
  const rpc=new DeviceRpcClient(stream),peer:DevicePeer={protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{synthetic:true},capabilities:{methods,deniedMethods}};
  const adapter=new AdbDeviceTransport(async args=>{adb.push(args);throw Error('no ADB fallback in runtime fixture');});
  adapter.connect=async()=>({id:'runtime-fixture',transport:'adb',serial:'fixture',port:0,peer,rpc,close:async()=>{rpc.close();return {removed:true,confirmed:true};}});
  const devices=new Devices(join(root,'devices.json'),adapter);await devices.connect('fixture');
  const call=(value:any={})=>devices.call({deviceId:target.deviceId,connectionId:'runtime-fixture',method:'agent.request.read',params:params(),...value});
  return {devices,frames,adb,stream,call,close(){devices.close();rmSync(root,{recursive:true,force:true});}};
}

test('M1 device runtime methods are read-only; writes cannot be disguised as a read',()=>{
  for(const method of ['agent.routes','agent.request.read']){
    assert.equal(deviceMethodMode(method),'read');
    assert.equal(describeTool('devices',{action:'call',deviceId:target.deviceId,method}).mode,'read');
  }
  assert.throws(()=>deviceMethodMode('agent.request.write'),(e:any)=>e.code==='UNSUPPORTED_METHOD');
  assert.throws(()=>describeTool('devices',{action:'call',method:'agent.request.write',mode:'read'}),(e:any)=>e.code==='UNSUPPORTED_METHOD');
});

test('runtime envelopes require an explicit app and every observed process-generation field',()=>{
  validateRuntimeAgentParams('agent.routes',{package:target.package},target);
  for(const invalid of [undefined,{}, {package:''},{package:'*'},{package:'com.fixture.one;id'}])assert.throws(()=>validateRuntimeAgentParams('agent.routes',invalid,target),(e:any)=>e.code==='INVALID_ARGUMENT');
  validateRuntimeAgentParams('agent.request.read',params(),target);
  for(const field of Object.keys(target)){
    const p=params();delete (p.target as any)[field];
    assert.throws(()=>validateRuntimeAgentParams('agent.request.read',p,target),(e:any)=>e.code==='INVALID_ARGUMENT',field);
  }
  for(const patch of [{pid:0},{pid:1.5},{uid:-1},{starttimeTicks:1234},{starttimeTicks:'1e4'},{agentInstanceId:'A'.repeat(32)}])assert.throws(()=>validateRuntimeAgentParams('agent.request.read',{...params(),target:{...target,...patch}},target),(e:any)=>e.code==='INVALID_ARGUMENT');
  for(const field of ['deviceId','bootId'])assert.throws(()=>validateRuntimeAgentParams('agent.request.read',{...params(),target:{...target,[field]:'00000000-0000-4000-8000-000000000009'}},target),(e:any)=>e.code==='TARGET_CHANGED');
  for(const key of ['t','id','op','target'])assert.throws(()=>validateRuntimeAgentParams('agent.request.read',{...params(),args:{[key]:'override'}},target),(e:any)=>e.code==='INVALID_ARGUMENT');
  for(const args of [undefined,null,[],1])assert.throws(()=>validateRuntimeAgentParams('agent.request.read',{...params(),args},target),(e:any)=>e.code==='INVALID_ARGUMENT');
});

test('the actual Devices.call gateway validates before dispatch and preserves the observed target without ADB',async()=>{
  const f=await fixture();try{
    await assert.rejects(()=>f.call({params:{...params(),target:{...target,bootId:'00000000-0000-4000-8000-000000000009'}}}),(e:any)=>e.code==='TARGET_CHANGED');
    await assert.rejects(()=>f.call({params:{...params(),args:{op:'write'}}}),(e:any)=>e.code==='INVALID_ARGUMENT');
    assert.equal(f.frames.length,0);
    const result=await f.call();assert.equal(result.ok,true);assert.equal(result.result.response.pong,true);
    assert.equal(f.frames.length,1);assert.deepEqual(f.frames[0].params,params());
    assert.deepEqual(f.frames[0].target,{deviceId:target.deviceId,bootId:target.bootId,daemonInstanceId:'00000000-0000-4000-8000-000000000003'});
    assert.equal(f.frames[0].meta,undefined,'runtime read does not fabricate a write operation');assert.equal(f.adb.length,0);
  }finally{f.close();}
});

test('legacy and denied capabilities fail honestly before any runtime or legacy transport dispatch',async()=>{
  for(const [methods,denied,code] of [[{},[],'CAPABILITY_UNSUPPORTED'],[{},['agent.request.read'],'PERMISSION_DENIED']] as const){
    const f=await fixture(methods,[...denied]);try{await assert.rejects(()=>f.call(),(e:any)=>e.code===code);assert.equal(f.frames.length,0);assert.equal(f.adb.length,0);}finally{f.close();}
  }
});

test('Host forwards opaque read intent once; Device and Agent own operation authorization, not a duplicate Host allowlist',async()=>{
  const f=await fixture();try{
    await f.call({params:{...params(),op:'future_read',args:{address:'0x1234'}}});
    assert.equal(f.frames.length,1);assert.equal(f.frames[0].params.op,'future_read');assert.equal(f.adb.length,0);
  }finally{f.close();}
});

test('runtime read timeout and disconnect never retry, fail over, or invoke ADB',async()=>{
  const f=await fixture(undefined,undefined,false);try{
    await assert.rejects(()=>f.call({budgetMs:25}),(e:any)=>e.code==='DEVICE_RPC_TIMEOUT'&&e.uncertain===false);
    assert.equal(f.frames.length,1);await new Promise(r=>setTimeout(r,40));assert.equal(f.frames.length,1);
    f.stream.destroy();await new Promise(r=>setTimeout(r,5));
    await assert.rejects(()=>f.call(),(e:any)=>e.code==='DEVICE_OFFLINE');assert.equal(f.frames.length,1);assert.equal(f.adb.length,0);
  }finally{f.close();}
});
