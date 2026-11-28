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
import {Operations} from '../src/operations.ts';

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

test('M1/M1E reads remain reads while M2 writes cannot be disguised by a client read label',()=>{
  for(const method of ['agent.routes','agent.request.read','agent.events.read']){
    assert.equal(deviceMethodMode(method),'read');
    assert.equal(describeTool('devices',{action:'call',deviceId:target.deviceId,method}).mode,'read');
  }
  assert.equal(deviceMethodMode('agent.request.write'),'write');
  assert.equal(describeTool('devices',{action:'call',method:'agent.request.write',mode:'read'}).mode,'write');
  assert.throws(()=>validateRuntimeAgentParams('agent.request.write',{...params(),handle:'forged'},target),(e:any)=>e.code==='INVALID_ARGUMENT');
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
  validateRuntimeAgentParams('agent.request.read',{...params(),target:{...target,process:'p'.repeat(511),starttimeTicks:'1'.repeat(24)}},target);
  for(const patch of [{process:'p'.repeat(512)},{starttimeTicks:'1'.repeat(25)}])assert.throws(()=>validateRuntimeAgentParams('agent.request.read',{...params(),target:{...target,...patch}},target),(e:any)=>e.code==='INVALID_ARGUMENT');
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

test('dedicated event read accepts only a complete target, canonical uint64 cursor and bounded page',()=>{
  const value={target:{...target},afterSeq:'0',limit:1};
  for(const afterSeq of ['0','1','18446744073709551615'])for(const limit of [1,8])validateRuntimeAgentParams('agent.events.read',{...value,afterSeq,limit},target);
  for(const afterSeq of [undefined,null,0,1,'','00','01','-1','+1',' 1','1 ','1.0','1e2','18446744073709551616','999999999999999999999'])assert.throws(()=>validateRuntimeAgentParams('agent.events.read',{...value,afterSeq},target),(e:any)=>e.code==='INVALID_ARGUMENT',String(afterSeq));
  for(const limit of [undefined,null,'1',0,9,1.5,NaN,Infinity])assert.throws(()=>validateRuntimeAgentParams('agent.events.read',{...value,limit},target),(e:any)=>e.code==='INVALID_ARGUMENT',String(limit));
  for(const field of ['op','args','release','ack','cursor','consumerId'])assert.throws(()=>validateRuntimeAgentParams('agent.events.read',{...value,[field]:true},target),(e:any)=>e.code==='INVALID_ARGUMENT');
  for(const field of Object.keys(target)){
    const t={...target};delete (t as any)[field];
    assert.throws(()=>validateRuntimeAgentParams('agent.events.read',{...value,target:t},target),(e:any)=>e.code==='INVALID_ARGUMENT');
  }
});

test('event requests enter the actual Devices gateway without converting uint64 strings or inventing cursor state',async()=>{
  const f=await fixture({'agent.events.read':'read'});try{
    const value={target:{...target},afterSeq:'18446744073709551615',limit:8};
    await f.call({method:'agent.events.read',params:value});
    assert.equal(f.frames.length,1);assert.deepEqual(f.frames[0].params,value);assert.equal(f.frames[0].meta,undefined);
    await assert.rejects(()=>f.call({method:'agent.events.read',params:{...value,afterSeq:0}}),(e:any)=>e.code==='INVALID_ARGUMENT');
    await assert.rejects(()=>f.call({method:'agent.events.read',params:{...value,target:{...target,deviceId:'00000000-0000-4000-8000-000000000009'}}}),(e:any)=>e.code==='TARGET_CHANGED');
    await assert.rejects(()=>f.call({method:'agent.events.read',params:{...value,target:{...target,bootId:'00000000-0000-4000-8000-000000000009'}}}),(e:any)=>e.code==='TARGET_CHANGED');
    assert.equal(f.frames.length,1);assert.equal(f.adb.length,0);
  }finally{f.close();}
});

test('missing and denied device event methods fail closed without an old-agent or ADB fallback',async()=>{
  for(const denied of [false,true]){
    const f=await fixture({},denied?['agent.events.read']:[]);try{
      await assert.rejects(()=>f.call({method:'agent.events.read',params:{target,afterSeq:'0',limit:1}}),(e:any)=>e.code===(denied?'PERMISSION_DENIED':'CAPABILITY_UNSUPPORTED'));
      assert.equal(f.frames.length,0);assert.equal(f.adb.length,0);
    }finally{f.close();}
  }
});

test('only the dedicated event method lifts explicit Device business failure codes without guessing inner responses',async()=>{
  for(const method of ['agent.events.read','agent.request.read']){
    const f=await fixture({[method]:'read'},[],false);try{
      const pending=f.call({method,params:method==='agent.events.read'?{target,afterSeq:'0',limit:1}:params()});
      const frame=f.frames[0],result={ok:false,code:'FUTURE_CURSOR',error:'cursor is ahead of the event snapshot',response:{ok:false,error:'FUTURE_CURSOR'},target};
      f.stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:frame.id,ok:true,result}));
      const value=await pending;assert.equal(value.ok,false);assert.deepEqual(value.result,result);
      assert.equal(value.code,method==='agent.events.read'?'FUTURE_CURSOR':undefined,'do not change M1 generic response semantics');assert.equal(f.adb.length,0);
    }finally{f.close();}
  }
});

test('event payloads, truncation, gaps and uint64 counters pass through without a Host ring or sequence conversion',async()=>{
  const f=await fixture({'agent.events.read':'read'},[],false);try{
    const pending=f.call({method:'agent.events.read',params:{target,afterSeq:'18446744073709551613',limit:8}});
    const result={ok:true,target,protocol:'adh.runtime/1',readOnly:true,writeSupported:false,response:{t:'cmdResult',op:'events_read',ok:true,schema:'adh.events/1',afterSeq:'18446744073709551613',nextSeq:'18446744073709551615',headSeq:'18446744073709551615',oldestSeq:'18446744073709551615',records:[{seq:'18446744073709551615',kind:'native',payload:{func:'NATIVE_HOOK',hex:'7b',inl:128,truncated:true}}],gaps:[{fromSeq:'18446744073709551614',toSeq:'18446744073709551614',reason:'not-retained'}],more:false,dropped:{busy:'7',overwritten:'18446744073709551614'}}};
    f.stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.frames[0].id,ok:true,result}));
    const out=await pending;assert.equal(out.ok,true);assert.deepEqual(out.result,result);assert.equal(f.frames.length,1);assert.equal(f.adb.length,0);
  }finally{f.close();}
});

test('dedicated event query deadlines never replay or route through legacy reads',async()=>{
  const f=await fixture({'agent.events.read':'read'},[],false);try{
    await assert.rejects(()=>f.call({method:'agent.events.read',params:{target,afterSeq:'0',limit:1},budgetMs:25}),(e:any)=>e.code==='DEVICE_RPC_TIMEOUT'&&e.uncertain===false);
    await new Promise(r=>setTimeout(r,35));assert.equal(f.frames.length,1);assert.equal(f.frames[0].method,'agent.events.read');assert.equal(f.adb.length,0);
  }finally{f.close();}
});

test('recovery requires both observed resource/controller CAS versions and the actual Host operator, not JSON claims',async()=>{
  const recovery={target,observedControllerVersion:'1',observedResourceVersion:'7',acknowledge:true,disposition:'cleanup',leaseMs:60000};
  validateRuntimeAgentParams('agent.controller.recover',recovery,target);
  for(const field of ['observedControllerVersion','observedResourceVersion'])for(const value of [undefined,0,7,'00','01','-1','18446744073709551616'])assert.throws(()=>validateRuntimeAgentParams('agent.controller.recover',{...recovery,[field]:value},target),(e:any)=>e.code==='INVALID_ARGUMENT');
  for(const patch of [{acknowledge:false},{disposition:'adopt'},{leaseMs:0},{expectedResourceVersion:'0'}])assert.throws(()=>validateRuntimeAgentParams('agent.controller.recover',{...recovery,...patch},target),(e:any)=>e.code==='INVALID_ARGUMENT');
  const f=await fixture({'agent.controller.recover':'write'}),dir=mkdtempSync(join(tmpdir(),'adh-recover-owner-')),engine=new Operations(dir,()=>{throw Error('runtime target is not a device resource');});
  try{
    const execute=(role:'ai'|'operator')=>{const snap=engine.snapshot('device:'+target.deviceId);return engine.execute({name:'devices',mode:'write',deviceId:target.deviceId},{method:'agent.controller.recover',params:recovery},{role,id:'recover-fixture-'+role,source:'test'},{expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch},()=>f.call({method:'agent.controller.recover',params:recovery,bootId:target.bootId,daemonInstanceId:'00000000-0000-4000-8000-000000000003',expectedDeviceRevision:0}));};
    const denied=await execute('ai');assert.equal(denied.state,'failed');assert.equal(denied.error?.code,'OPERATOR_REQUIRED');assert.equal(f.frames.length,0);
    const accepted=await execute('operator');assert.equal(accepted.state,'succeeded');assert.equal(f.frames.length,1);assert.deepEqual(f.frames[0].params,recovery);assert.equal(f.frames[0].meta.actor,'operator');
  }finally{engine.close();f.close();rmSync(dir,{recursive:true,force:true});}
});

test('invalid UTF-8 cannot be silently replaced inside an authenticated RPC reply',async()=>{
  const f=await fixture(undefined,undefined,false);
  try{
    const pending=f.call(),id=f.frames[0].id;
    const body=Buffer.concat([Buffer.from(JSON.stringify({protocol:DEVICE_PROTOCOL,id,ok:true,result:{text:''}}).replace('"text":""','"text":"')),Buffer.from([0xc3]),Buffer.from('"}}')]);
    const header=Buffer.alloc(4);header.writeUInt32BE(body.length);f.stream.push(Buffer.concat([header,body]));
    await assert.rejects(()=>pending,(e:any)=>e.code==='INVALID_FRAME'&&e.uncertain===false);assert.equal(f.frames.length,1);assert.equal(f.adb.length,0);
  }finally{f.close();}
});
