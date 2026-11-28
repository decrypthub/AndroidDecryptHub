import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import {join} from 'node:path';
import {DATA_DIR} from "../src/host_environment.ts";
import {Devices} from '../src/devices.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {DeviceError,type DeviceRpcClient} from '../src/device_protocol.ts';
import type {AdbConnection} from '../src/transport/adb_device.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {withDeviceScope} from '../src/agent_scope.ts';
import {withTrustedPanelIntent} from '../src/panel_intent.ts';
import {callDeviceCapability,deviceScopeGet,deviceScopeReplace} from '../src/device_bridge.ts';
import {Operations} from '../src/operations.ts';
import {readFileSync} from 'node:fs';
import {diagnoseRuntime} from '../src/runtime_diagnostics.ts';

const deviceId='12345678-1234-4234-9234-123456789abc',bootId='22222222-2222-4222-9222-222222222222';
const daemonInstanceId='33333333-3333-4333-9333-333333333333';
const identityFingerprint='a'.repeat(64);
const peer={deviceId,bootId,daemonInstanceId,identityFingerprint,protocol:'adh.device/1',info:{},capabilities:{methods:{'scope.get':'read','scope.replace':'write','device.state':'read','runtime.diagnostics':'read'}}};
function setup(label:string,replies:Record<string,unknown>={}){
 const calls:Array<{method:string;params:unknown;meta:any}>=[];
 const stream=new Duplex({read(){},write(_chunk,_encoding,cb){cb();}});
 const rpc={stream,request:async(method:string,params:unknown,_target:unknown,meta?:unknown)=>{
   calls.push({method,params,meta});
   if(Object.hasOwn(replies,method))return replies[method];
   if(method==='scope.get')return {document:{version:2,mode:'allowlist',packages:['com.adh.sandbox']},scopeRevision:'original',stateRevision:7};
   if(method==='scope.replace')return {state:'succeeded',result:{document:(params as any).document}};
   return {stateRevision:7};
 },close(){stream.destroy();}} as unknown as DeviceRpcClient;
 const connection:AdbConnection={id:'bridge-'+label,transport:'adb',serial:'fixture-'+label,transportId:'1',port:0,peer,rpc,
   async close(){stream.destroy();return {removed:true,confirmed:true};}};
 const adapter=new AdbDeviceTransport();adapter.connect=async()=>connection;adapter.discover=async()=>[];
 const devices=new Devices(join(DATA_DIR,'bridge-'+label+'.json'),adapter);
 setDevicesForTests(devices);
 return {calls,stream,devices,connection};
}
test('panel scope mutation enters shared Host coordinator with stable effect id and no actor claim',async()=>{
 delete process.env.ADH_LEGACY_DEVICE_COMPAT;
 const f=setup('panel');await f.devices.connect(f.connection.serial!);
 await withDeviceScope({serial:f.connection.serial},()=>withTrustedPanelIntent(['scope.replace'],async()=>{
   const prior=await deviceScopeGet(f.connection.serial!);
   const result=await deviceScopeReplace(f.connection.serial!,prior.document,prior.scopeRevision,prior.stateRevision);
   assert.equal(result.state,'succeeded');
 }));
 const write=f.calls.find(c=>c.method==='scope.replace')!;
 assert.match(write.meta.operationId,/^[0-9a-f-]{36}-d1$/);
 assert.equal(write.meta.expectedRevision,7);assert.equal(Object.hasOwn(write.meta,'actor'),false);
 assert.equal(f.calls.filter(c=>c.method==='scope.replace').length,1);
 f.devices.close();
});

test('default diagnostics reads typed bounded kernel facts and leaves classification on Host',async()=>{
 delete process.env.ADH_LEGACY_DEVICE_COMPAT;
 const archive=JSON.parse(readFileSync(new URL('./fixtures/runtime_diagnostics.json',import.meta.url),'utf8'));
 const target={...archive.target,starttimeTicks:'123456'};
 const raw={before:archive.process,after:archive.process,threads:[archive.thread],freezer:[],errors:[],observedAtMs:1700000000000,page:{afterTid:0,nextTid:102,hasMore:false,returned:1}};
 const f=setup('typed-diag',{'runtime.diagnostics':raw});await f.devices.connect(f.connection.serial!);
 try{await withDeviceScope({serial:f.connection.serial,package:target.package},async()=>{
   const result=await diagnoseRuntime(target,{limit:8});
   assert.ok('via' in result);assert.equal(result.via,'device');assert.equal(result.state,'frozen');assert.equal(result.sessionGenerationVerified,true);
   assert.equal(f.calls.length,1);assert.equal(f.calls[0].method,'runtime.diagnostics');
   assert.equal((f.calls[0].params as any).target.starttimeTicks,'123456');
   await assert.rejects(diagnoseRuntime({...target,starttimeTicks:undefined}), (e:any)=>e.code==='TARGET_REQUIRED');
   assert.equal(f.calls.length,1,'missing generation cannot dispatch');
 });}finally{f.devices.close();}
});
test('plain caller cannot invent panel privilege or bypass observation/coordinator',async()=>{
 const f=setup('plain');await f.devices.connect(f.connection.serial!);
 await withDeviceScope({serial:f.connection.serial},async()=>{
   await deviceScopeGet(f.connection.serial!);
   await assert.rejects(deviceScopeReplace(f.connection.serial!,{},'original',7),(error:any)=>error.code==='OPERATION_REQUIRED');
 });
 await withDeviceScope({serial:f.connection.serial},()=>withTrustedPanelIntent(['process.control'],async()=>{
   await assert.rejects(deviceScopeReplace(f.connection.serial!,{},'original',7),(error:any)=>error.code==='OPERATION_REQUIRED');
 }));
 assert.equal(f.calls.filter(c=>c.method==='scope.replace').length,0);f.devices.close();
});
test('unsupported capability and pinned stale connection never dispatch or choose another channel',async()=>{
 const f=setup('unsupported');await f.devices.connect(f.connection.serial!);
 await withDeviceScope({serial:f.connection.serial},async()=>{
   await assert.rejects(callDeviceCapability('applications.icon',{package:'com.adh.sandbox'}),(error:any)=>error instanceof DeviceError&&error.code==='CAPABILITY_UNSUPPORTED');
 });
 assert.equal(f.calls.length,0);f.devices.close();
});

test('one global workflow freezes its implicit connection and records exact Device child intents',async()=>{
 const f=setup('frozen-a');await f.devices.connect(f.connection.serial!);
 const engine=new Operations(join(DATA_DIR,'bridge-parent-child'));
 try{
  const snap=engine.snapshot('host');
  const result=await engine.execute({name:'compound',mode:'write',global:true},{},{role:'ai',id:'fixture',source:'test'},
   {hostEpoch:snap.hostEpoch,controlEpoch:snap.epoch,expectedRevision:snap.revision},async()=>{
    await callDeviceCapability('device.state',{});
    await callDeviceCapability('scope.replace',{document:{},scopeRevision:'original'},undefined,{expectedRevision:7});
    const other=setup('frozen-b');await other.devices.connect(other.connection.serial!);
    try{await assert.rejects(callDeviceCapability('device.state',{}),(e:any)=>['DEVICE_OFFLINE','CONNECTION_CHANGED'].includes(e.code));
      assert.equal(other.calls.length,0,'no fallback to the newly unique phone/link');
    }finally{other.devices.close();setDevicesForTests(f.devices);}
    return {ok:true};
   });
  assert.equal(result.state,'succeeded');
  const op=engine.getOperation(result.id);
  assert.deepEqual(engine.deviceSubOperations(result.id,deviceId),[result.id+'-d1']);
  assert.deepEqual(op.effects[0].deviceTarget,{deviceId,bootId,daemonInstanceId});
  const before=op.state;engine.recordDeviceReconciliation(result.id,deviceId,{replayed:false,operations:[{operationId:result.id+'-d1',state:'unknown'}]});
  assert.equal(engine.getOperation(result.id).state,before,'read-only evidence cannot wash prior execution state');
  assert.throws(()=>engine.deviceSubOperations(result.id,'44444444-4444-4444-9444-444444444444'),(e:any)=>e.code==='RECONCILIATION_UNAVAILABLE');
 }finally{engine.close();f.devices.close();}
});
