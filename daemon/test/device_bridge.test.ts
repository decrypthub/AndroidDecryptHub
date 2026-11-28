import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import {join} from 'node:path';
import {DATA_DIR} from '../src/state.ts';
import {Devices} from '../src/devices.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {DeviceError,type DeviceRpcClient} from '../src/device_protocol.ts';
import type {AdbConnection} from '../src/transport/adb_device.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {withDeviceScope} from '../src/agent_scope.ts';
import {withTrustedPanelIntent} from '../src/panel_intent.ts';
import {callDeviceCapability,deviceScopeGet,deviceScopeReplace} from '../src/device_bridge.ts';

const deviceId='12345678-1234-4234-9234-123456789abc',bootId='22222222-2222-4222-9222-222222222222';
const daemonInstanceId='33333333-3333-4333-9333-333333333333';
const identityFingerprint='a'.repeat(64);
const peer={deviceId,bootId,daemonInstanceId,identityFingerprint,protocol:'adh.device/1',info:{},capabilities:{methods:{'scope.get':'read','scope.replace':'write','device.state':'read'}}};
function setup(label:string){
 const calls:Array<{method:string;params:unknown;meta:any}>=[];
 const stream=new Duplex({read(){},write(_chunk,_encoding,cb){cb();}});
 const rpc={stream,request:async(method:string,params:unknown,_target:unknown,meta?:unknown)=>{
   calls.push({method,params,meta});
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
