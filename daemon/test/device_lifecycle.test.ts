import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import net from 'node:net';import {Duplex} from 'node:stream';import {join} from 'node:path';import {pathToFileURL} from 'node:url';
const root=process.env.ADH_LIFECYCLE_ROOT?pathToFileURL(process.env.ADH_LIFECYCLE_ROOT.replace(/\/$/,'')+'/'):new URL('../../',import.meta.url);
const source=(f:string)=>fs.readFileSync(new URL(f,root),'utf8');
const scope=await import(new URL('daemon/src/agent_scope.ts',root).href),{parseAdbDevices,AdbDeviceTransport}=await import(new URL('daemon/src/transport/adb_device.ts',root).href);
const b=await import(new URL('daemon/src/device_bridge.ts',root).href),{Devices}=await import(new URL('daemon/src/devices.ts',root).href),{setDevicesForTests}=await import(new URL('daemon/src/device_host.ts',root).href),{DATA_DIR}=await import(new URL('daemon/src/state.ts',root).href);
let fixtureId=0;
function bridge(){
 const flights:any[]=[];const adapter=new AdbDeviceTransport();adapter.connect=async(serial:string)=>new Promise<any>((resolve,reject)=>{
  const stream=new Duplex({read(){},write(_c,_e,cb){cb();}}),n=flights.length;
  const connection:any={id:'lifecycle-'+fixtureId+'-'+n,transport:'adb',serial,transportId:String(n+1),port:0,peer:{deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'a'.repeat(64),protocol:'adh.device/1',info:{},capabilities:{methods:{}}},rpc:{stream},close:async()=>{stream.destroy();return {removed:true,confirmed:true};}};
  flights.push({serial,resolve,reject,connection});
 });
 const devices=new Devices(join(DATA_DIR,'lifecycle-'+(++fixtureId)+'.json'),adapter);setDevicesForTests(devices);return{b,flights,devices};
}
async function flight(f:any,count:number){for(let i=0;i<100&&f.flights.length<count;i++)await new Promise(r=>setTimeout(r,1));assert.equal(f.flights.length,count);return f.flights[count-1];}
test('device file/catalog commands use exact stable serial rather than stale Agent transport',()=>{assert.deepEqual(b.deviceAdbPrefix('phoneA'),['-s','phoneA']);});
test('missing device scope fails closed instead of implicitly choosing the only attached phone',()=>{assert.throws(()=>scope.withDeviceScope({},()=>b.deviceAdbPrefix()),/选择|设备/);});
test('concurrent connection requests share one authenticated registry bootstrap',async()=>{const f=bridge();try{const a=b.connectDevice('phoneA'),z=b.connectDevice('phoneA'),pending=await flight(f,1);pending.resolve(pending.connection);assert.equal(await a,await z);assert.equal(f.flights.length,1);}finally{await f.devices.closeAll();f.devices.close();}});
test('closing an old registered channel cannot erase its replacement connection',async()=>{const f=bridge();try{const first=b.connectDevice('phoneA'),one=await flight(f,1);one.resolve(one.connection);await first;let release!:()=>void,entered!:()=>void;const held=new Promise<void>(r=>release=r),closing=new Promise<void>(r=>entered=r);one.connection.close=async()=>{one.connection.rpc.stream.destroy();entered();await held;return{removed:true,confirmed:true};};const dropping=b.dropDevice('phoneA');await closing;const next=b.connectDevice('phoneA');const two=await flight(f,2);two.resolve(two.connection);await next;release();await dropping;assert.equal(b.deviceRpcLive('phoneA'),true);assert.equal(await b.deviceRpc('phoneA'),two.connection);assert.equal(f.flights.length,2);}finally{await f.devices.closeAll();f.devices.close();}});
const pkg='com.adh.lifecycle',hello={t:'hello',package:pkg,process:pkg,pid:123,uid:10123,starttimeTicks:'555'};
test('stable-serial helper still rejects a contradictory in-flight device scope',()=>{assert.throws(()=>scope.withDeviceScope({serial:'phoneA'},()=>b.deviceAdbPrefix('phoneB')),/一致|scope/);});
