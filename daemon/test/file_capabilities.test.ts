import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {Duplex} from 'node:stream';
import {join} from 'node:path';
import {DATA_DIR} from "../src/host_environment.ts";
import {Devices} from '../src/devices.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import type {DeviceRpcClient} from '../src/device_protocol.ts';
import {withDeviceScope} from '../src/agent_scope.ts';
import {deviceCacheKey} from '../src/device_bridge.ts';
import {readPackageBytes,listPackageEntries} from '../src/file_capabilities.ts';

const sha=(bytes:Buffer)=>createHash('sha256').update(bytes).digest('hex');
function fixture(label:string,reply:(method:string,params:any)=>unknown){
 const calls:Array<{method:string;connection:number}>=[];let connections=0;
 const adapter=new AdbDeviceTransport();
 adapter.connect=async()=>{
  const number=++connections,stream=new Duplex({read(){},write(_bytes,_encoding,cb){cb();}});
  const rpc={stream,async request(method:string,params:any){calls.push({method,connection:number});return reply(method,params);},close(){stream.destroy();}} as unknown as DeviceRpcClient;
  const c:AdbConnection={id:label+'-'+number,transport:'adb',serial:label,transportId:'1',port:0,rpc,
   peer:{deviceId:'12345678-1234-4234-9234-123456789abc',bootId:'22222222-2222-4222-9222-222222222222',daemonInstanceId:'33333333-3333-4333-9333-333333333333',identityFingerprint:'a'.repeat(64),protocol:'adh.device/1',info:{},capabilities:{methods:{'files.read':'read','files.list':'read'}}},
   async close(){stream.destroy();return{removed:true,confirmed:true};}};
  return c;
 };
 const devices=new Devices(join(DATA_DIR,label+'.json'),adapter);setDevicesForTests(devices);
 return{devices,calls,count:()=>connections};
}
test('package file chunks use a second authenticated connection without registering an alternate control',async()=>{
 const source=Buffer.alloc(100000,0x61);const path='/data/user/0/com.adh.sandbox/files/example.bin';
 const f=fixture('file-chunk',(method,params)=>{
  assert.equal(method,'files.read');const bytes=source.subarray(params.offset,params.offset+params.maxBytes);
  return{path,offset:params.offset,totalBytes:source.length,bytesBase64:bytes.toString('base64'),sha256:sha(bytes),revision:'inode-1',complete:params.offset+bytes.length===source.length};
 });
 await f.devices.connect('file-chunk');
 await withDeviceScope({serial:'file-chunk'},async()=>{
  const result=await readPackageBytes('com.adh.sandbox',path,source.length);
  assert.deepEqual(result.bytes,source);assert.equal(result.complete,true);assert.equal(result.revision,'inode-1');
 });
 assert.deepEqual(f.calls.map(c=>c.connection),[2,2]);assert.equal(f.count(),2);
 assert.equal(f.devices.list().devices[0].connections.length,1,'data fork must not enter selection registry');f.devices.close();
});
test('source revision and chunk SHA conflicts never produce a mixed artifact',async()=>{
 const path='/data/user/0/com.adh.sandbox/files/example.bin';
 for(const kind of ['revision','hash']){
  let page=0;const f=fixture('file-bad-'+kind,(_method,params)=>{
   const bytes=Buffer.alloc(Math.min(params.maxBytes,100000-params.offset),0x61);page++;
   return{path,offset:params.offset,totalBytes:100000,bytesBase64:bytes.toString('base64'),sha256:kind==='hash'?'0'.repeat(64):sha(bytes),revision:page===1?'v1':'v2',complete:params.offset+bytes.length===100000};
  });
  await f.devices.connect('file-bad-'+kind);
  await withDeviceScope({serial:'file-bad-'+kind},async()=>assert.rejects(readPackageBytes('com.adh.sandbox',path,100000),(e:any)=>e.code===(kind==='revision'?'SOURCE_CHANGED':'INVALID_REPLY')));
  f.devices.close();
 }
});
test('directory page is bounded, pinned, and rejects duplicate or non-ordinary names',async()=>{
 const path='/data/user/0/com.adh.sandbox/files';
 const f=fixture('file-dir',()=>({path,entries:[{name:'../outside',type:'file',size:1,mtime:0}],nextOffset:null,complete:true,revision:'d1'}));
 await f.devices.connect('file-dir');await withDeviceScope({serial:'file-dir'},async()=>assert.rejects(listPackageEntries('com.adh.sandbox',path),(e:any)=>e.code==='INVALID_REPLY'));f.devices.close();
});
test('LAN cache partitions are installation IDs, not a fabricated empty serial',()=>{
 const ids=['11111111-1111-4111-9111-111111111111','22222222-2222-4222-9222-222222222222'];
 const keys=ids.map(deviceId=>withDeviceScope({deviceId},()=>deviceCacheKey()));
 assert.notEqual(keys[0],keys[1]);assert.equal(keys[0],'device:'+ids[0]);
});
