import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {LanDeviceTransport} from '../src/transport/lan_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient} from '../src/device_protocol.ts';
import type {DeviceConnection} from '../src/transport/device_transport.ts';
const deviceId='00000000-0000-4000-8000-000000000001';
test('shared connection resolver selects exact authenticated handles and never probes, dispatches or fails over',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-connection-')),queue:AdbConnection[]=[];let dispatches=0,adb=0;
  const adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('unexpected ADB');});adapter.connect=async()=>queue.shift()!;
  function connection(id:string,transport:'adb'|'lan'='adb',serial?:string):DeviceConnection{
    const stream=new Duplex({read(){},write(_chunk,_encoding,done){dispatches++;done();}}),rpc=new DeviceRpcClient(stream);
    return{id,transport,serial,port:0,peer:{protocol:DEVICE_PROTOCOL,deviceId,bootId:'00000000-0000-4000-8000-000000000002',daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods:{}}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  }
  const usb:AdbConnection={...connection('usb'),transport:'adb',serial:'phoneA'},lan=connection('lan','lan'),data=connection('data','lan'),lanTransport=new LanDeviceTransport();let lanCalls=0;lanTransport.connect=async()=>++lanCalls===1?lan:data;
  writeFileSync(join(dir,'devices.json'),JSON.stringify({schemaVersion:1,devices:{[deviceId]:{deviceId,identityFingerprint:usb.peer.identityFingerprint,lastPeer:usb.peer,lastSeen:0,lanEndpoint:{address:'127.0.0.1',port:18000}}}}));
  const devices=new Devices(join(dir,'devices.json'),adapter,()=>{},lanTransport);
  try{
    assert.throws(()=>devices.connectionFor({deviceId}),(e:any)=>e.code==='DEVICE_OFFLINE');
    queue.push(usb);await devices.connect('phoneA');
    assert.equal(devices.connectionFor({serial:'phoneA'}),usb);assert.equal(devices.connectionFor({deviceId,connectionId:'usb'}),usb);
    await devices.connectLan(deviceId);
    assert.throws(()=>devices.connectionFor({deviceId}),(e:any)=>e.code==='CONNECTION_AMBIGUOUS');
    assert.equal(devices.connectionFor({deviceId,connectionId:'lan'}),lan);assert.equal(lan.serial,undefined);
    usb.rpc.close();assert.throws(()=>devices.connectionFor({deviceId,connectionId:'usb'}),(e:any)=>e.code==='DEVICE_OFFLINE');
    assert.throws(()=>devices.connectionFor({deviceId,connectionId:'lan',serial:'phoneA'}),(e:any)=>e.code==='DEVICE_OFFLINE');
    assert.equal(devices.connectionFor({deviceId}),lan);assert.equal(dispatches,0);assert.equal(adb,0);
    assert.equal(await devices.openDataConnection({deviceId,connectionId:'lan'}),data);assert.equal(devices.list().devices[0].connections.length,2);assert.equal(devices.connectionFor({deviceId}),lan);
  }finally{data.rpc.close();devices.close();rmSync(dir,{recursive:true,force:true});}
});

test('#9 & #10: repeated adb connect reuses the live same-serial connection, prunes excessive dead connections, and explains expired connectionId bindings',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-connection-reuse-'));let opened=0;
  function makeUsb(id:string):AdbConnection{
    const stream=new Duplex({read(){},write(_c,_e,done){done();}}),rpc=new DeviceRpcClient(stream);
    return{id,transport:'adb',usbMode:'forward',serial:'phoneReuse',port:0,peer:{protocol:DEVICE_PROTOCOL,deviceId,bootId:'00000000-0000-4000-8000-000000000002',daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods:{}}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  }
  const adapter=new AdbDeviceTransport(async()=>{throw Error('no ADB');});
  adapter.connect=async()=>makeUsb(`usb-${++opened}`);
  const devices=new Devices(join(dir,'devices.json'),adapter);
  try{
    const first=await devices.connect('phoneReuse');
    assert.equal(first.connectionId,'usb-1');assert.equal(first.reused,false);assert.equal(first.active,true);
    // Repeated connect for same serial+transport+online reuses usb-1 instead of stacking duplicates
    const second=await devices.connect('phoneReuse');
    assert.equal(second.connectionId,'usb-1');assert.equal(second.reused,true);assert.equal(opened,1);
    assert.equal(devices.connectionFor({deviceId}).id,'usb-1');
    // Simulate 5 drop+reconnect cycles: dead connections are bounded (<=2 closed + 1 live = <=3)
    for(let i=0;i<5;i++){
      await devices.disconnect(deviceId,`usb-${opened}`);
      await devices.connect('phoneReuse');
    }
    const conns=devices.list().devices[0].connections;
    assert.ok(conns.length<=3,`expected pruned connection list <=3, got ${conns.length}`);
    assert.equal(conns.filter(c=>c.active).length,1);
    // Using an expired connectionId explains the replacement live connectionId
    assert.throws(()=>devices.connectionFor({deviceId,connectionId:'usb-1'}),(e:any)=>e.code==='DEVICE_OFFLINE'&&String(e.message).includes(`usb-${opened}`));
  }finally{await devices.closeAll();devices.close();rmSync(dir,{recursive:true,force:true});}
});
