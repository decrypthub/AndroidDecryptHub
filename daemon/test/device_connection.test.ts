import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient} from '../src/device_protocol.ts';
import type {DeviceConnection} from '../src/transport/device_transport.ts';
const deviceId='00000000-0000-4000-8000-000000000001';
test('shared connection resolver selects exact authenticated handles and never probes, dispatches or fails over',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-connection-')),queue:DeviceConnection[]=[];let dispatches=0,adb=0;
  const adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('unexpected ADB');});adapter.connect=async()=>queue.shift()!;
  const devices=new Devices(join(dir,'devices.json'),adapter);
  function connection(id:string,transport:'adb'|'lan'='adb',serial?:string):DeviceConnection{
    const stream=new Duplex({read(){},write(_chunk,_encoding,done){dispatches++;done();}}),rpc=new DeviceRpcClient(stream);
    return{id,transport,serial,port:0,peer:{protocol:DEVICE_PROTOCOL,deviceId,bootId:'00000000-0000-4000-8000-000000000002',daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods:{}}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  }
  try{
    assert.throws(()=>devices.connectionFor({deviceId}),(e:any)=>e.code==='DEVICE_OFFLINE');
    const usb=connection('usb','adb','phoneA');queue.push(usb);await devices.connect('phoneA');
    assert.equal(devices.connectionFor({serial:'phoneA'}),usb);assert.equal(devices.connectionFor({deviceId,connectionId:'usb'}),usb);
    const lan=connection('lan','lan');queue.push(lan);await devices.connect('fixture-only');
    assert.throws(()=>devices.connectionFor({deviceId}),(e:any)=>e.code==='CONNECTION_AMBIGUOUS');
    assert.equal(devices.connectionFor({deviceId,connectionId:'lan'}),lan);assert.equal(lan.serial,undefined);
    usb.rpc.close();assert.throws(()=>devices.connectionFor({deviceId,connectionId:'usb'}),(e:any)=>e.code==='DEVICE_OFFLINE');
    assert.throws(()=>devices.connectionFor({deviceId,connectionId:'lan',serial:'phoneA'}),(e:any)=>e.code==='DEVICE_OFFLINE');
    assert.equal(devices.connectionFor({deviceId}),lan);assert.equal(dispatches,0);assert.equal(adb,0);
  }finally{devices.close();rmSync(dir,{recursive:true,force:true});}
});
