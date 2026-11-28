import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient,deviceFrame} from '../src/device_protocol.ts';
import {executionContext} from '../src/execution_context.ts';
import {getOperations} from '../src/operation_host.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {withDeviceScope} from '../src/agent_scope.ts';
import {callDeviceCapability} from '../src/device_bridge.ts';

const deviceA='00000000-0000-4000-8000-000000000001',deviceB='00000000-0000-4000-8000-000000000004';
const flush=()=>new Promise<void>(resolve=>setImmediate(resolve));
type ReplyMode='ok'|'denied'|'target-changed'|'drop';
interface FakeLink {connection:AdbConnection;readonly closed:number;setMode(value:ReplyMode):void;release():void}
function fixture(){
  const root=mkdtempSync(join(tmpdir(),'adh-heartbeat-')),queue:AdbConnection[]=[],links:FakeLink[]=[],frames:{id:string;at:number;frame:any}[]=[];let adb=0,connects=0;
  function link(id:string,deviceId=deviceA):FakeLink{
    let idle:ReturnType<typeof setTimeout>,closed=0,mode:ReplyMode='ok',held:(()=>void)|undefined;
    const peer={protocol:DEVICE_PROTOCOL,deviceId,bootId:'00000000-0000-4000-8000-000000000002',daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods:{'device.state':'read','applications.list':'read','module.status':'read'}}};
    const expected={deviceId:peer.deviceId,bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId};
    let stream:Duplex;
    const resetIdle=()=>{clearTimeout(idle);idle=setTimeout(()=>stream.destroy(),30000);idle.unref();};
    stream=new Duplex({read(){},write(bytes,_encoding,done){
      const frame=JSON.parse(bytes.subarray(4).toString());frames.push({id,at:Date.now(),frame});done();resetIdle();
      assert.equal(executionContext.getStore(),undefined,'keepalive must not inherit the connect actor/context');
      assert.deepEqual(frame.target,expected);assert.equal(frame.meta,undefined);assert.deepEqual(frame.params,{});
      assert.ok(['device.state','applications.list','module.status'].includes(frame.method),'no controller, write or business replay');
      const result=frame.method==='device.state'?{stateRevision:0}:{rows:[]};
      const emit=()=>queueMicrotask(()=>{resetIdle();stream.push(deviceFrame(mode==='denied'||mode==='target-changed'?{protocol:DEVICE_PROTOCOL,id:frame.id,ok:false,error:{code:mode==='denied'?'PERMISSION_DENIED':'TARGET_CHANGED',message:'synthetic authenticated peer rejection'}}:{protocol:DEVICE_PROTOCOL,id:frame.id,ok:true,result}));});
      if(mode==='drop')held=emit;else emit();
    }});
    resetIdle();stream.once('close',()=>clearTimeout(idle));const rpc=new DeviceRpcClient(stream);
    const connection:AdbConnection={id,transport:'adb',serial:id,port:0,peer,rpc,close:async()=>{closed++;clearTimeout(idle);rpc.close();return{removed:true,confirmed:true};}};
    const value={connection,get closed(){return closed;},setMode(value:typeof mode){mode=value;},release(){assert.ok(held);const emit=held;held=undefined;emit();}};links.push(value);return value;
  }
  const adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('forbidden keepalive ADB/reconnect');});adapter.connect=async()=>{connects++;const value=queue.shift();assert.ok(value,'heartbeat must never open another connection');return value;};
  const devices=new Devices(join(root,'devices.json'),adapter);
  return{devices,queue,link,frames,get adb(){return adb;},get connects(){return connects;},async close(){await devices.closeAll();devices.close();for(const item of links)item.connection.rpc.close();rmSync(root,{recursive:true,force:true});}};
}

test('base keepalive uses only a pinned, bounded neutral read without operations, writes, actor inheritance or reconnect',async t=>{
  const engine=getOperations();
  try{
    await t.test('70 seconds of DATA traffic cannot save an idle unregistered CONTROL, but registered base remains usable',async t=>{
      t.mock.timers.enable({apis:['Date','setInterval','setTimeout'],now:0});const f=fixture();
      try{
        const oldIdle=f.link('unregistered-idle'),base=f.link('control'),data=f.link('data');f.queue.push(base.connection,data.connection);
        await executionContext.run({principalRole:'operator',checkpoint(){},dispatched(){throw Error('heartbeat cannot dispatch an operation effect');},acknowledged(){throw Error('heartbeat has no operation to acknowledge');}},()=>f.devices.connect(base.connection.serial));
        const fork=await f.devices.openDataConnection({deviceId:deviceA,connectionId:'control'});
        for(let n=0;n<14;n++){
          t.mock.timers.tick(5000);await flush();await fork.rpc.request('applications.list',{}, {deviceId:deviceA,bootId:fork.peer.bootId,daemonInstanceId:fork.peer.daemonInstanceId},undefined,4000);
        }
        assert.equal(Date.now(),70000);assert.equal(oldIdle.connection.rpc.stream.destroyed,true,'server really closes 30-second idle links');
        assert.equal(base.connection.rpc.stream.destroyed,false);assert.equal(f.devices.connectionFor({deviceId:deviceA,connectionId:'control'}),base.connection);
        assert.deepEqual(f.frames.filter(row=>row.id==='control').map(row=>row.at),[10000,20000,30000,40000,50000,60000,70000]);
        assert.equal(f.frames.filter(row=>row.id==='data'&&row.frame.method==='device.state').length,0,'DATA forks have no heartbeat');
        assert.equal((await f.devices.call({deviceId:deviceA,connectionId:'control',method:'device.state'})).result.stateRevision,0,'the same base can serve UI reads after >30 seconds');
        assert.equal(engine.list().totalOperations,0);assert.equal(f.connects,2);assert.equal(f.adb,0);
      }finally{await f.close();}
    });
    for(const failure of ['generation','revoked','peer-target','broken-stream'] as const)await t.test(failure+' closes only the exact owned connection and never selects the other live peer',async t=>{
      t.mock.timers.enable({apis:['Date','setInterval','setTimeout'],now:0});const f=fixture();
      try{
        const selected=f.link('selected'),other=f.link('other',deviceB);f.queue.push(selected.connection,other.connection);
        await f.devices.connect('selected');await f.devices.connect('other');
        if(failure==='generation')selected.connection.peer.daemonInstanceId='00000000-0000-4000-8000-000000000009';
        else selected.setMode(failure==='revoked'?'denied':failure==='peer-target'?'target-changed':'drop');
        t.mock.timers.tick(10000);await flush();
        if(failure==='broken-stream'){selected.connection.rpc.stream.destroy();await flush();}
        assert.equal(selected.connection.rpc.stream.destroyed,true);assert.equal(selected.closed,1);assert.equal(other.connection.rpc.stream.destroyed,false);assert.equal(other.closed,0);
        assert.throws(()=>f.devices.connectionFor({deviceId:deviceA,connectionId:'selected'}),(error:any)=>error.code==='DEVICE_OFFLINE');
        const count=f.frames.filter(row=>row.id==='selected').length;
        for(let n=0;n<4;n++){t.mock.timers.tick(10000);await flush();}
        assert.equal(f.frames.filter(row=>row.id==='selected').length,count);assert.equal(selected.closed,1);assert.equal(f.connects,2);assert.equal(f.adb,0);assert.equal(engine.list().totalOperations,0);
        const diagnostic=f.devices.list().devices.find(d=>d.deviceId===deviceA)!.connections.find(c=>c.connectionId==='selected')!.diagnostics;
        assert.ok(diagnostic.closed);assert.ok(['heartbeat','transport'].includes(diagnostic.closed.source));assert.match(diagnostic.closed.code,/^(TARGET_CHANGED|PERMISSION_DENIED|DEVICE_DISCONNECTED)$/);
        assert.ok(JSON.stringify(diagnostic).length<900,'diagnostics retain one bounded state, not payload/error history');assert.doesNotMatch(JSON.stringify(diagnostic),/synthetic authenticated peer rejection|credential|leaseToken|handle/);
      }finally{await f.close();}
    });
    await t.test('one unanswered frame has a 4000 ms deadline, no concurrent probe or retry, and one owned close',async t=>{
      t.mock.timers.enable({apis:['Date','setInterval','setTimeout'],now:0});const f=fixture();
      try{
        const selected=f.link('timeout');selected.setMode('drop');f.queue.push(selected.connection);await f.devices.connect('timeout');
        t.mock.timers.tick(10000);await flush();assert.equal(f.frames.length,1);t.mock.timers.tick(3999);await flush();assert.equal(selected.connection.rpc.stream.destroyed,false);
        t.mock.timers.tick(1);await flush();assert.equal(selected.connection.rpc.stream.destroyed,true);assert.equal(selected.closed,1);
        t.mock.timers.tick(60000);await flush();assert.equal(f.frames.length,1);assert.equal(selected.closed,1);assert.equal(f.connects,1);assert.equal(f.adb,0);assert.equal(engine.list().totalOperations,0);
      }finally{await f.close();}
    });
    await t.test('a long existing CONTROL request is not queued behind or killed by a short keepalive deadline',async t=>{
      t.mock.timers.enable({apis:['Date','setInterval','setTimeout'],now:0});const f=fixture();
      try{
        const base=f.link('long-request');base.setMode('drop');f.queue.push(base.connection);await f.devices.connect('long-request');
        const pending=f.devices.call({deviceId:deviceA,connectionId:base.connection.id,method:'module.status',budgetMs:25000});
        assert.equal(base.connection.rpc.pendingCount,1);
        for(let n=0;n<2;n++){t.mock.timers.tick(10000);await flush();assert.equal(f.frames.length,1);assert.equal(base.connection.rpc.stream.destroyed,false);}
        base.setMode('ok');base.release();assert.equal((await pending).ok,true);assert.equal(base.connection.rpc.pendingCount,0);
        t.mock.timers.tick(10000);await flush();assert.deepEqual(f.frames.map(row=>row.frame.method),['module.status','device.state']);assert.equal(base.closed,0);assert.equal(f.adb,0);assert.equal(f.connects,1);assert.equal(engine.list().totalOperations,0);
      }finally{await f.close();}
    });
    await t.test('stdio and forward CONTROL/DATA pairs on one installation keep their own streams for 70 seconds without switching',async t=>{
      t.mock.timers.enable({apis:['Date','setInterval','setTimeout'],now:0});const f=fixture();
      try{
        const stdio=f.link('stdio'),stdioData=f.link('stdio-data'),forward=f.link('forward'),forwardData=f.link('forward-data');
        for(const value of [stdio,stdioData]){value.connection.serial='one-phone';value.connection.usbMode='stdio';}
        for(const value of [forward,forwardData]){value.connection.serial='one-phone';value.connection.usbMode='forward';}
        f.queue.push(stdio.connection,stdioData.connection,forward.connection,forwardData.connection);
        await f.devices.connect('one-phone',undefined,deviceA,'stdio');const a=await f.devices.openDataConnection({deviceId:deviceA,connectionId:'stdio'});
        await f.devices.connect('one-phone',undefined,deviceA,'forward');const b=await f.devices.openDataConnection({deviceId:deviceA,connectionId:'forward'});
        const target={deviceId:deviceA,bootId:stdio.connection.peer.bootId,daemonInstanceId:stdio.connection.peer.daemonInstanceId};
        for(let n=0;n<14;n++){t.mock.timers.tick(5000);await flush();await Promise.all([a.rpc.request('applications.list',{},target),b.rpc.request('applications.list',{},target)]);}
        for(const base of [stdio,forward]){assert.equal(base.connection.rpc.stream.destroyed,false);assert.equal(f.devices.connectionFor({deviceId:deviceA,connectionId:base.connection.id}),base.connection);assert.equal(f.frames.filter(row=>row.id===base.connection.id&&row.frame.method==='device.state').length,7);}
        assert.throws(()=>f.devices.connectionFor({serial:'one-phone'}),(e:any)=>e.code==='CONNECTION_AMBIGUOUS','serial cannot silently choose stdio or forward');
        assert.equal(f.devices.list().devices[0].connections.length,2);assert.equal(f.connects,4);assert.equal(f.adb,0);assert.equal(engine.list().totalOperations,0);
        stdio.connection.rpc.close();await flush();assert.equal(a.rpc.stream.destroyed,true,'the owned DATA fork closes with its exact base');assert.equal(stdioData.closed,1);assert.equal(forward.connection.rpc.stream.destroyed,false,'closing stdio never kicks the independently owned forward');assert.equal(b.rpc.stream.destroyed,false);
        assert.equal((await f.devices.call({deviceId:deviceA,connectionId:'forward',method:'device.state'})).ok,true);
      }finally{await f.close();}
    });
    await t.test('repeated serial-only reads after an authenticated close never create replacement forward connections',async()=>{
      const f=fixture();setDevicesForTests(f.devices);
      try{
        const base=f.link('selected-closed');f.queue.push(base.connection);await f.devices.connect(base.connection.serial);
        await withDeviceScope({serial:base.connection.serial},()=>callDeviceCapability('device.state',{}));base.connection.rpc.close();await flush();
        for(let n=0;n<8;n++)await withDeviceScope({serial:base.connection.serial},()=>assert.rejects(()=>callDeviceCapability('device.state',{}),(e:any)=>e.code==='DEVICE_OFFLINE'));
        assert.equal(f.connects,1);assert.equal(f.adb,0);assert.equal(engine.list().totalOperations,0);assert.equal(f.frames.length,1);
        const explicitlyOpened=f.link('explicit-new');explicitlyOpened.connection.serial=base.connection.serial;f.queue.push(explicitlyOpened.connection);
        const connected=await f.devices.connect(base.connection.serial,undefined,deviceA,'forward');assert.equal(connected.connectionId,'explicit-new','a separate explicit connection action remains possible');
        assert.equal(f.connects,2);assert.equal(f.frames.length,1,'explicit connection does not replay any old business command');
      }finally{await f.close();}
    });
    await t.test('closing a base while its DATA authentication is pending awaits and closes only that eventual child',async()=>{
      const f=fixture();
      try{
        const base=f.link('pending-base'),data=f.link('pending-data'),other=f.link('other-live',deviceB);f.queue.push(base.connection,other.connection);
        await f.devices.connect(base.connection.serial);await f.devices.connect(other.connection.serial);
        let authenticate!:(value:AdbConnection)=>void,opens=0;f.devices.adapter.connect=async()=>{opens++;return new Promise<AdbConnection>(resolve=>authenticate=resolve);};
        const opening=f.devices.openDataConnection({deviceId:deviceA,connectionId:base.connection.id});
        const openingResult=assert.rejects(opening,(e:any)=>e.code==='TARGET_CHANGED');
        const closing=f.devices.disconnect(deviceA,base.connection.id);await flush();assert.equal(base.connection.rpc.stream.destroyed,true);assert.equal(data.closed,0);
        authenticate(data.connection);await openingResult;assert.equal((await closing).ok,true);assert.equal(data.closed,1);assert.equal(data.connection.rpc.stream.destroyed,true);
        assert.equal(other.connection.rpc.stream.destroyed,false);assert.equal(other.closed,0);assert.equal(opens,1);assert.equal(f.adb,0);
        await assert.rejects(()=>f.devices.openDataConnection({deviceId:deviceA,connectionId:base.connection.id}),(e:any)=>e.code==='DEVICE_OFFLINE');assert.equal(opens,1);
      }finally{await f.close();}
    });
    for(const close of ['disconnect','closeAll','close'] as const)await t.test(close+' cancels base heartbeat before another neutral RPC',async t=>{
      t.mock.timers.enable({apis:['Date','setInterval','setTimeout'],now:0});const f=fixture();
      try{
        const base=f.link(close);f.queue.push(base.connection);await f.devices.connect(close);
        if(close==='disconnect')await f.devices.disconnect(deviceA,base.connection.id);else if(close==='closeAll')await f.devices.closeAll();else f.devices.close();
        t.mock.timers.tick(60000);await flush();assert.equal(f.frames.length,0);assert.equal(base.connection.rpc.stream.destroyed,true);assert.equal(f.connects,1);assert.equal(f.adb,0);
      }finally{await f.close();}
    });
  }finally{engine.close();}
});
