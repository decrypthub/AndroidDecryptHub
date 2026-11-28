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
