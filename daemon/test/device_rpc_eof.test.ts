import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import {DeviceRpcClient,deviceFrame,DEVICE_PROTOCOL} from '../src/device_protocol.ts';

function halfOpen(){
  let writes=0,closes=0;
  const stream=new Duplex({allowHalfOpen:true,read(){},write(_chunk,_encoding,done){writes++;done();}});
  const rpc=new DeviceRpcClient(stream,()=>closes++);
  return {stream,rpc,writes:()=>writes,closes:()=>closes};
}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
test('RPC response EOF closes a half-open transport after preserving its last reply',async()=>{
  const f=halfOpen(),reply=f.rpc.request('device.state',{},undefined,undefined,1000,'one');
  f.stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:'one',ok:true,result:{stateRevision:9}}));
  f.stream.push(null);
  assert.deepEqual(await reply,{stateRevision:9});await tick();
  assert.equal(f.stream.destroyed,true);assert.equal(f.closes(),1);assert.equal(f.rpc.pendingCount,0);
  await assert.rejects(f.rpc.request('device.state',{}),{code:'DEVICE_DISCONNECTED'});
  assert.equal(f.writes(),1);assert.equal(f.rpc.closedReason?.code,'DEVICE_DISCONNECTED');
});
test('EOF promptly rejects outstanding reads and uncertain writes without replay',async()=>{
  const f=halfOpen();
  const read=assert.rejects(f.rpc.request('device.state',{},undefined,undefined,1000,'read'),(error:any)=>error.code==='DEVICE_DISCONNECTED'&&error.uncertain===false);
  const write=assert.rejects(f.rpc.request('scope.patch',{},undefined,undefined,1000,'write'),(error:any)=>error.code==='DEVICE_DISCONNECTED'&&error.uncertain===true);
  f.stream.push(null);await Promise.all([read,write]);await tick();
  assert.equal(f.rpc.pendingCount,0);assert.equal(f.writes(),2);assert.equal(f.closes(),1);
});
test('EOF in a partial RPC frame is an invalid frame, never a recoverable empty response',async()=>{
  const f=halfOpen(),pending=assert.rejects(f.rpc.request('device.state',{},undefined,undefined,1000,'partial'),{code:'INVALID_FRAME'});
  f.stream.push(Buffer.from([0,0]));f.stream.push(null);await pending;await tick();
  assert.equal(f.stream.destroyed,true);assert.equal(f.writes(),1);assert.equal(f.rpc.closedReason?.code,'INVALID_FRAME');
});
