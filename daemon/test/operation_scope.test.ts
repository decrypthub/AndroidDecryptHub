import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';import {join} from 'node:path';import {tmpdir} from 'node:os';
import {Operations} from '../src/operations.ts';import {checkpoint,trackedEffect} from '../src/execution_context.ts';
import {applicationResource,deviceOperationResource,resourcesConflict} from '../src/operation_scope.ts';
import {describeTool} from '../src/operation_registry.ts';
const A='00000000-0000-4000-8000-000000000001',B='00000000-0000-4000-8000-000000000002';
const ai={role:'ai' as const,id:'scope-ai',source:'fixture'},human={role:'operator' as const,id:'scope-human',source:'fixture'};
const scopes={a:{deviceId:A,package:'com.adh.a'},sibling:{deviceId:A,package:'com.adh.a'},otherApp:{deviceId:A,package:'com.adh.b'},otherDevice:{deviceId:B,package:'com.adh.a'}};
function fixture(){const root=mkdtempSync(join(tmpdir(),'adh-resource-scope-')),engine=new Operations(root,s=>'target:'+s,s=>scopes[s as keyof typeof scopes]);
 for(const session of Object.keys(scopes))engine.resource({name:'fixture',mode:'read',session});
 const meta=(r:string)=>{const s=engine.snapshot(r);return{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch};};
 const write=(session:string,fn=async()=>({ok:true}))=>engine.execute({name:'scope-write',mode:'write',session},{session},ai,meta('target:'+session),fn);
 return{root,engine,meta,write,close(){engine.close();rmSync(root,{recursive:true,force:true});}};
}
test('APP hold is exact device+package, including sibling processes; no cross-device/app starvation',async()=>{
 const f=fixture();try{f.engine.control('takeover','target:a',human,f.meta('target:a'));
  for(const session of ['otherApp','otherDevice'])assert.equal((await f.write(session)).state,'succeeded');
  await assert.rejects(()=>f.write('sibling'),e=>(e as any).code==='CONTROL_HELD');
  const app=applicationResource(A,'com.adh.b');assert.equal((await f.engine.execute({name:'device-app',mode:'write',deviceId:A,package:'com.adh.b'},{},ai,f.meta(app),async()=>1)).state,'succeeded');
  await assert.rejects(()=>f.engine.execute({name:'device-wide',mode:'write',deviceId:A},{},ai,f.meta('device:'+A),async()=>1),e=>(e as any).code==='CONTROL_HELD');
 }finally{f.close();}
});
test('device-wide hold stays within that device, host-wide hold remains global',async()=>{
 const f=fixture();try{f.engine.control('takeover','device:'+A,human,f.meta('device:'+A));
  await assert.rejects(()=>f.write('a'),e=>(e as any).code==='CONTROL_HELD');await assert.rejects(()=>f.write('otherApp'),e=>(e as any).code==='CONTROL_HELD');assert.equal((await f.write('otherDevice')).state,'succeeded');
  f.engine.control('takeover','host',human,f.meta('host'));await assert.rejects(()=>f.write('otherDevice'),e=>(e as any).code==='CONTROL_HELD');
 }finally{f.close();}
});
test('Host-wide connection recovery stays explicit/versioned; callers cannot label a business write as recovery',async()=>{
 const f=fixture();try{f.engine.control('takeover','target:a',human,f.meta('target:a'));
  const spec={name:'devices-connect',mode:'write' as const,global:true,connectionOnly:true};
  await assert.rejects(()=>f.engine.execute(spec,{},ai,f.meta('host'),async()=>1),e=>(e as any).code==='CONTROL_HELD');
  const connected=await f.engine.execute(spec,{},human,f.meta('host'),async()=>{checkpoint();return {connected:true};});assert.equal(connected.state,'succeeded');
  assert.equal(describeTool('devices',{action:'call',deviceId:A,method:'process.control',params:{package:'com.adh.a'},connectionOnly:true}).connectionOnly,false);f.engine.control('release','host',human,f.meta('host'));assert.equal(f.engine.snapshot('target:a').paused,true);
  await assert.rejects(()=>f.engine.execute({...spec,connectionOnly:false},{},ai,f.meta('host'),async()=>1),e=>(e as any).code==='CONTROL_HELD');
 }finally{f.close();}
});
test('unknown isolates only the conflicting device+APP; never cleared or replayed by other successes',async()=>{
 const f=fixture();try{let effects=0;const spec={name:'unknown-A',mode:'write' as const,session:'a'},args={fixture:'lost-ACK'},meta={...f.meta('target:a'),idempotencyKey:'unknown-original'};
  const run=()=>f.engine.execute(spec,args,ai,meta,async()=>trackedEffect(async()=>{effects++;throw Error('ACK lost');}));
  const first=await run();assert.equal(first.state,'unknown');const retained=JSON.stringify(f.engine.getOperation(first.id));
  assert.equal((await run()).id,first.id);assert.equal(effects,1);
  assert.equal((await f.write('otherApp')).state,'succeeded');assert.equal((await f.write('otherDevice')).state,'succeeded');
  const blocked=await f.write('sibling');assert.equal(blocked.state,'failed');assert.equal(blocked.error?.code,'UNKNOWN_EXECUTION');assert.equal(JSON.stringify(f.engine.getOperation(first.id)),retained);assert.equal(effects,1);
 }finally{f.close();}
});
test('control handoff and release fence already-running child work and its old renewal metadata',async()=>{
 const f=fixture();let release!:()=>void,entered!:()=>void;const barrier=new Promise<void>(r=>release=r),started=new Promise<void>(r=>entered=r);let effect=0;
 try{const observed=f.engine.snapshot('target:a');const pending=f.write('a',async()=>{entered();await barrier;checkpoint('a');effect++;return {ok:true};});await started;
  f.engine.control('takeover','device:'+A,human,f.meta('device:'+A));f.engine.control('release','device:'+A,human,f.meta('device:'+A));
  assert.throws(()=>f.engine.validateLeaseMaintenance('target:a',{hostEpoch:observed.hostEpoch,controlEpoch:observed.epoch,role:'ai'}),e=>(e as any).code==='STALE_CONTROL');
  release();const op=await pending;assert.notEqual(op.state,'succeeded');assert.equal(effect,0);assert.equal((await f.write('otherDevice')).state,'succeeded');
 }finally{release();f.close();}
});
test('same-APP writer waits behind actual in-flight owner; other APP/device progresses',async()=>{
 const f=fixture();let release!:()=>void,entered!:()=>void;const gate=new Promise<void>(r=>release=r),started=new Promise<void>(r=>entered=r);let sibling=0;
 try{const active=f.write('a',async()=>{entered();await gate;return {ok:true};});await started;const queued=f.write('sibling',async()=>{sibling++;return {ok:true};});
  assert.equal((await f.write('otherApp')).state,'succeeded');assert.equal((await f.write('otherDevice')).state,'succeeded');assert.equal(sibling,0);release();assert.equal((await active).state,'succeeded');assert.equal((await queued).state,'succeeded');assert.equal(sibling,1);
 }finally{release();f.close();}
});
test('immutable attribution persists, cannot be rebound; unattributed history is not a global lock',async()=>{
 const f=fixture();try{f.engine.control('pause','target:unattributed-history',human,f.meta('target:unattributed-history'));assert.equal((await f.write('otherDevice')).state,'succeeded');
  assert.throws(()=>f.engine.bindResource('target:a',scopes.otherDevice),e=>(e as any).code==='RESOURCE_SCOPE_CHANGED');
  const other=new Operations(f.root);try{assert.deepEqual(other.snapshot('target:a').scope,scopes.a);}finally{other.close();}
 }finally{f.close();}
});
test('raw Device calls and configuration drafts classify by fixed capability target, not arbitrary hints',()=>{
 assert.equal(deviceOperationResource(A,'process.control',{package:'com.adh.a'}),applicationResource(A,'com.adh.a'));
 assert.equal(deviceOperationResource(A,'scope.replace',{package:'com.adh.a'}),'device:'+A);
 const s=describeTool('devices',{action:'call',deviceId:A,method:'agent.request.write',params:{target:{package:'com.adh.a'}}});assert.equal(s.package,'com.adh.a');
 assert.equal(describeTool('capture_controls',{action:'save',deviceId:A,package:'com.adh.a'}).package,'com.adh.a');
 assert.equal(resourcesConflict({},applicationResource(A,'com.adh.a'),applicationResource(B,'com.adh.a')),false);
 assert.equal(resourcesConflict({},'device:'+A,applicationResource(A,'com.adh.a')),true);
});


test('connection lifecycle remains available under paused/unknown targets and never clears their controls',async()=>{
 const f=fixture();try{
  const lost=await f.write('a',()=>trackedEffect(async()=>{throw Error('ACK lost');}));assert.equal(lost.state,'unknown');
  f.engine.control('takeover','host',human,f.meta('host'));
  const before=f.engine.snapshot('host'),unknown=f.engine.getOperation(lost.id);
  for(const action of ['connect','disconnect']){
   const args={action,transport:'lan',address:'127.0.0.1',port:8762};const spec=describeTool('devices',args);
   assert.equal(spec.mode,'analysis');assert.equal(spec.connectionOnly,true);
   assert.equal((await f.engine.execute(spec,args,ai,{},async()=>{checkpoint();return {connected:true};})).state,'succeeded');
  }
  assert.deepEqual(f.engine.snapshot('host'),before);assert.equal(f.engine.getOperation(lost.id).state,unknown.state);
  await assert.rejects(()=>f.write('otherDevice'),e=>(e as any).code==='CONTROL_HELD');
 }finally{f.close();}
});

test('persisted legacy local:* wildcard operator holds can be inspected and released while new local:* keys stay rejected, and host snapshot/errors separate holders vs uncertain',async()=>{
 const f=fixture();try{
  const legacyKey=`local:config:${A}:*`;
  f.engine.store.update(data=>{data.controls[legacyKey]={owner:'operator',epoch:1,revision:1,paused:true};});
  assert.throws(()=>f.engine.snapshot('local:config:nonexistent:*'),e=>(e as any).code==='INVALID_RESOURCE');
  const hostSnap=f.engine.snapshot('host');
  assert.ok(hostSnap.holders.some(h=>h.resource===legacyKey&&h.owner==='operator'&&h.paused===true));
  assert.deepEqual(hostSnap.uncertainResources,[]);
  const snap=f.engine.snapshot(legacyKey);assert.equal(snap.owner,'operator');assert.equal(snap.paused,true);
  assert.throws(()=>f.engine.control('takeover',legacyKey,human,{expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch}),e=>(e as any).code==='INVALID_RESOURCE');
  await assert.rejects(()=>f.engine.execute({name:'host-write',mode:'write',global:true},{},ai,f.meta('host'),async()=>1),e=>(e as any).code==='CONTROL_HELD'&&String((e as any).message).includes(legacyKey));
  f.engine.control('release',legacyKey,human,{expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch});
  const after=f.engine.snapshot(legacyKey);assert.equal(after.owner,'ai');assert.equal(after.paused,false);
  assert.equal((await f.engine.execute({name:'host-write',mode:'write',global:true},{},ai,f.meta('host'),async()=>({ok:true}))).state,'succeeded');
  // Verify uncertainResources is reported separately from holders on host snapshot and UNKNOWN_EXECUTION error
  const lost=await f.write('a',()=>trackedEffect(async()=>{throw Error('ACK lost');}));assert.equal(lost.state,'unknown');
  const hostAfterLost=f.engine.snapshot('host');
  assert.deepEqual(hostAfterLost.holders,[]);
  assert.ok(hostAfterLost.uncertainResources.some(u=>u.resource==='target:a'&&u.operationId===lost.id));
  const blockedHost=await f.engine.execute({name:'host-write-2',mode:'write',global:true},{},ai,f.meta('host'),async()=>({ok:true}));
  assert.equal(blockedHost.state,'failed');assert.equal(blockedHost.error?.code,'UNKNOWN_EXECUTION');assert.match(String(blockedHost.error?.message),/target:a/);
 }finally{f.close();}
});
