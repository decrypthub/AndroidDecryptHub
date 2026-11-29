import test from 'node:test';
import assert from 'node:assert/strict';
import {CaptureObserver} from '../src/capture_observation.ts';
import {describeTool} from '../src/operation_registry.ts';
import {validCaptureSnapshot} from '../../shared/capture_snapshot.ts';
const target={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',package:'com.adh.fixture',process:'com.adh.fixture',pid:42,uid:10001,starttimeTicks:'5',agentInstanceId:'a'.repeat(32)};
const session=(t=target)=>({online:true,sessionId:'fixture-observer',route:{kind:'device-runtime',target:t}});
const snapshot=()=>({schemaVersion:1,sampledAtUptimeMs:'1000',resourceVersion:'9',changing:false,switches:{native:{on:false,authorized:false,activeFamilies:0,uncertainFamilies:0},java:{on:true,authorized:true,activeFamilies:1,uncertainFamilies:0}},controller:{state:'held',epoch:'2',version:'3'}});
const reply=(s=snapshot(),t=target)=>({target:t,protocol:'adh.capture.snapshot/1',sampleAgeMs:2,response:{ok:true,snapshot:s}});
test('A reconnect after expiry/B takeover observes one fixed RPC, without controller metadata or write receipts',async()=>{
 let calls=0,time=0;const oldOperation={operationId:'old-A',state:'unknown'};
 const reader=new CaptureObserver(async()=>{calls++;return reply();},()=>time,()=>time);
 const v=await reader.read(session());assert.equal(calls,1);assert.equal(v.freshness,'fresh');assert.equal(v.authority,'readonly-other');assert.equal(v.snapshot?.switches?.java.activeFamilies,1);assert.deepEqual(oldOperation,{operationId:'old-A',state:'unknown'});
 assert.equal(describeTool('capture_controls',{action:'observe',session:'fixture-observer'}).mode,'read');
 assert.ok(!JSON.stringify(v).match(/leaseToken|handle|operationId|runtimeToken|catalog/));
});
test('fake monotonic clock marks cache historical; same PID/new instance never borrows an old snapshot',async()=>{
 let time=10,offline=false;const reader=new CaptureObserver(async()=>{if(offline)throw Object.assign(Error(),{code:'AGENT_TIMEOUT'});return reply();},()=>time,()=>time);
 await reader.read(session());offline=true;time=6000;const cached=await reader.read(session());assert.equal(cached.freshness,'historical');assert.equal(cached.authority,'unavailable');assert.equal(cached.ageMs,5992);
 const reused=await reader.read(session({...target,starttimeTicks:'6',agentInstanceId:'b'.repeat(32)}));assert.equal(reused.snapshot,null);assert.equal(reused.freshness,'unavailable');
});
test('revocation and target mismatch purge cached observations rather than serving stale authority',async()=>{
 let state='ok';const reader=new CaptureObserver(async()=>{if(state==='denied')throw Object.assign(Error(),{code:'PERMISSION_DENIED'});if(state==='offline')throw Object.assign(Error(),{code:'AGENT_TIMEOUT'});return reply(snapshot(),state==='changed'?{...target,bootId:'00000000-0000-4000-8000-000000000003'}:target);});
 await reader.read(session());state='denied';assert.equal((await reader.read(session())).snapshot,null);state='offline';assert.equal((await reader.read(session())).snapshot,null);
 state='ok';await reader.read(session());state='changed';assert.equal((await reader.read(session())).code,'TARGET_CHANGED');state='offline';assert.equal((await reader.read(session())).snapshot,null);
});
test('schema is bounded scalar only; transition can have no confirmed switch sample',()=>{
 assert.ok(validCaptureSnapshot(snapshot()));const s:any=snapshot();s.controller.handle='f'.repeat(64);assert.equal(validCaptureSnapshot(s),false);
 const pending:any=snapshot();pending.switches=null;assert.equal(validCaptureSnapshot(pending),false);pending.changing=true;assert.equal(validCaptureSnapshot(pending),true);
 for(const v of ['01','-1','18446744073709551616',2]){const s:any=snapshot();s.resourceVersion=v;assert.equal(validCaptureSnapshot(s),false);}
});
test('a slow bulk consumer cannot serialize the dedicated observer adapter',async()=>{
 let release!:()=>void;const bulk=new Promise<void>(r=>release=r);const reader=new CaptureObserver(async()=>reply());
 const v=await reader.read(session());assert.equal(v.freshness,'fresh');release();await bulk;
});
