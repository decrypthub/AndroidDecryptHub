import {runtimeFixtures,fixtureReplies,seedRuntimeCaptures} from './current_runtime_fixture.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,existsSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {HookPlans,FAMILY_KEYS,validatePlan,legacyPlan} from '../src/hook_plans.ts';
import {MCP_MAP} from '../src/mcp.ts';
import {getOperations,targetResource} from '../src/operation_host.ts';
import {Operations} from '../src/operations.ts';
import {describeTool} from '../src/operation_registry.ts';
import {sessions} from "../src/session_store.ts";
import {captureTimers} from "../src/capture_store.ts";
import {settings} from "../src/host_settings.ts";
import {startCaptureLoop} from "../src/capture_service.ts";

const lookup=(name:string)=>MCP_MAP.get(name),ai={role:'ai' as const,id:'fixture',source:'test'};
const plan=()=>({schemaVersion:1 as const,id:'fixture',title:'Fixture Hook',package:'com.fixture.app',families:Object.fromEntries(FAMILY_KEYS.map(k=>[k,k==='digest'])),steps:[{id:'native',tool:'native_hook',arguments:{action:'hook',mode:'got',module:'libfixture.so',symbol:'read'}}]});
let fixtureSequence=0;
test.after(()=>getOperations().close());
function fixture(){const sid='p5-'+(++fixtureSequence);
  const root=mkdtempSync(join(tmpdir(),'adh-p5-plans-')),plans=new HookPlans(join(root,'plans')),engine=getOperations();
  const calls:any[]=[],hooks:any[]=[];let policy='d=0,h=0,s=0,a=0,t=0,e=0,y=0',stopAfterFirst=false,loseNative=false;
  sessions.set(sid,{sessionId:sid,deviceBinding:{serial:sid},online:true,package:'com.fixture.app',process:'com.fixture.app',pid:71,uid:10001,starttimeTicks:'55',policy,caps:{ops:['native_hook','capture_start','capture_policy']}} as any);
  runtimeFixtures.set(sid,{destroyed:false,execute(msg:any){calls.push(msg);
    queueMicrotask(()=>{let reply:any={ok:true};if(msg.op==='capture_policy'){if(msg.action!=='status')policy=msg.families;reply.policy=policy;}
      else if(msg.op==='native_hook'){if(msg.action==='hook'){reply.hookId=hooks.length+1;hooks.push({id:reply.hookId,module:msg.module,symbol:msg.symbol});if(stopAfterFirst){const c=engine.snapshot(targetResource(sid));engine.control('takeover',targetResource(sid),{role:'operator',id:'human',source:'test'},{expectedRevision:c.revision,controlEpoch:c.epoch,hostEpoch:c.hostEpoch});}}
        else if(msg.action==='status')reply.status={hooks};else hooks.splice(hooks.findIndex(h=>h.id===msg.hookId),1);}
      else if(msg.op==='capture_start')reply={ok:true,digest:1};else if(msg.op==='capture_drain')reply={ok:true,count:0,captures:[],jcaptures:[],complete:true};
      if(msg.op==='native_hook'&&msg.action==='hook'&&loseNative)fixtureReplies.get(msg.id)?.reject(Object.assign(new Error('synthetic response lost'),{code:'COMMAND_TIMEOUT',uncertain:true}));else fixtureReplies.get(msg.id)?.resolve(reply);});return true;}} as any);
  function execute(action:string,fn:()=>Promise<any>){const c=engine.snapshot(targetResource(sid));return engine.execute(describeTool('hook_plans',{action,session:sid}),{},ai,{expectedRevision:c.revision,controlEpoch:c.epoch,hostEpoch:c.hostEpoch},fn);}
  return {sid,root,plans,engine,calls,hooks,execute,setPolicy:(p:string)=>{policy=p;},stop:()=>{stopAfterFirst=true;},lose:()=>{loseNative=true;},close(){for(const timer of captureTimers.values())clearInterval(timer);captureTimers.clear();runtimeFixtures.delete(sid);sessions.delete(sid);rmSync(root,{recursive:true,force:true});}};
}

test('immutable library CAS, schema and legacy import preserve evidence without automatic effects',()=>{
  const f=fixture();try{assert.equal(existsSync(join(f.root,'plans')),false);assert.equal(f.plans.list().revision,0);
    const first=f.plans.put(plan(),0,lookup);assert.equal(first.applied,false);assert.equal(first.revision,1);assert.equal(f.calls.length,0);
    assert.throws(()=>f.plans.put(plan(),0,lookup),(e:any)=>e.code==='STALE_PLAN_LIBRARY');
    const changed=plan();changed.title='Human edit';const next=f.plans.put(changed,1,lookup);assert.notEqual(next.digest,first.digest);assert.equal(f.plans.get(first.digest).plan.title,'Fixture Hook');
    for(const invalid of [{...plan(),autoApply:true},{...plan(),families:{digest:true}},{...plan(),steps:[{id:'bad',tool:'native_hook',arguments:{action:'hook',session:'other'}}]}])assert.throws(()=>validatePlan(invalid,lookup));
    const scope={packages:['com.fixture.app'],policy:{'com.fixture.app':{c:{d:false,h:true,future:7},unknown:{nested:true}}},future:'kept'};
    const migrated=legacyPlan(scope,{capture:{cryptoModule:'libfixture.so'},startup:{antiDebug:false},future:13},'com.fixture.app','migrated');assert.deepEqual(migrated.metadata.legacy.scope,scope);assert.equal(migrated.families.digest,false);assert.equal(migrated.families.hmac,true);
    writeFileSync(join(f.root,'plans','versions',first.digest+'.json'),'{}');assert.throws(()=>f.plans.get(first.digest),(e:any)=>e.code==='PLAN_LIBRARY_CORRUPT');
  }finally{f.close();}
});
test('live plans dispatch actual primitives, preserve receipts and undo only verified owned hooks',async()=>{
  const f=fixture();try{const saved=f.plans.put(plan(),0,lookup);assert.equal(f.plans.preflight(saved.digest,f.sid,lookup).ok,true);
    const op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));assert.equal(op.state,'succeeded',JSON.stringify(op.error));const run=f.plans.run(op.id);assert.equal(run.state,'applied');assert.equal(run.receipts[1].reply.hookId,1);
    assert.deepEqual(f.calls.map(x=>x.op),['capture_policy','capture_policy','native_hook']);const undo=await f.execute('undo',()=>f.plans.undo(op.id,lookup));assert.equal(undo.state,'succeeded');assert.equal(f.hooks.length,0);assert.equal(f.plans.run(op.id).state,'undone');
  }finally{f.close();}
});
test('old capability, changed generation, and human runtime changes fail before unsafe writes',async()=>{
  const f=fixture();try{const saved=f.plans.put(plan(),0,lookup);sessions.get(f.sid)!.caps!.ops=['native_hook'];assert.equal(f.plans.preflight(saved.digest,f.sid,lookup).ok,false);
    const bad=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));assert.equal(bad.state,'failed');assert.equal(f.calls.length,0);
    sessions.get(f.sid)!.caps!.ops!.push('capture_policy');const op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));f.setPolicy('d=0,h=1,s=0,a=0,t=0,e=0,y=0');
    const undo=await f.execute('undo',()=>f.plans.undo(op.id,lookup));assert.equal(undo.state,'failed');assert.equal(undo.error.code,'STALE_RUNTIME');assert.equal(f.hooks.length,1);
    sessions.get(f.sid)!.starttimeTicks='other';await assert.rejects(()=>f.plans.observe(op.id,lookup),(e:any)=>e.code==='PLAN_TARGET_MISMATCH');
  }finally{f.close();}
});
test('human takeover between plan steps fences the remaining program; hello draining never arms defaults',async()=>{
  const f=fixture();try{const p=plan();p.steps.push({...p.steps[0],id:'second'});const saved=f.plans.put(p,0,lookup);f.stop();
    const op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));assert.notEqual(op.state,'succeeded');assert.equal(f.calls.filter(x=>x.op==='native_hook').length,1);assert.equal(f.plans.run(op.id).state,'partial-or-failed');
    settings.capture.enabled=true;startCaptureLoop(f.sid);await new Promise(r=>setTimeout(r,300));assert.equal(f.calls.filter(x=>x.op==='capture_start').length,0);
  }finally{f.close();}
});
test('lost step acknowledgement is unknown, keeps prior effects and never replays the plan',async()=>{
  const f=fixture();try{const p=plan();p.steps.push({...p.steps[0],id:'later'});const saved=f.plans.put(p,0,lookup);f.lose();
    const op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));assert.equal(op.state,'unknown');assert.equal(f.plans.run(op.id).state,'unknown');assert.equal(f.hooks.length,1);assert.equal(f.calls.filter(x=>x.op==='native_hook').length,1);assert.ok(f.engine.snapshot(targetResource(f.sid)).uncertain);
    const count=f.calls.length;await assert.rejects(()=>f.plans.undo(op.id,lookup),(e:any)=>e.code==='UNSUPPORTED_UNDO');assert.equal(f.calls.length,count,'unknown effects cannot be declared undone');
  }finally{f.close();}
});
test('explicit capture module blanks cannot inherit broad legacy settings',async()=>{
  const f=fixture(),before=structuredClone(settings.capture);try{settings.capture.fileModule='legacy-file.so';settings.capture.sysModule='legacy-sys.so';settings.capture.cryptoModule='legacy-crypto.so';
    const p:any=plan();p.steps=[{id:'capture',tool:'capture_start',arguments:{cryptoModule:'libfixture.so',fileModule:'',sysModule:''}}];const saved=f.plans.put(p,0,lookup);const op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));assert.equal(op.state,'succeeded',JSON.stringify(op.error));const armed=f.calls.find(x=>x.op==='capture_start');assert.equal(armed.cryptoModule,'libfixture.so');assert.equal(armed.fileModule,'');assert.equal(armed.sysModule,'');
    const stopped=f.calls.filter(x=>x.op==='capture_stop').length;await assert.rejects(()=>f.plans.undo(op.id,lookup),(e:any)=>e.code==='UNSUPPORTED_UNDO');assert.equal(f.calls.filter(x=>x.op==='capture_stop').length,stopped);
  }finally{Object.assign(settings.capture,before);f.close();}
});

test('partial undo persists per-hook receipts and resumes only the unconfirmed remaining hooks',async()=>{
 const f=fixture();try{
  const p=plan();p.steps.push({...p.steps[0],id:'second'});const saved=f.plans.put(p,0,lookup),op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));assert.equal(op.state,'succeeded');
  let rejected=false;const removals:number[]=[];
  const flaky=(name:string)=>{const tool=lookup(name);if(!tool||name!=='native_hook')return tool;return{...tool,handler:async(args:any)=>{
   if(args.action==='unhook'){removals.push(args.hookId);if(args.hookId===1&&!rejected){rejected=true;return{ok:false,error:'definitive fixture rejection'};}}
   return tool.handler(args);
  }};};
  const first=await f.execute('undo',()=>f.plans.undo(op.id,flaky));assert.equal(first.state,'failed');const partial=f.plans.run(op.id);assert.equal(partial.state,'partial_undo');assert.equal(partial.undoReceipts[0].state,'acknowledged');assert.equal(partial.undoReceipts[1].state,'rejected');assert.deepEqual(f.hooks.map(h=>h.id),[1]);
  const second=await f.execute('undo',()=>f.plans.undo(op.id,flaky));assert.equal(second.state,'succeeded',JSON.stringify(second.error));assert.deepEqual(removals,[2,1,1]);assert.equal(f.plans.run(op.id).state,'undone');assert.equal(f.hooks.length,0);
 }finally{f.close();}
});

test('uncertain undo and crash-reserved removals become unknown and can never be replayed',async()=>{
 const f=fixture();try{
  const saved=f.plans.put(plan(),0,lookup),op=await f.execute('apply',()=>f.plans.apply(saved.digest,f.sid,lookup));let removes=0;
  const uncertain=(name:string)=>{const tool=lookup(name);return name==='native_hook'?{...tool,handler:async(args:any)=>{if(args.action==='unhook'){removes++;throw Object.assign(new Error('lost removal receipt'),{uncertain:true});}return tool.handler(args);}}:tool;};
  await f.execute('undo',()=>f.plans.undo(op.id,uncertain));assert.equal(f.plans.run(op.id).state,'unknown');assert.equal(f.plans.run(op.id).undoReceipts[0].state,'unknown');await assert.rejects(()=>f.plans.undo(op.id,uncertain),(e:any)=>e.code==='UNSUPPORTED_UNDO');assert.equal(removes,1);
  const run=f.plans.run(op.id);run.state='undoing';run.undoReceipts[0].state='dispatched';writeFileSync(join(f.root,'plans','runs',op.id+'.json'),JSON.stringify(run));await assert.rejects(()=>f.plans.undo(op.id,uncertain),(e:any)=>e.code==='UNSUPPORTED_UNDO');assert.equal(f.plans.run(op.id).state,'unknown');assert.equal(removes,1);
 }finally{f.close();}
});

test('#7 & #8: validateEarlyPlan gives field-level errors and late-loaded warnings; STALE_PLAN_LIBRARY reports currentRevision',async()=>{
 const {validateEarlyPlan,summarizeEarlyReceipt}=await import('../src/hook_plans.ts');
 const f=fixture();try{
  const saved=f.plans.put(plan(),0,lookup);assert.equal(saved.revision,1);
  assert.throws(()=>f.plans.put(plan(),0,lookup),(e:any)=>e.code==='STALE_PLAN_LIBRARY'&&e.currentRevision===1&&/current revision 1/.test(e.message));
  const base=():any=>({...plan(),steps:[{id:'cap',tool:'capture_start',arguments:{cryptoModule:'libssl.so',fileModule:'',sysModule:''}}]});
  const emptyCrypto=base();emptyCrypto.steps[0].arguments.cryptoModule='';
  assert.throws(()=>validateEarlyPlan(emptyCrypto),(e:any)=>e.code==='UNSUPPORTED_EARLY_PLAN'&&/cryptoModule must be non-empty/.test(e.message));
  const longSys=base();longSys.steps[0].arguments.sysModule='liba.so,libb.so,libc.so,libd.so,libe.so,libf.so,libg.so,libh.so,libi.so';
  assert.throws(()=>validateEarlyPlan(longSys),(e:any)=>e.code==='UNSUPPORTED_EARLY_PLAN'&&/63-character/.test(e.message));
  const inlineStep=base();inlineStep.steps=[{id:'n',tool:'native_hook',arguments:{action:'hook',mode:'inline',module:'libc.so',symbol:'open'}}];
  assert.throws(()=>validateEarlyPlan(inlineStep),(e:any)=>e.code==='UNSUPPORTED_EARLY_PLAN'&&/mode="got"/.test(e.message));
  const appLib=base();appLib.steps[0].arguments.sysModule='libDexHelper.so';
  const checked=validateEarlyPlan(appLib);
  assert.ok(checked.warnings.some(w=>w.includes('libDexHelper.so')));
  assert.ok(checked.warnings.some(w=>w.includes('fresh-process GOT')));
  const receipt=summarizeEarlyReceipt({state:'partial-or-failed',deploymentId:'d1',digest:'h1',attempted:2,confirmed:0,steps:[{step:0,installed:0},{step:1,installed:0}]});
  assert.deepEqual({state:receipt?.state,attempted:receipt?.attempted,confirmed:receipt?.confirmed,installed:receipt?.installed},{state:'partial-or-failed',attempted:2,confirmed:0,installed:0});
 }finally{f.close();}
});
