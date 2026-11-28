import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {CaptureHistory} from '../src/capture_history.ts';
import {RuntimeEventStore,validateRuntimeEventPage,type RuntimeEventPage} from '../src/runtime_event_store.ts';
import {RuntimeEventReceiver} from '../src/runtime_event_receiver.ts';
import type {RuntimeAgentTarget} from '../src/device_protocol.ts';
const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:'a'.repeat(32),package:'com.adh.eventsfixture',process:'com.adh.eventsfixture',pid:1,uid:10001,starttimeTicks:'123'};
const page=(afterSeq='0',nextSeq='2'):RuntimeEventPage=>({ok:true,afterSeq,nextSeq,headSeq:nextSeq,oldestSeq:'1',records:[{seq:(BigInt(afterSeq)+1n).toString(),kind:'native',payload:{func:'open',hex:'41'}},{seq:nextSeq,kind:'java',payload:{op:'digest',in:'41'}}],gaps:[],more:false,dropped:{busy:'0',overwritten:'0'}});
const project=(event:{seq:string},nextId:()=>number)=>[{id:nextId(),sessionId:'fixture',package:target.package,category:'crypto',func:'fixture',runtimeSeq:event.seq,ts:1}];
function fixture(){const dir=fs.mkdtempSync(join(tmpdir(),'adh-runtime-events-')),file=join(dir,'capture-history.sqlite'),history=new CaptureHistory(file),store=new RuntimeEventStore(history);return{dir,file,history,store,close(){history.close();fs.rmSync(dir,{recursive:true,force:true});}};}
test('event rows, capture projections and committed cursor are atomic; duplicates never resurrect a cleared board',()=>{
  const f=fixture();try{
    const first=f.store.commit(target,page(),project);assert.equal(first.cursor,'2');assert.equal(first.inserted,2);assert.equal(f.history.page({serial:'',package:target.package,kind:'crypto'}).matched,2);
    assert.equal(f.store.commit(target,page(),project).inserted,0);assert.equal(f.history.highWater,2);
    f.history.clear('',target.package,'crypto');assert.equal(f.store.commit(target,page(),project).captures.length,0);assert.equal(f.history.page({serial:'',package:target.package,kind:'crypto'}).matched,0);
    const conflict=page();conflict.records[0].payload.hex='42';assert.throws(()=>f.store.commit(target,conflict,project),(e:any)=>e.code==='SOURCE_CONFLICT');assert.equal(f.store.cursor(target),'2');
    assert.throws(()=>f.store.commit(target,page('4','6'),project),(e:any)=>e.code==='CURSOR_MISMATCH');
  }finally{f.close();}
});
test('a failed disk transaction leaves no event, projection, high-water or cursor to acknowledge',()=>{
  const f=fixture();try{assert.throws(()=>f.store.commit(target,page(),project,()=>{throw Error('injected disk commit failure');}),/injected/);assert.equal(f.store.cursor(target),'0');assert.equal(f.history.highWater,0);assert.equal(f.history.find(1),null);assert.equal(f.store.commit(target,page(),project).inserted,2);}finally{f.close();}
});
test('uint64 strings, exact gaps and new Agent generations are independent, without JS number rounding',()=>{
  const f=fixture();try{
    const high='9007199254740994',p=page('0',high);p.records=[{seq:high,kind:'native',payload:{func:'read'}}];p.gaps=[{fromSeq:'1',toSeq:'9007199254740993',reason:'not-retained'}];p.oldestSeq=high;
    f.store.commit(target,p,project);assert.equal(f.store.cursor(target),high);
    const next=page(high,'9007199254740996');f.store.commit(target,next,project);assert.equal(f.store.cursor(target),'9007199254740996');
    assert.equal(f.store.cursor({...target,agentInstanceId:'b'.repeat(32)}),'0');assert.throws(()=>f.store.cursor({...target,pid:2}),(e:any)=>e.code==='SOURCE_CONFLICT');
    const missing=page();missing.records.splice(0,1);assert.throws(()=>validateRuntimeEventPage(missing,'0'),(e:any)=>e.code==='INVALID_EVENT_PAGE');
    const overlap=page();overlap.gaps=[{fromSeq:'1',toSeq:'1',reason:'not-retained'}];assert.throws(()=>validateRuntimeEventPage(overlap,'0'),(e:any)=>e.code==='INVALID_EVENT_PAGE');
  }finally{f.close();}
});
test('the receiver has one bounded page in flight and publishes only after a durable commit',async()=>{
  const f=fixture();let release:(value:any)=>void;const reads:string[]=[],published:number[]=[];
  const receiver=new RuntimeEventReceiver({target,store:f.store,read:after=>{reads.push(after);return new Promise(r=>release=r);},project,publish:rows=>{assert.equal(f.store.cursor(target),'2');published.push(...rows.map(r=>r.id));}});
  try{const a=receiver.poll(),b=receiver.poll();assert.equal(a,b);assert.deepEqual(reads,['0']);release!({target,response:page()});await a;assert.deepEqual(published,[1,2]);assert.equal(receiver.health.queuedBytes,0);assert.equal(receiver.health.cursor,'2');}finally{receiver.close();f.close();}
});
test('a process killed before COMMIT resumes zero, and one killed after COMMIT resumes deduplicated history',()=>{
  const dir=fs.mkdtempSync(join(tmpdir(),'adh-runtime-crash-'));try{
    for(const phase of ['before','after']){
      const file=join(dir,phase+'.sqlite'),historyModule=new URL('../src/capture_history.ts',import.meta.url).href,storeModule=new URL('../src/runtime_event_store.ts',import.meta.url).href;
      const code=`const {CaptureHistory}=await import(${JSON.stringify(historyModule)}),{RuntimeEventStore}=await import(${JSON.stringify(storeModule)});const h=new CaptureHistory(${JSON.stringify(file)}),s=new RuntimeEventStore(h);s.commit(${JSON.stringify(target)},${JSON.stringify(page())},(e,next)=>[{id:next(),package:${JSON.stringify(target.package)},category:'crypto',ts:1}],${phase==='before'?'()=>process.exit(23)':'undefined'});process.exit(24);`;
      const child=spawnSync(process.execPath,['--input-type=module','-e',code],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(child.status,phase==='before'?23:24,child.stderr);
      const history=new CaptureHistory(file),store=new RuntimeEventStore(history);try{assert.equal(store.cursor(target),phase==='before'?'0':'2');assert.equal(history.highWater,phase==='before'?0:2);assert.equal(store.commit(target,page(),project).inserted,phase==='before'?2:0);}finally{history.close();}
    }
  }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
