import {executionContext,checkpoint,OperationError} from '../src/execution_context.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {CaptureHistory} from '../src/capture_history.ts';
import {RuntimeEventStore,validateRuntimeEventPage,RUNTIME_EVENT_PAGE_MAX,type RuntimeEventPage} from '../src/runtime_event_store.ts';
import {RuntimeEventReceiver} from '../src/runtime_event_receiver.ts';
import {DeviceError} from '../src/device_protocol.ts';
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

test('real SQLITE_FULL preserves the original storage error after SQLite auto-rolls back, without publishing or advancing a cursor',async()=>{
  const f=fixture();let published=0;const value=page();value.records[0].payload.hex='61'.repeat(12000);
  const receiver=new RuntimeEventReceiver({target,store:f.store,read:async()=>({target,response:value}),project,publish:rows=>{published+=rows.length;}});
  try{
    const pages=Number(f.history.db.prepare('PRAGMA page_count').get()!.page_count);f.history.db.exec('PRAGMA max_page_count='+pages);
    await assert.rejects(()=>receiver.poll(),(e:any)=>e.code==='ERR_SQLITE_ERROR'&&e.errcode===13&&/full/i.test(e.message));
    assert.equal(f.history.db.isTransaction,false);assert.equal(f.store.cursor(target),'0');assert.equal(f.history.highWater,0);assert.equal(published,0);assert.equal(receiver.health.state,'failed');
    f.history.db.exec('PRAGMA max_page_count=100000');await receiver.poll();assert.equal(f.store.cursor(target),'2');assert.equal(published,2);
  }finally{receiver.close();f.close();}
});

test('direct history appends also retain SQLITE_FULL rather than replacing it with a spurious rollback error',()=>{
  const f=fixture();try{
    const pages=Number(f.history.db.prepare('PRAGMA page_count').get()!.page_count);f.history.db.exec('PRAGMA max_page_count='+pages);
    assert.throws(()=>f.history.append([{id:1,package:target.package,category:'crypto',ts:1,hex:'61'.repeat(12000)}]),(e:any)=>e.code==='ERR_SQLITE_ERROR'&&e.errcode===13);
    assert.equal(f.history.db.isTransaction,false);assert.equal(f.history.highWater,0);assert.equal(f.history.find(1),null);
    f.history.db.exec('PRAGMA max_page_count=100000');f.history.append([{id:1,package:target.package,category:'crypto',ts:1}]);assert.equal(f.history.highWater,1);
  }finally{f.close();}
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

test('two independent consumers do not POP one another, and persisted gap health survives receiver/Host reconstruction',async()=>{
  const a=fixture(),b=fixture();const g=page();g.records.shift();g.oldestSeq='2';g.gaps=[{fromSeq:'1',toSeq:'1',reason:'not-retained'}];
  try{
    const cursors:string[][]=[[],[]];const receivers=[a,b].map((f,n)=>new RuntimeEventReceiver({target,store:f.store,read:async after=>{cursors[n].push(after);return{target,response:g};},project,publish:()=>{}}));
    await Promise.all(receivers.map(r=>r.poll()));assert.deepEqual(cursors,[['0'],['0']]);assert.equal(a.store.cursor(target),'2');assert.equal(b.store.cursor(target),'2');assert.equal(a.history.highWater,1);assert.equal(b.history.highWater,1);
    for(const receiver of receivers){assert.equal(receiver.health.gaps,1);receiver.close();}
    const reopened=new RuntimeEventStore(a.history),receiver=new RuntimeEventReceiver({target,store:reopened,read:async()=>{throw Error('should not read while observing persisted health');},project,publish:()=>{}});
    assert.equal(receiver.health.cursor,'2');assert.equal(receiver.health.gaps,1);assert.equal(reopened.commit(target,g,project).inserted,0);assert.equal(reopened.gapCount(target),1);receiver.close();
  }finally{a.close();b.close();}
});

test('oversized/backpressured pages and disk failure do not advance a receiver cursor or publish uncommitted data',async()=>{
  const f=fixture();let publish=0,oversized=true;
  const receiver=new RuntimeEventReceiver({target,store:f.store,read:async()=>{const value=page();if(oversized)value.records[0].payload.large='x'.repeat(RUNTIME_EVENT_PAGE_MAX);return{target,response:value};},project,publish:()=>{publish++;}});
  try{
    await assert.rejects(()=>receiver.poll(),(e:any)=>e.code==='BULK_QUEUE_LIMIT');assert.equal(receiver.health.state,'backpressure');assert.equal(receiver.health.queuedBytes,0);assert.equal(f.store.cursor(target),'0');assert.equal(publish,0);
    oversized=false;f.history.db.exec("CREATE TEMP TRIGGER fail_runtime_projection BEFORE INSERT ON runtime_events BEGIN SELECT RAISE(ABORT,'injected disk failure'); END");
    await assert.rejects(()=>receiver.poll(),/injected disk failure/);assert.equal(f.store.cursor(target),'0');assert.equal(f.history.highWater,0);assert.equal(publish,0);
    f.history.db.exec('DROP TRIGGER fail_runtime_projection');await receiver.poll();assert.equal(receiver.health.cursor,'2');assert.equal(publish,1);assert.equal(receiver.health.state,'committed');
  }finally{receiver.close();f.close();}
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

test('receiver pause quiesces the current page and preserves unread journal records until resume',async()=>{
 const f=fixture();let reads=0,release:()=>void=()=>{};
 const gate=new Promise<void>(resolve=>{release=resolve;});
 const receiver=new RuntimeEventReceiver({target,store:f.store,project,publish:()=>{},read:async afterSeq=>{
  reads++;if(reads===1)await gate;return {target,response:page(afterSeq,(BigInt(afterSeq)+2n).toString())};
 }});
 try{
  const pending=receiver.poll();receiver.pause();
  assert.equal(receiver.poll(),pending,'pause must still let the control path await the existing page');
  release();await pending;assert.equal(f.store.cursor(target),'2');assert.equal(reads,1);
  assert.equal(await receiver.poll(),null);assert.equal(reads,1);assert.equal(f.store.cursor(target),'2');
  receiver.resume();await receiver.poll();assert.equal(reads,2);assert.equal(f.store.cursor(target),'4');
 }finally{receiver.close();f.close();}
});


test('background journal reads outlive a completed operation while foreground polls retain its deadline fence',async()=>{
 const f=fixture();let ended=false,backgroundReads=0;
 const context={operationId:'completed-discovery',checkpoint(){if(ended)throw new OperationError('DEADLINE_EXCEEDED','settled discovery');},dispatched(){throw Error('no control effect allowed');},acknowledged(){throw Error('no control acknowledgement allowed');}};
 const receiver=new RuntimeEventReceiver({target,store:f.store,read:async after=>{checkpoint();assert.equal(executionContext.getStore(),undefined);backgroundReads++;return{target,response:page(after,(BigInt(after)+2n).toString())};},project,publish(){}});
 try{
  executionContext.run(context,()=>receiver.start());ended=true;
  for(let i=0;i<200&&!backgroundReads;i++)await new Promise(r=>setTimeout(r,10));
  receiver.close();assert.ok(backgroundReads>0,'background receiver inherited a completed request context');assert.ok(BigInt(f.store.cursor(target))>=2n);
  const foreground=new RuntimeEventReceiver({target,store:f.store,read:async after=>{checkpoint();return{target,response:page(after,(BigInt(after)+2n).toString())};},project,publish(){}});
  await assert.rejects(executionContext.run(context,()=>foreground.poll()),(e:any)=>e.code==='DEADLINE_EXCEEDED');foreground.close();
 }finally{receiver.close();f.close();}
});

test('a valid full native bulk page larger than 64 KiB advances its durable cursor',async()=>{
 const f=fixture(),value=page();value.records[0].payload.hex='ab'.repeat(44000);
 assert.ok(Buffer.byteLength(JSON.stringify(value))>65536);assert.ok(Buffer.byteLength(JSON.stringify(value))<98304);
 const receiver=new RuntimeEventReceiver({target,store:f.store,project,publish(){},read:async()=>({target,response:value})});
 try{await receiver.poll();assert.equal(f.store.cursor(target),'2');assert.equal(receiver.health.state,'committed');}finally{receiver.close();f.close();}
});

test('page.more drains a bounded multi-page burst before yielding instead of sleeping per page',async()=>{
 const f=fixture();let reads=0,atYield=0;let yielded:()=>void=()=>{};const gate=new Promise<void>(r=>yielded=r);
 const receiver=new RuntimeEventReceiver({target,store:f.store,project,publish(){},read:async after=>{
  reads++;if(reads===1)setImmediate(()=>{atYield=reads;yielded();});
  const value=page(after,(BigInt(after)+2n).toString());value.more=true;value.headSeq='100000';return{target,response:value};
 }});
 try{receiver.start();await gate;assert.ok(atYield>=2&&atYield<=8,'burst must drain more than one page and yield after at most eight');assert.ok(BigInt(f.store.cursor(target))>=4n);}finally{receiver.close();f.close();}
});

test('TARGET_CHANGED closes the receiver once, with no zombie polling or cursor advance',async()=>{
 const f=fixture();let reads=0,closed=0;const receiver=new RuntimeEventReceiver({target,store:f.store,project,publish(){},onClose(){closed++;},read:async()=>{reads++;throw new DeviceError('TARGET_CHANGED','gone generation');}});
 try{await assert.rejects(receiver.poll(),(e:any)=>e.code==='TARGET_CHANGED');assert.equal(receiver.health.state,'closed');receiver.start();await assert.rejects(receiver.poll(),(e:any)=>e.code==='RECEIVER_CLOSED');assert.equal(reads,1);assert.equal(closed,1);assert.equal(f.store.cursor(target),'0');}finally{receiver.close();f.close();}
});

test('TARGET_NOT_FOUND closes the receiver once, with no zombie polling or cursor advance',async()=>{
 const f=fixture();let reads=0,closed=0;const receiver=new RuntimeEventReceiver({target,store:f.store,project,publish(){},onClose(){closed++;},read:async()=>{reads++;throw new DeviceError('TARGET_NOT_FOUND','Agent process exited before dispatch');}});
 try{await assert.rejects(receiver.poll(),(e:any)=>e.code==='TARGET_NOT_FOUND');assert.equal(receiver.health.state,'closed');receiver.start();await assert.rejects(receiver.poll(),(e:any)=>e.code==='RECEIVER_CLOSED');assert.equal(reads,1);assert.equal(closed,1);assert.equal(f.store.cursor(target),'0');}finally{receiver.close();f.close();}
});
