import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {CaptureHistory} from '../src/capture_history.ts';
import {appendCaptureLines,loadCapturesFromDisk,markCaptureDeleted,trimPackageCapturesFile,retainCaptureFiles,readPackageCapturesJsonl} from '../src/capture_persist.ts';
const pkg='com.adh.storagefixture';
const record=(id:number,serial='A')=>({id,package:pkg,deviceBinding:{serial},sessionId:'storage-fixture',source:'native',category:'crypto',func:'EVP_DigestUpdate',algo:'SHA-256',op:'digest',hex:'616263',preview:'中文🙂',inl:3,tid:1,tsNs:id,ts:id});
function fixture(){const dir=fs.mkdtempSync(join(tmpdir(),'adh-storage-recovery-'));return{dir,close(){fs.rmSync(dir,{recursive:true,force:true});}};}
const sha=(file:string)=>createHash('sha256').update(fs.readFileSync(file)).digest('hex');

test('production state recovery resumes 5000 events from a 981 MiB log without whole-file reads or disk rewrites',()=>{
  const f=fixture();try{
    const file=join(f.dir,'events.jsonl'),tail=Buffer.from('\n'+Array.from({length:5000},(_,i)=>JSON.stringify({seq:i+1,ts:i,type:'fixture',data:{text:'中文🙂'}})).join('\n')+'\n');
    const fd=fs.openSync(file,'w');try{fs.writeSync(fd,tail,0,tail.length,981*1024*1024);}finally{fs.closeSync(fd);}
    const before=fs.statSync(file),source=new URL('../src/state.ts',import.meta.url).href;
    const code=`import fs from 'node:fs';import{syncBuiltinESMExports}from'node:module';const read=fs.readFileSync;fs.readFileSync=function(p,...args){if(String(p)===${JSON.stringify(file)})throw Error('forbidden whole-file event read');return read.call(this,p,...args)};syncBuiltinESMExports();const recovery=await import(${JSON.stringify(source)});const state=await import(new URL("event_store.ts",${JSON.stringify(source)}));const captures=await import(new URL("capture_store.ts",${JSON.stringify(source)}));recovery.restoreHostState();console.log(JSON.stringify({events:state.events.length,first:state.events[0]?.seq,last:state.events.at(-1)?.seq,evSeq:state.evSeq}));captures.captureHistory.close();`;
    const child=spawnSync(process.execPath,['--input-type=module','-e',code],{env:{...process.env,ADH_DATA_DIR:f.dir,ADH_CAPTURES_DIR:join(f.dir,'captures'),ADH_SKIP_ARTIFACT_LOAD:'1'},encoding:'utf8',windowsHide:true,timeout:20000});
    assert.equal(child.status,0,child.stderr);const result=JSON.parse(child.stdout.trim().split('\n').at(-1)!);
    assert.deepEqual(result,{events:5000,first:1,last:5000,evSeq:5000});
    assert.equal(fs.statSync(file).size,before.size);assert.equal(fs.statSync(file).mtimeMs,before.mtimeMs);
  }finally{f.close();}
});
test('streamed capture recovery preserves per-device retention, tombstones and source bytes',()=>{
  const f=fixture();try{
    const rows=Array.from({length:20000},(_,i)=>record(i+1,i%2?'B':'A'));
    appendCaptureLines(f.dir,pkg,rows as any[]);markCaptureDeleted(f.dir,pkg,20000);
    const file=join(f.dir,'packages',pkg,'captures.jsonl'),before=sha(file);
    const loaded=loadCapturesFromDisk(f.dir,2);assert.deepEqual(loaded.map(c=>c.id),[19997,19998,19999]);
    assert.equal(sha(file),before);trimPackageCapturesFile(f.dir,pkg,2);
    assert.deepEqual(fs.readFileSync(file,'utf8').trim().split('\n').map(l=>JSON.parse(l).id),[19997,19998,19999,20000]);
  }finally{f.close();}
});
test('maintenance refuses invalid UTF-8 without deleting or replacing unknown source bytes',()=>{
  const f=fixture();try{
    appendCaptureLines(f.dir,pkg,[record(1),record(2)] as any[]);const file=join(f.dir,'packages',pkg,'captures.jsonl');
    fs.appendFileSync(file,Buffer.from([0xff,0xfe,10]));const before=sha(file);
    assert.throws(()=>trimPackageCapturesFile(f.dir,pkg,1),/original file was not replaced/);
    const result=retainCaptureFiles(f.dir,{retain:1,maxAgeDays:0},false);assert.equal(result.errors.length,1);assert.equal(result.removed,0);assert.equal(sha(file),before);
    assert.deepEqual(fs.readdirSync(join(f.dir,'packages',pkg)),['captures.jsonl']);
  }finally{f.close();}
});
test('compatibility text export refuses oversized output before creating a V8-sized string',()=>{
  const f=fixture();try{appendCaptureLines(f.dir,pkg,[record(1)] as any[]);const file=join(f.dir,'packages',pkg,'captures.jsonl');fs.truncateSync(file,64*1024*1024+1);const before=fs.statSync(file);assert.throws(()=>readPackageCapturesJsonl(f.dir,pkg),(e:any)=>e.code==='CAPTURE_EXPORT_TOO_LARGE');assert.equal(fs.statSync(file).mtimeMs,before.mtimeMs);}finally{f.close();}
});
test('SQLite hot batches reuse prepared statements while failed batches expose no uncommitted metadata',()=>{
  const f=fixture(),history=new CaptureHistory(join(f.dir,'history.sqlite'));try{
    history.append([record(1)]);let prepares=0;const prepare=history.db.prepare.bind(history.db);
    history.db.prepare=(sql:string)=>{prepares++;return prepare(sql);};
    for(let id=2;id<=40;id++)history.append([record(id)]);
    assert.equal(prepares,0);assert.equal(history.highWater,40);
    const pending:any=record(41);assert.throws(()=>history.append([pending,record(1,'B')]),/collision/);
    assert.equal(pending.displayId,undefined);assert.equal(pending.captureGeneration,undefined);assert.equal(history.find(41),null);assert.equal(history.highWater,40);
    const next:any=record(42);history.append([next]);assert.equal(next.displayId,41);
    assert.equal(history.db.prepare('PRAGMA synchronous').get()!.synchronous,2);assert.equal(history.db.prepare('PRAGMA journal_mode').get()!.journal_mode,'wal');
  }finally{history.close();f.close();}
});
