import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=path.resolve(process.env.ADH_COLD_ROOT||fileURLToPath(new URL('../../',import.meta.url)));
const source=fs.readFileSync(path.join(root,'agent/src/capture/capture.c'),'utf8');
const owner=fs.readFileSync(path.join(root,'agent/src/hook/java_lsplant.cpp'),'utf8');
const fixture=fileURLToPath(new URL('capture_origin_full_fixture.c',import.meta.url));
const builder=fileURLToPath(new URL('runtime_local_native_build.py',import.meta.url));
const base=path.resolve(fileURLToPath(new URL('../../.tmp/',import.meta.url)));fs.mkdirSync(base,{recursive:true});
const dir=fs.mkdtempSync(path.join(base,'capture-origin-full-'));
const win=process.platform==='win32',linux=(p:string)=>win?'/mnt/'+p[0].toLowerCase()+p.slice(2).replaceAll('\\','/'):p;
const probe=spawnSync(win?'wsl.exe':'sh',[...(win?['--user','root','--exec','sh']:[]),'-c','command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0'],{encoding:'utf8',windowsHide:true,timeout:30000});
const modes=['origin','legacy','null','empty','bounds','drop','digest'];let evidence:any,result:any;
if(probe.status===0){result=spawnSync(win?'wsl.exe':'python3',[...(win?['--user','root','--exec','env','ADH_NATIVE_SANITIZE=1','ASAN_OPTIONS=detect_leaks=1:abort_on_error=1','python3']:[]),linux(builder),linux(root),linux(dir),linux(fixture),...modes],{encoding:'utf8',windowsHide:true,timeout:180000,env:{...process.env,ADH_NATIVE_SANITIZE:'1',ASAN_OPTIONS:'detect_leaks=1:abort_on_error=1'}});if(fs.existsSync(path.join(dir,'results.json')))evidence=JSON.parse(fs.readFileSync(path.join(dir,'results.json'),'utf8'));}
after(()=>{assert.ok(path.resolve(dir).startsWith(base+path.sep));fs.rmSync(dir,{recursive:true,force:true});});
const nativePath=(p:string)=>win&&p.startsWith('/mnt/')?p[5].toUpperCase()+':'+p.slice(6).replaceAll('/','\\'):p;
for(const mode of modes)test('compiled complete shipping rich-capture producer/serializer with ASAN: '+mode,{skip:probe.status===0?false:'Linux root cc/c++/nm/python3 unavailable; full shipping TU ASAN fixture requires toolchain'},()=>{
    assert.ok(evidence,String(result?.stderr||result?.error||'missing full-TU build ledger'));
    for(const row of evidence.build)assert.equal(row.exit,0,row.stderr);
    assert.ok(evidence.build.filter((row:any)=>row.command.includes('-c')).every((row:any)=>row.command.includes('-fsanitize=address')),'all real production TUs must actually carry ASAN, including WSL');
    const row=evidence.cases[mode];assert.ok(row,String(result?.stderr||'missing mode'));assert.equal(row.exit,0,row.stdout+'\n'+row.stderr);assert.equal(row.stderr,'');assert.equal(row.validationError,undefined);assert.match(row.stdout,/^PASS production /m);
    if(mode==='drop')return;
    assert.equal(row.validatedJson.length,1);const payload=JSON.parse(fs.readFileSync(nativePath(row.validatedJson[0].file),'utf8'));assert.equal(payload.records.length,1);const c=payload.records[0].payload;
    assert.equal(c.recordSchema,mode==='digest'?'java-rich/4':'java-rich/2');assert.equal(c.outl,3072);assert.equal(c.out.length/2,1024);
    if(mode==='digest'){assert.equal(c.inputScope,'jca-update-chain-before-call');assert.equal(c.cryptoObjectId,'19');assert.equal(c.cryptoFlowId,'23');assert.equal(c.inputTotalBytes,'4096');assert.equal(c.inputUpdateCount,2);assert.equal(c.inputComplete,true);assert.equal(c.inputTruncated,true);assert.equal(c.inputGap,true);assert.equal(c.cryptoFamily,'cipher');assert.equal(c.aad.length/2,1024);assert.equal(c.aadl,2048);assert.equal(c.outputTotalBytes,'3072');assert.equal(c.aadUpdateCount,1);assert.equal(c.inl,4096);assert.equal(c.in.length/2,1024);return;}
    if(mode==='legacy'){assert.equal(c.javaTarget,undefined);assert.equal(c.inputBytesPresent,undefined);}
    else{assert.equal(c.inputScope,'call-argument-snapshot-after-return');assert.equal(c.inputBytesPresent,mode!=='null');assert.equal(c.javaHookId,4);if(mode==='bounds'){assert.equal(c.javaTarget.length,255);assert.equal(c.javaTargetTruncated,true);}else{assert.equal(c.javaTarget,'java.security.MessageDigest.digest([B)');assert.equal(c.javaTargetTruncated,false);}}
    if(['origin','legacy','bounds'].includes(mode)){assert.equal(c.inl,2048);assert.equal(c.in.length/2,1024);}else{assert.equal(c.inl,0);assert.equal(c.in,'');}
    if(['origin','bounds'].includes(mode)){assert.equal(c.keyl,100);assert.equal(c.key.length/2,64);assert.equal(c.ivl,70);assert.equal(c.iv.length/2,32);}
});
test('shipping old reporter remains six arguments; bridge ABI and JSON reserve stay bounded',()=>{
    assert.match(source,/\(Ljava\/lang\/String;Ljava\/lang\/String;\[B\[B\[B\[B\)V/);
    assert.match(owner,/\(ILjava\/lang\/String;Ljava\/lang\/String;Ljava\/lang\/String;\[B\[B\[B\[B\)V/);
    assert.equal((source.match(/r->kind\?JCAP_RECORD_RESERVE/g)||[]).length,2);
    assert.match(source,/event->record.java/);
});
