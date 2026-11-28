import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync,mkdirSync,mkdtempSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {resolve,join,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=process.env.ADH_JAVA_CONTROL_ROOT||fileURLToPath(new URL('../../',import.meta.url));
const owner=readFileSync(join(root,'agent/src/hook/java_lsplant.cpp'),'utf8').replaceAll('\r\n','\n');
const cmds=readFileSync(join(root,'agent/src/bootstrap/agent_cmds.c'),'utf8');
const base=resolve(fileURLToPath(new URL('../../.tmp/',import.meta.url)));mkdirSync(base,{recursive:true});const dir=mkdtempSync(join(base,'java-control-full-'));
const modes=['producer-gate','digest-dependencies','digest-missing-dependency','digest-coverage-generation','arm-again','generic-unhook-ownership','catalog','cipher-dependencies','signature-dependencies','shared-family','missing-dependency','revision','bounded-64','owned-toggle','worker-id-reuse','worker-stop-race','worker-family-race','worker-retry','worker-control-retry','worker-wrong-owner','stop-memo','stop-no-jni','worker-exit-wakeup','status-json'];
const builder=fileURLToPath(new URL('java_capture_control_native_build.py',import.meta.url));
const win=process.platform==='win32',linux=(p:string)=>win?'/mnt/'+p[0].toLowerCase()+p.slice(2).replaceAll('\\','/'):p;
const probe=spawnSync(win?'wsl.exe':'sh',[...(win?['--user','root','--exec','sh']:[]),'-c','command -v c++ >/dev/null && command -v javac >/dev/null && command -v python3 >/dev/null'],{encoding:'utf8',windowsHide:true,timeout:30000});const available=probe.status===0;let evidence:any,result:any;
if(available){result=spawnSync(win?'wsl.exe':'python3',[...(win?['--user','root','--exec','python3']:[]),linux(builder),linux(resolve(root)),linux(dir),...modes],{encoding:'utf8',windowsHide:true,timeout:180000});if(existsSync(join(dir,'results.json')))evidence=JSON.parse(readFileSync(join(dir,'results.json'),'utf8'));}
after(()=>{assert.ok(resolve(dir).startsWith(base+sep));rmSync(dir,{recursive:true,force:true});});
test('Java capture command and owner/inactive-first bootstrap are wired in shipping source',()=>{
 assert.match(cmds,/"java_capture"/);assert.match(cmds,/strcmp\(op, "java_capture"\) == 0/);
 assert.match(owner,/old\.owner != owner/);assert.match(owner,/ctx\.owner = owner/);assert.match(owner,/ctx\.active = 0/);
 assert.match(owner,/owner == ADH_JAVA_OWNER_CAPTURE \? env->FindClass/);
});
for(const name of modes){
 test(`compiled production Java control: ${name}`,{skip:available?false:'Linux c++/JDK JNI headers unavailable; full production TU fixture requires toolchain'},()=>{
   assert.ok(evidence,String(result?.stderr||result?.error));for(const row of evidence.build)assert.equal(row.exit,0,row.stderr);
   assert.equal(evidence.productionSources.length,3);assert.ok(evidence.productionSources.some((p:string)=>p.endsWith("/hook/java_crypto.cpp")));assert.ok(evidence.productionSources.some((p:string)=>p.endsWith("/hook/java_lsplant.cpp")));
   const r=evidence.cases[name];assert.ok(r,String(result?.stderr));assert.equal(r.exit,0,`${r.stdout}\n${r.stderr}`);assert.match(String(r.stdout),new RegExp(`PASS ${name}\\s*$`));
   if(name==='status-json'){const s=JSON.parse(String(r.stdout).split('\n')[0]);assert.equal(s.id,'quote"id');assert.equal(s.methods.length,54);assert.equal(s.on,false);assert.equal(s.settling,false);assert.ok(s.methods.every((x:any)=>x.patched&&!x.active&&x.owner==='capture'));}
 });
}
