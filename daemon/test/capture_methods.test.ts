import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdirSync,mkdtempSync,rmSync,existsSync} from 'node:fs';
import {join,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';

const root=process.env.ADH_CAPTURE_SOURCE_ROOT||fileURLToPath(new URL('../../',import.meta.url));
const capture=readFileSync(join(root,'agent/src/capture/capture.c'),'utf8').replaceAll('\r\n','\n');
const cmds=readFileSync(join(root,'agent/src/bootstrap/agent_cmds.c'),'utf8');
const fixture=fileURLToPath(new URL('capture_methods_full_fixture.c',import.meta.url));
const builder=fileURLToPath(new URL('runtime_local_native_build.py',import.meta.url));
const base=resolve(fileURLToPath(new URL('../../.tmp/',import.meta.url)));mkdirSync(base,{recursive:true});const dir=mkdtempSync(join(base,'capture-methods-full-'));
const modes=['defaults','none','single-tls','java-only-crypto','family-off','repeat-retarget','stop-ownership','revision','active-reject','catalog-status','malformed','exact-prior','multi-prior','immutable-tls','ambiguous-tls','prepared-conflict','unreadable-stop','capacity','publish-failure','live-ownership','java-stop','java-family-policy',...Array.from({length:14},(_,i)=>`method-${i}`)];
const win=process.platform==='win32',linux=(p:string)=>win?'/mnt/'+p[0].toLowerCase()+p.slice(2).replaceAll('\\','/'):p;
const probe=spawnSync(win?'wsl.exe':'sh',[...(win?['--user','root','--exec','sh']:[]),'-c','command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0'],{encoding:'utf8',windowsHide:true,timeout:30000});
const available=probe.status===0;let evidence:any,result:any;
if(available){result=spawnSync(win?'wsl.exe':'python3',[...(win?['--user','root','--exec','env','ADH_NATIVE_LSPLANT=1','python3']:[]),linux(builder),linux(resolve(root)),linux(dir),linux(fixture),...modes],{encoding:'utf8',windowsHide:true,timeout:180000,env:{...process.env,ADH_NATIVE_LSPLANT:'1'}});if(existsSync(join(dir,'results.json')))evidence=JSON.parse(readFileSync(join(dir,'results.json'),'utf8'));}
after(()=>{assert.ok(resolve(dir).startsWith(base+sep));rmSync(dir,{recursive:true,force:true});});

test('persistent method command is actually advertised and dispatched',()=>{
 assert.match(cmds,/"capture_methods"/);
 assert.match(cmds,/strcmp\(op, "capture_methods"\) == 0\) \{\s*adh_cmd_capture_methods\(fd, id, line\)/);
});
test('shipping capture installers and stop are wired to the exact-prior ownership ledger',()=>{
 const got=readFileSync(join(root,'agent/src/hook/got.c'),'utf8');
 // TLS now prepares a unique slot before publication; system hooks still use the ownership ledger.
 assert.match(capture,/adh_got_unique_slot/);assert.match(capture,/adh_capture_got_replace_prepared/);assert.match(capture,/adh_capture_got_restore/);
 assert.match(got,/value!=expected/);assert.match(got,/adh_capture_slot_publish\(&g_capture_slots/);
 assert.doesNotMatch(capture,/\badh_got_replace(?:_by_name(?:_ex)?)?\(/);
 assert.match(got,/capture_owned \? adh_capture_slot_publish/);
 assert.match(got,/adh_capture_slot_restore\(&g_capture_slots/);
});
for(const name of modes) {
 test(`compiled shipping Native policy/start/stop: ${name}`,{skip:available?false:'Linux native full-TU toolchain unavailable'},()=>{
   assert.ok(evidence,String(result?.stderr||result?.error));for(const row of evidence.build)assert.equal(row.exit,0,row.stderr);
   assert.ok(evidence.build.some((r:any)=>r.command.includes("-c")&&r.command.some((p:string)=>p.endsWith("/capture/capture.c"))&&r.command.includes("-DADH_HAVE_LSPLANT=1")));
   const r=evidence.cases[name];assert.ok(r,String(result?.stderr));assert.equal(r.exit,0,`${r.stdout}\n${r.stderr}`);assert.match(String(r.stdout),new RegExp(`PASS ${name}\\s*$`));
   if(name==='catalog-status') {
     const status=JSON.parse(String(r.stdout).split('\n')[0]);assert.equal(status.methods.length,14);
     assert.equal(new Set(status.methods.map((x:any)=>x.id )).size,14);assert.equal(status.ok,true);
     assert.equal(status.methods.filter((x:any)=>x.requested).length,1);assert.equal(status.methods.filter((x:any)=>x.effective).length,1);
     assert.equal(status.methods.filter((x:any)=>x.dependency).length,0);
   }
 });
}
