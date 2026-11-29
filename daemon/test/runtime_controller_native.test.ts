import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const root=path.resolve(process.env.ADH_COLD_ROOT||fileURLToPath(new URL('../../',import.meta.url)));
const fixture=fileURLToPath(new URL('runtime_controller_native_fixture.c',import.meta.url));
const builder=fileURLToPath(new URL('runtime_local_native_build.py',import.meta.url));
const base=path.resolve(fileURLToPath(new URL('../../.tmp/',import.meta.url)));fs.mkdirSync(base,{recursive:true});
const dir=fs.mkdtempSync(path.join(base,'runtime-controller-native-'));
const linux=(p:string)=>process.platform==='win32'?'/mnt/'+p[0].toLowerCase()+p.slice(2).replaceAll('\\','/'):p;
const win=process.platform==='win32',program=win?'wsl.exe':'sh';
const probe=spawnSync(program,win?['--user','root','--exec','sh','-c','command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0']:['-c','command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0'],{encoding:'utf8',windowsHide:true,timeout:30000});
const modes=['controller-observation','controller-before-effect','controller-core','controller-expiry','controller-capacity','controller-unknown','controller-peer-death','controller-peer-liveness','controller-resource-cas','controller-cleanup-exact','controller-blocked-effect','controller-refusal-sequence'];
let result:any,evidence:any;
if(probe.status===0){result=spawnSync(win?'wsl.exe':'python3',[...(win?['--user','root','--exec','python3']:[]),linux(builder),linux(root),linux(dir),linux(fixture),...modes],{encoding:'utf8',windowsHide:true,timeout:180000});if(fs.existsSync(path.join(dir,'results.json')))evidence=JSON.parse(fs.readFileSync(path.join(dir,'results.json'),'utf8'));}
after(()=>{assert.ok(path.resolve(dir).startsWith(base+path.sep));fs.rmSync(dir,{recursive:true,force:true});});
for(const mode of modes)test('shipping controller: '+mode,{skip:probe.status===0?false:'Linux root cc/c++/nm/python3 unavailable; isolated native fixture never uses adb'},()=>{
    assert.ok(evidence,String(result?.stderr||result?.error||'missing build ledger'));
    for(const row of evidence.build)assert.equal(row.exit,0,row.stderr);
    const row=evidence.cases[mode];assert.ok(row,String(result?.stderr||'missing mode'));assert.equal(row.exit,0,row.stdout+'\n'+row.stderr);assert.equal(row.stderr,'');assert.match(row.stdout,/^PASS production /m);
});
