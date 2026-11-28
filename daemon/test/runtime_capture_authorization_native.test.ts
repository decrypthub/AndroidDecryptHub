import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const root=path.resolve(process.env.ADH_COLD_ROOT||fileURLToPath(new URL('../../',import.meta.url)));
const fixture=fileURLToPath(new URL('runtime_capture_authorization_native_fixture.c',import.meta.url));
const builder=fileURLToPath(new URL('runtime_local_native_build.py',import.meta.url));
const base=path.resolve(fileURLToPath(new URL('../../.tmp/',import.meta.url)));fs.mkdirSync(base,{recursive:true});
const dirs:string[]=[],win=process.platform==='win32';
const linux=(p:string)=>win?'/mnt/'+p[0].toLowerCase()+p.slice(2).replaceAll('\\','/'):p;
const probe=spawnSync(win?'wsl.exe':'sh',[...(win?['--user','root','--exec','sh']:[]),'-c','command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0'],{encoding:'utf8',windowsHide:true,timeout:30000});
const modes=['capture-auth-expiry','capture-auth-retain','capture-auth-release','capture-auth-inflight-owner','capture-auth-inflight-generation','capture-auth-property','capture-auth-publication','capture-auth-epoch-zero','capture-auth-legacy'];
for(const legacy of ['0','1']){
    const dir=fs.mkdtempSync(path.join(base,'capture-auth-'+legacy+'-'));dirs.push(dir);let result:any,evidence:any;
    if(probe.status===0){result=spawnSync(win?'wsl.exe':'python3',[...(win?['--user','root','--exec','env','ADH_NATIVE_LEGACY_TCP='+legacy,'python3']:[]),linux(builder),linux(root),linux(dir),linux(fixture),...modes],{encoding:'utf8',windowsHide:true,timeout:180000,env:{...process.env,ADH_NATIVE_LEGACY_TCP:legacy}});if(fs.existsSync(path.join(dir,'results.json')))evidence=JSON.parse(fs.readFileSync(path.join(dir,'results.json'),'utf8'));}
    for(const mode of modes)test('shipping capture authorization legacy='+legacy+': '+mode,{skip:probe.status===0?false:'Linux root cc/c++/nm/python3 unavailable; real UDS/GOT fixture never uses adb'},()=>{
        assert.ok(evidence,String(result?.stderr||result?.error||'missing production build ledger'));
        for(const row of evidence.build)assert.equal(row.exit,0,row.stderr);
        const row=evidence.cases[mode];assert.ok(row,String(result?.stderr||'missing mode'));assert.equal(row.exit,0,row.stdout+'\n'+row.stderr);assert.equal(row.stderr,'');assert.match(row.stdout,/^PASS production /m);
    });
}
after(()=>{for(const dir of dirs){assert.ok(path.resolve(dir).startsWith(base+path.sep));fs.rmSync(dir,{recursive:true,force:true});}});
