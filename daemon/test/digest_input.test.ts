import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';
import {spawnSync} from 'node:child_process';import {fileURLToPath} from 'node:url';
const root=path.resolve(fileURLToPath(new URL('../../',import.meta.url)));
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'adh-digest-probe-'));
const linux=(p:string)=>process.platform==='win32'?'/mnt/'+p[0].toLowerCase()+p.slice(2).replaceAll('\\','/'):p;
const win=process.platform==='win32',probe=spawnSync(win?'wsl.exe':'sh',[...(win?['--user','root','--exec','sh']:[]),'-c','command -v cc >/dev/null && command -v javac >/dev/null && command -v python3 >/dev/null'],{encoding:'utf8',windowsHide:true});
let result:any;
if(probe.status===0)result=spawnSync(win?'wsl.exe':'python3',[...(win?['--user','root','--exec','python3']:[]),linux(path.join(root,'daemon/test/digest_input_build.py')),linux(root),linux(dir),'all'],{encoding:'utf8',windowsHide:true,timeout:120000});
test('production bridge correlates digest input without replacing original JCA execution',{skip:probe.status===0?false:'C/JDK/Python JNI fixture toolchain unavailable'},()=>{
 assert.equal(result?.status,0,result?.stdout+'\n'+result?.stderr);
 for(const name of ['chain','output-buffer','byte-buffer','one-shot','reset','late-attach','bounded','empty','offset-byte','two-objects','exception-gap','clone','next-cycle'])assert.match(result.stdout,new RegExp('(?:DIGEST_PROBE |PASS )'+name));
 assert.match(result.stdout,/chain input=616263 output=a9993e364706816aba3e25717850c26c9cd0d89d .*updates=2 complete=1 .*events=1/);
});
test.after(()=>{assert.ok(path.basename(dir).startsWith('adh-digest-probe-'));fs.rmSync(dir,{recursive:true,force:true});});
