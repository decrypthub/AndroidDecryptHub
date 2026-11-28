import test from 'node:test';
import assert from 'node:assert/strict';
import {assertPackage,shQuote,normalizeAbs,pathInSandbox,pathOwnedByPackage,confineDevicePath,confineSandboxPath,confinePackagePath,listSandboxDir,readSandboxFile,pullPackageFile} from '../src/sandbox_fs.ts';

function unquoteShellWord(s: string): string {
  if (!s.startsWith("'") || !s.endsWith("'")) throw new Error('not a single-quoted word');
  let out = '';
  for (let i = 1; i < s.length - 1; i++) {
    if (s[i] !== "'") { out += s[i]; continue; }
    if (s.slice(i, i + 4) === "'\\''") { out += "'"; i += 3; continue; }
    throw new Error(`quote closed early at ${i}`);
  }
  return out;
}

import {createHash} from 'node:crypto';
import {capabilityFixture} from './current_capability_fixture.ts';
test('sandbox paths stay inside the selected package', () => {
  assert.equal(confineSandboxPath('com.a', '/data/data/com.a'), '/data/data/com.a');
  assert.equal(confineSandboxPath('com.a', '/data/data/com.a/./files'), '/data/data/com.a/files');
  assert.equal(pathInSandbox('com.a', '/data/user/0/com.a/files'), true);
  assert.equal(pathInSandbox('com.a', '/data/user_de/10/com.a'), true);
  assert.equal(pathInSandbox('com.a', '/storage/emulated/0/Android/data/com.a/files'), true);
  assert.throws(() => confineSandboxPath('com.a', '/data/data/com.a/../../etc/passwd'), /沙盒/);
  assert.throws(() => confineSandboxPath('com.a', '/data/data/com.ab'), /沙盒/);
  assert.throws(() => confineSandboxPath('com.a', '/proc/self'), /沙盒/);
  assert.throws(() => confineSandboxPath('com.a', '/data/data/com.a/x\ny'), /沙盒/);
  assert.throws(() => assertPackage('not a package'), /包名/);
  assert.equal(pathInSandbox('com.a', '/data/user/0/com.ab'), false);
});
test('APK lib paths under /data/app belong to the package', () => {
  assert.equal(pathOwnedByPackage('com.chaoxing.mobile', '/data/app/~~x==/com.chaoxing.mobile-abc/lib/arm64/libx.so'), true);
  assert.equal(pathOwnedByPackage('com.chaoxing.mobile', '/data/app/com.chaoxing.mobile-abc/lib/arm64/libx.so'), true);
  assert.equal(pathOwnedByPackage('com.chaoxing.mobile', '/data/app/~~x==/com.other-abc/lib/arm64/libx.so'), false);
  assert.equal(confinePackagePath('com.a', '/data/data/com.a/files/lib.so'), '/data/data/com.a/files/lib.so');
  assert.throws(() => confinePackagePath('com.a', '/system/lib64/libc.so'), /不属于/);
});
test('current file list/read use checked Device data pages, not shell output',async()=>{const bytes=Buffer.from('current-file'),path='/data/data/com.example.app/files/value.txt';const f=capabilityFixture({'files.list':p=>({path:p.path,revision:'r1',complete:true,nextOffset:null,entries:[{name:'value.txt',type:'file',size:bytes.length,mtime:1}]}),'files.read':p=>({path:p.path,revision:'r1',offset:p.offset,totalBytes:bytes.length,bytesBase64:bytes.toString('base64'),sha256:createHash('sha256').update(bytes).digest('hex'),complete:true})});try{await f.run(async()=>{assert.equal((await listSandboxDir('com.example.app','/data/data/com.example.app/files')).entries[0].name,'value.txt');assert.equal((await readSandboxFile('com.example.app',path)).b64,bytes.toString('base64'));});assert.deepEqual(f.calls.map(c=>c.method),['files.list','files.read']);}finally{f.close();}});
