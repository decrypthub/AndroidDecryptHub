import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = path.resolve(process.env.ADH_COLD_ROOT || fileURLToPath(new URL('../../', import.meta.url)));
const fixture = fileURLToPath(new URL('runtime_local_native_fixture.c', import.meta.url));
const builder = fileURLToPath(new URL('runtime_local_native_build.py', import.meta.url));
const ownedRoot = path.resolve(fileURLToPath(new URL('../../.tmp/', import.meta.url)));
fs.mkdirSync(ownedRoot, { recursive: true });
const dir = fs.mkdtempSync(path.join(ownedRoot, 'runtime-native-'));
const linuxPath = (p: string) => process.platform === 'win32'
  ? '/mnt/' + p[0].toLowerCase() + p.slice(2).replaceAll('\\', '/') : p;
const launcher = process.platform === 'win32' ? 'wsl.exe' : 'sh';
const check = process.platform === 'win32'
  ? ['--user','root','--exec','sh','-c','command -v cc >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0']
  : ['-c','command -v cc >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0'];
const probe = spawnSync(launcher, check, { encoding:'utf8',windowsHide:true,timeout:30000 });
const available = probe.status === 0;
let result: ReturnType<typeof spawnSync> | undefined;
let evidence: any;
if (available) {
  const args = process.platform === 'win32'
    ? ['--user','root','--exec','python3',linuxPath(builder),linuxPath(root),linuxPath(dir),linuxPath(fixture)]
    : [builder,root,dir,fixture];
  result = spawnSync(process.platform === 'win32' ? launcher : 'python3',args,{encoding:'utf8',windowsHide:true,timeout:180000});
  if (fs.existsSync(path.join(dir,'results.json'))) evidence = JSON.parse(fs.readFileSync(path.join(dir,'results.json'),'utf8'));
}
after(() => {
  assert.ok(path.resolve(dir).startsWith(ownedRoot + path.sep));
  fs.rmSync(dir,{recursive:true,force:true});
});
const modes = ['smoke','reads','denied','targets','reserved','frames','deadline','busy','one-connection','peer','output-limit','host-stall','fs-safety','fs-limits','long-path','identity-main','identity-remote-base','identity-remote-nice','identity-inferred','identity-mismatch','identity-suffix-mismatch','identity-long-process','events-sources','events-overflow','events-busy','events-invalid','events-frame','events-race','events-utf8','events-text','handoff-fast'];
for (const mode of modes) test('shipping native Runtime control: '+mode,{
  skip: available ? false : 'Linux root + cc/nm/python3 unavailable (Windows uses isolated WSL fixtures, never adb)',
},() => {
  assert.ok(evidence, String(result?.stderr || result?.error || 'missing native evidence'));
  assert.ok(evidence.build.length > 0);
  for (const b of evidence.build) assert.equal(b.exit,0,b.stderr);
  const r = evidence.cases[mode];
  assert.ok(r, String(result?.stderr || 'missing native mode '+mode));
  assert.equal(r.exit,0,r.stdout+'\n'+r.stderr);
  assert.equal(r.stderr,'');
  assert.equal(r.validationError,undefined,'wire must be strict UTF8 and JSON: '+JSON.stringify(r.validationError));
  assert.match(r.stdout,/^PASS production /m);
  if (mode === 'long-path') assert.equal(r.validatedJson.length,4,'both local and legacy file/directory JSON must actually parse');
  if (mode === 'fs-limits') assert.equal(r.validatedJson.length,2,'bounded file/directory JSON must actually parse');
  if (mode.startsWith('events-')) assert.ok(r.validatedJson.length>0,'production event pages must actually JSON.parse and partition the cursor interval');
});
