import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, writeFileSync, mkdirSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {runtimePackages, ownedChild, inventory, hostReadme, platformTag} from './build_host_release.mjs';

test('candidate instructions keep CLI on the computer Host and use direct phone LAN run/tasks', () => {
  const text = hostReadme('2.2.0', true);
  assert.match(text, /Local candidate.*not publicly released/);
  assert.match(text, /adh connect 127\.0\.0\.1:8088/);
  assert.match(text.replaceAll('\\"', '"'), /adh run devices.*"transport":"lan"/);
  assert.match(text, /adh tasks get OPERATION_ID --include-result/);
  assert.match(text, /no USB\/ADB, pairing code, computer approval or public-key enrollment/);
  assert.doesNotMatch(text, /Connect the dedicated phone over USB|phone CLI card/);
  assert.doesNotMatch(hostReadme('2.2.0'), /Local candidate/);
  assert.doesNotMatch(text,/compiled panel|Open http:\/\/127\.0\.0\.1:8088\//);
});

test('cross-platform host release targets cover Windows, macOS, and Linux', () => {
  assert.equal(platformTag('win32', 'x64'), 'windows-x64');
  assert.equal(platformTag('darwin', 'arm64'), 'darwin-arm64');
  assert.equal(platformTag('linux', 'x64'), 'linux-x64');
  assert.throws(() => platformTag('freebsd', 'x64'));
  const macText = hostReadme('3.1.0', false, 'darwin-arm64', '0.4.0');
  assert.match(macText, /\.\/start\.sh/);
  assert.match(macText, /adh doctor/);
  assert.match(macText, /0\.4\.0/);
});

test('runtime dependency closure is locked, recursive and excludes development packages', () => {
  const lock = {packages: {'node_modules/ws': {version: '1'}, 'node_modules/tool': {dev: true}, 'node_modules/a': {dependencies: {ws: '1'}}}};
  assert.deepEqual(runtimePackages({dependencies: {a: '1'}}, lock), ['a', 'ws']);
  assert.throws(() => runtimePackages({dependencies: {tool: '1'}}, lock));
  assert.throws(() => runtimePackages({dependencies: {'../outside': '1'}}, lock));
});

test('all package output paths stay in a fresh release directory', () => {
  assert.equal(ownedChild('/release', 'host'), resolve('/release', 'host'));
  for (const child of ['..', '../other', '.']) assert.throws(() => ownedChild('/release', child));
});

test('payload inventory rejects private configuration and captures, hashes actual bytes', () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-release-inventory-'));
  try {
    writeFileSync(join(root, 'source.ts'), 'source');
    assert.equal(inventory(root)['source.ts'].bytes, 6);
    writeFileSync(join(root, '.env.local'), 'private');
    assert.throws(() => inventory(root), /private data/);
    rmSync(join(root, '.env.local'));
    mkdirSync(join(root, 'captures'));
    writeFileSync(join(root, 'captures', 'sample'), 'private');
    assert.throws(() => inventory(root), /private data/);
  } finally {
    // This path was returned by mkdtempSync, not derived from user input.
    rmSync(root, {recursive: true});
  }
});
