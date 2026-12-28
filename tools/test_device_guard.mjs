import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const bash = (cmd, env = {}) => spawnSync('bash', ['-c', cmd], { cwd: repo, encoding: 'utf8', env: { ...process.env, ...env } });

test('adh_refuse_daily_serial refuses only the daily driver', () => {
  const bad = bash('source tools/lib/env.sh && adh_refuse_daily_serial a22fecdd');
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /a22fecdd/);
  const ok = bash('source tools/lib/env.sh && adh_refuse_daily_serial R58M123 && echo OK');
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /OK/);
});

test('verify_resolve_env refuses the daily phone before running a device check', () => {
  const r = bash('source tools/lib/verify_common.sh && verify_resolve_env', { ANDROID_SERIAL: 'a22fecdd' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /a22fecdd refused/);
});

test('install_apk_root refuses the daily phone before touching adb or the APK', () => {
  const r = bash('source tools/lib/env.sh && install_apk_root /tmp/does-not-exist.apk', { ANDROID_SERIAL: 'a22fecdd' });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /a22fecdd/);
  assert.doesNotMatch(r.stderr, /apk missing/);
});

test('flash_device.sh refuses the daily phone before any adb mutation', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'adh-flash-guard-'));
  try {
    const adb = join(tmp, 'adb');
    const log = join(tmp, 'adb.log');
    writeFileSync(adb, `#!/bin/sh\necho "$@" >> "${log}"\nexit 0\n`);
    chmodSync(adb, 0o755);
    const r = bash('bash tools/flash_device.sh --no-build', { ANDROID_SERIAL: 'a22fecdd', PATH: `${tmp}:${process.env.PATH ?? ''}` });
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /a22fecdd refused/);
    assert.equal(existsSync(log), false, 'no adb command may run on the daily device');
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});
