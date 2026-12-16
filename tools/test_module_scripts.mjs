import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => readFileSync(join(repo, rel), 'utf8');

test('uninstall.sh uses LF endings, cleans /data/adb/adh, guards reinstall, and uninstalls com.adh.manager', () => {
  const script = read('injector/zygisk/module/uninstall.sh');
  assert.ok(!script.includes('\r'), 'uninstall.sh must use LF endings');
  assert.match(script, /^#!\/system\/bin\/sh\n/);
  assert.match(script, /STATE_DIR="\/data\/adb\/adh"/);
  assert.match(script, /rm -rf "\$STATE_DIR"/);
  assert.match(script, /adh-ca-apex/);
  assert.match(script, /adh-ca-system/);
  assert.match(script, /\[ ! -d \/data\/adb\/modules\/adh \] && \[ ! -d \/data\/adb\/modules_update\/adh \]/);
  assert.match(script, /pm uninstall --user 0 "\$PACKAGE"/);
});

test('customize.sh and build_zygisk.sh package, verify, and chmod uninstall.sh and action.sh', () => {
  const customize = read('injector/zygisk/module/customize.sh');
  const buildZygisk = read('tools/build_zygisk.sh');
  const action = read('injector/zygisk/module/action.sh');

  assert.ok(!customize.includes('\r'), 'customize.sh must use LF endings');
  assert.ok(!action.includes('\r'), 'action.sh must use LF endings');
  assert.match(customize, /unzip -o "\$ZIPFILE" 'uninstall\.sh' -d "\$MODPATH"/);
  assert.match(customize, /service\.sh uninstall\.sh init-scope\.sh/);
  assert.match(customize, /set_perm "\$MODPATH\/uninstall\.sh" 0 0 0755/);
  assert.match(buildZygisk, /cp "\$MOD\/uninstall\.sh" "\$STAGE\/"/);
  assert.match(action, /read_module_code/);
  assert.match(action, /read_installed_code/);
  assert.match(action, /sha256sum -c -s manager\.apk\.sha256/);
});
