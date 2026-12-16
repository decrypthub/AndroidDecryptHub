import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => readFileSync(join(repo, rel), 'utf8');

test('uninstall.sh uses LF endings, stops supervisor & daemon, cleans /data/adb/adh, guards reinstall, and uninstalls com.adh.manager', () => {
  const script = read('injector/zygisk/module/uninstall.sh');
  assert.ok(!script.includes('\r'), 'uninstall.sh must use LF endings');
  assert.match(script, /^#!\/system\/bin\/sh\n/);
  assert.match(script, /STATE_DIR="\/data\/adb\/adh"/);
  assert.match(script, /GETPROP="\/system\/bin\/getprop"/);
  assert.match(script, /device_daemon\.supervisor\/owner/);
  assert.match(script, /service\\\.sh/);
  assert.match(script, /adh-device-daemon/);
  assert.match(script, /rm -rf "\$STATE_DIR"/);
  assert.match(script, /adh-ca-apex/);
  assert.match(script, /adh-ca-system/);
  assert.match(script, /trap '' HUP/);
  assert.match(script, /\[ ! -d \/data\/adb\/modules\/adh \] && \[ ! -d \/data\/adb\/modules_update\/adh \]/);
  assert.match(script, /pm uninstall "\$PACKAGE"/);
  assert.match(script, /pm uninstall --user 0 "\$PACKAGE"/);
  assert.ok(
    script.indexOf('device_daemon.supervisor/owner') < script.indexOf('device_daemon.pid'),
    'supervisor must be stopped before adh-device-daemon',
  );
  assert.ok(
    script.indexOf('device_daemon.pid') < script.indexOf('rm -rf "$STATE_DIR"'),
    'daemon must be stopped before removing STATE_DIR',
  );
});

test('customize.sh, service.sh, action.sh, and build_zygisk.sh enforce install, upgrade, and self-heal contracts', () => {
  const customize = read('injector/zygisk/module/customize.sh');
  const service = read('injector/zygisk/module/service.sh');
  const buildZygisk = read('tools/build_zygisk.sh');
  const action = read('injector/zygisk/module/action.sh');

  for (const [name, content] of [
    ['customize.sh', customize],
    ['service.sh', service],
    ['action.sh', action],
  ]) {
    assert.ok(!content.includes('\r'), `${name} must use LF endings`);
  }

  // Install: arm64 check, uninstall.sh extraction/permissions, streaming pm install fallback, pending self-heal
  assert.match(customize, /arm64\|arm64-v8a\|aarch64/);
  assert.match(customize, /pm install --user 0 -r -S "\$apk_size"/);
  assert.match(customize, /\.manager_install_pending/);
  assert.match(customize, /unzip -o "\$ZIPFILE" 'uninstall\.sh' -d "\$MODPATH"/);
  assert.match(customize, /service\.sh uninstall\.sh init-scope\.sh/);
  assert.match(customize, /set_perm "\$MODPATH\/uninstall\.sh" 0 0 0755/);
  assert.match(buildZygisk, /cp "\$MOD\/uninstall\.sh" "\$STAGE\/"/);

  // Service: deduplicated module.prop status writes + one-shot pending Manager install self-heal
  assert.match(service, /if \[ "\$status" != "\$last_status" \]; then/);
  assert.match(service, /PENDING_MANAGER="\$MODDIR\/\.manager_install_pending"/);
  assert.match(service, /rm -f "\$PENDING_MANAGER"/);

  // Action: upgrade detection + checksum + streaming pm install fallback
  assert.match(action, /read_module_code/);
  assert.match(action, /read_installed_code/);
  assert.match(action, /sha256sum -c -s manager\.apk\.sha256/);
  assert.match(action, /pm install --user 0 -r -S "\$apk_size"/);
});
