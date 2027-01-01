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

test('GitHub Actions workflows use least-privilege permissions and non-persistent checkout credentials', () => {
  const jobBlock = (yml, name) => {
    const start = yml.indexOf(`\n  ${name}:\n`);
    assert.ok(start >= 0, `job ${name} must exist`);
    const rest = yml.slice(start + 1);
    const next = rest.slice(1).search(/\n  [A-Za-z0-9_-]+:\n/);
    return next >= 0 ? rest.slice(0, next + 1) : rest;
  };

  for (const file of ['host.yml', 'release.yml', 'cli-release.yml', 'cli-component.yml']) {
    const yml = read(`.github/workflows/${file}`);
    const beforeJobs = yml.split(/\njobs:\n/)[0];
    assert.match(beforeJobs, /\npermissions:\n  contents: read(?:\n|$)/, `${file} must default to contents: read`);
    assert.doesNotMatch(beforeJobs, /contents: write/, `${file} must not grant top-level write permission`);
    const checkouts = yml.match(/uses: actions\/checkout@v\d+/g) ?? [];
    assert.ok(checkouts.length > 0, `${file} must configure a checkout step`);
    const safeCheckouts = yml.match(/uses: actions\/checkout@v\d+\n(?:        if: [^\n]+\n)?        with:\n          persist-credentials: false/g) ?? [];
    assert.equal(safeCheckouts.length, checkouts.length, `${file} checkout steps must set persist-credentials: false`);
  }

  const cliRelease = read('.github/workflows/cli-release.yml');
  const cliBuild = jobBlock(cliRelease, 'build-and-verify');
  const cliPublish = jobBlock(cliRelease, 'publish');
  assert.match(cliBuild, /outputs:\n      version: \$\{\{ steps\.meta\.outputs\.version \}\}/);
  assert.doesNotMatch(cliBuild, /contents: write|twine upload|gh release/);
  assert.match(cliPublish, /needs: build-and-verify/);
  assert.match(cliPublish, /permissions:\n      contents: write/);
  assert.match(cliPublish, /actions\/download-artifact@v4/);
  assert.match(cliPublish, /pip install --upgrade twine/);
  assert.match(cliPublish, /twine upload/);

  const releaseYml = read('.github/workflows/release.yml');
  assert.equal((releaseYml.match(/contents: write/g) ?? []).length, 1);
  const publish = jobBlock(releaseYml, 'publish');
  assert.match(publish, /permissions:\n      contents: write/);
  for (const job of ['verify', 'build-host', 'build-bundle', 'publish-pypi']) {
    assert.doesNotMatch(jobBlock(releaseYml, job), /contents: write/, `release.yml job ${job} must stay read-only`);
  }
});

test('build_bundle.sh, build_zygisk.sh, and release.yml enforce release strictness, manifest emission, and red-line parity', () => {
  const buildBundle = read('tools/build_bundle.sh');
  const buildZygisk = read('tools/build_zygisk.sh');
  const releaseYml = read('.github/workflows/release.yml');
  const managerGradle = read('device/manager/build.gradle.kts');

  assert.ok(!buildBundle.includes('\r'), 'build_bundle.sh must use LF endings');
  assert.ok(!buildZygisk.includes('\r'), 'build_zygisk.sh must use LF endings');

  // Bridge DEX source-hash check + strict keystore/QBDI guards in build_zygisk.sh
  assert.match(buildZygisk, /AdhJavaHookBridge\.java changed without regenerating DEX\/header/);
  assert.match(buildZygisk, /ADH_RELEASE_STRICT=1 requires ADH_KEYSTORE_FILE/);
  assert.match(buildZygisk, /ADH_RELEASE_STRICT=1 refuses bundle without libQBDI\.so/);
  assert.match(buildZygisk, /:manager:clean :manager:assembleRelease/);

  // Strict release flag, checksum, and manifest generation in build_bundle.sh
  assert.match(buildBundle, /--release\)/);
  assert.match(buildBundle, /--allow-debug-sign\)/);
  assert.match(buildBundle, /--prune-dist\)/);
  assert.match(buildBundle, /adh-bundle-\$VERSION\.manifest\.json/);
  assert.match(buildBundle, /managerCertSha256/);

  // Release workflow runs the same red-line operability gate as host.yml and supports CI bundle/PyPI automation
  assert.match(releaseYml, /bash tools\/verify_v87_mcp_operability\.sh/);
  assert.match(releaseYml, /build-bundle:/);
  assert.match(releaseYml, /publish-pypi:/);
  // GitHub Actions rejects `secrets.*` in job-level `if:` expressions with a 0s workflow parse failure
  assert.doesNotMatch(releaseYml, /^\s{4}if:.*secrets\./m);

  // Manager release build enables R8 code & resource shrinking
  assert.match(managerGradle, /isMinifyEnabled\s*=\s*true/);
  assert.match(managerGradle, /isShrinkResources\s*=\s*true/);
});
