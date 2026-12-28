import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, writeFileSync, mkdirSync, rmSync, readFileSync, existsSync, chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve, dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {captureScope, restoreScope, EMPTY_SCOPE_B64} from './lib/scope_guard.mjs';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => readFileSync(join(repo, rel), 'utf8');

const cleanEnv = (extra = {}) => {
  const env = {...process.env};
  for (const key of [
    'GITHUB_REF', 'GITHUB_REF_TYPE', 'GITHUB_REF_NAME', 'GITHUB_HEAD_REF', 'GITHUB_BASE_REF',
    'DOBBY_VERSION', 'DOBBY_AAR_URL', 'DOBBY_AAR_SHA256',
    'QBDI_VERSION', 'QBDI_URL', 'QBDI_SHA256',
    'QUICKJS_VERSION', 'QUICKJS_URL', 'QUICKJS_SHA256',
    'LSPLANT_VERSION', 'LSPLANT_COMMIT', 'LSPLANT_DEX_BUILDER_COMMIT', 'LSPLANT_PARALLEL_HASHMAP_COMMIT',
    'LSPLANT_REPO_URL', 'ADH_DOBBY_DIR', 'ADH_QBDI_DIR', 'ADH_QBDI_JNILIBS',
    'ADH_QUICKJS_DIR', 'ADH_LSPLANT_DIR', 'ADH_THIRDPARTY_DIR', 'CURL_LOG', 'FAKE_CURL_BODY', 'FAKE_CURL_EXIT',
  ]) delete env[key];
  return {...env, ...extra};
};

const hash = (data) => createHash('sha256').update(data).digest('hex');

const DOBBY_SHA = '251f48ae21686d7f69276c50644ca345f450e45110057437f7d76bb14cddf3a1';
const QBDI_SHA = 'c72ee67c5939cff32f047b32012b6cbd879324c3272fa788a1b1d686b10a8e8d';
const QUICKJS_SHA = '4e917eea3bb6051a0551fdd3aac45199ff705fa08920c15b824a08c5fbb032e4';
const LS_PINS = {
  parent: '7217ac6f41e2bda549e4acb54e632abb03e5ccaf',
  dexBuilder: '9d57844a301077abf4c29e061b2458c56a363c8f',
  parallelHashmap: '65775fa09fecaa65d0b0022ab6bf091c0e509445',
};

function fakeCurl(tmp, body = 'tampered-download', exitCode = 0) {
  const bin = join(tmp, 'bin');
  mkdirSync(bin, {recursive: true});
  const log = join(tmp, 'curl.log');
  const script = join(bin, 'curl');
  writeFileSync(script,
    '#!/bin/sh\n' +
    'printf \'%s\\n\' "$*" >> "$CURL_LOG"\n' +
    'out=""\n' +
    'while [ $# -gt 0 ]; do\n' +
    '  case "$1" in\n' +
    '    -o) out="$2"; shift 2 ;;\n' +
    '    *) shift ;;\n' +
    '  esac\n' +
    'done\n' +
    '[ -n "$out" ] && printf \'%s\' "$FAKE_CURL_BODY" > "$out"\n' +
    'exit "${FAKE_CURL_EXIT:-0}"\n');
  chmodSync(script, 0o755);
  return {bin, log, body, exitCode};
}

function runFetch(script, args, tmp, extra = {}, curl = null) {
  const env = cleanEnv(extra);
  if (curl) {
    env.PATH = `${curl.bin}:${env.PATH ?? ''}`;
    env.CURL_LOG = curl.log;
    env.FAKE_CURL_BODY = curl.body;
    env.FAKE_CURL_EXIT = String(curl.exitCode);
  }
  return spawnSync('bash', [script, ...args], {cwd: repo, encoding: 'utf8', env});
}

test('release version gate rejects a mismatched tag and accepts the matching tag', () => {
  const prop = Object.fromEntries(read('injector/zygisk/module/module.prop').split(/\r?\n/)
    .filter((line) => line.includes('='))
    .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]));
  const version = prop.version.replace(/^v/, '');
  const run = (extra) => spawnSync(process.execPath, ['tools/check_release_versions.mjs'], {
    cwd: repo, encoding: 'utf8', env: cleanEnv(extra),
  });

  let r = run({});
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /PASS release source versions/);

  r = run({GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: `v${version}`});
  assert.equal(r.status, 0, r.stderr);

  r = run({GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: `v${version}-mismatch`});
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /does not match source version/);

  r = run({GITHUB_REF: 'refs/tags/v999.999.999'});
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /does not match source version/);

  r = run({GITHUB_REF_TYPE: 'branch', GITHUB_REF_NAME: 'main'});
  assert.equal(r.status, 0, r.stderr);
});

test('fetch helpers verify sha256 files and deterministic tree digests', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'adh-fetch-helper-'));
  try {
    writeFileSync(join(tmp, 'a.txt'), 'alpha');
    mkdirSync(join(tmp, 'sub'));
    writeFileSync(join(tmp, 'sub', 'b.txt'), 'beta');
    const expected = hash(`${hash('alpha')}  a.txt\n${hash('beta')}  sub/b.txt\n`);
    const run = (cmd) => spawnSync('bash', ['-c', `source "$1/tools/lib/fetch_common.sh" && ${cmd}`, '_', repo, tmp], {
      encoding: 'utf8', env: cleanEnv(),
    });
    let r = run('fetch_tree_sha256 "$2"');
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), expected);

    const pin = hash('alpha');
    r = run(`fetch_verify_file label "$2/a.txt" ${pin}`);
    assert.equal(r.status, 0, r.stderr);
    writeFileSync(join(tmp, 'a.txt'), 'tampered');
    r = run(`fetch_verify_file label "$2/a.txt" ${pin}`);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /sha256 mismatch for label/);

    r = run('fetch_require_sha256 label not-a-sha');
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /64-hex SHA-256/);
  } finally {
    rmSync(tmp, {recursive: true, force: true});
  }
});

test('fetch scripts fail closed on download/cache checksum mismatch and version changes', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'adh-fetch-scripts-'));
  try {
    // Download mismatch must fail before extraction/use.
    let curl = fakeCurl(join(tmp, 'd1'));
    let r = runFetch('tools/fetch_dobby.sh', ['--force'], tmp, {ADH_DOBBY_DIR: join(tmp, 'dobby-tp')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /sha256 mismatch for Dobby 1\.2 AAR/);
    assert.ok(existsSync(curl.log), 'dobby script must attempt the download');
    assert.equal(existsSync(join(tmp, 'dobby-tp', 'dobby')), false, 'mismatch must not populate cache');

    curl = fakeCurl(join(tmp, 'q1'));
    r = runFetch('tools/fetch_quickjs.sh', ['--force'], tmp, {ADH_QUICKJS_DIR: join(tmp, 'qjs-tp')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /sha256 mismatch for QuickJS-ng 0\.10\.1 tarball/);
    assert.equal(existsSync(join(tmp, 'qjs-tp', 'quickjs')), false);

    curl = fakeCurl(join(tmp, 'b1'));
    r = runFetch('tools/fetch_qbdi.sh', ['--force'], tmp,
      {ADH_QBDI_DIR: join(tmp, 'qbdi'), ADH_QBDI_JNILIBS: join(tmp, 'jni')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /sha256 mismatch for QBDI 0\.12\.1 archive/);
    assert.equal(existsSync(join(tmp, 'qbdi', 'lib', 'libQBDI.so')), false);

    // Cached files with matching version+pin must be hash-verified before reuse.
    const dobbyDir = join(tmp, 'dobby-cache', 'dobby');
    mkdirSync(join(dobbyDir, 'lib', 'arm64-v8a'), {recursive: true});
    mkdirSync(join(dobbyDir, 'include'), {recursive: true});
    writeFileSync(join(dobbyDir, 'lib', 'arm64-v8a', 'libdobby.a'), 'tampered');
    writeFileSync(join(dobbyDir, 'include', 'dobby.h'), 'tampered');
    writeFileSync(join(dobbyDir, '.adh-fetch-version'), `dobby 1.2 ${DOBBY_SHA} ${'0'.repeat(64)}\n`);
    curl = fakeCurl(join(tmp, 'd2'));
    r = runFetch('tools/fetch_dobby.sh', [], tmp, {ADH_DOBBY_DIR: join(tmp, 'dobby-cache')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /cached Dobby/);
    assert.equal(existsSync(curl.log), false, 'tampered cache must fail without downloading');

    const qjsDir = join(tmp, 'qjs-cache', 'quickjs');
    mkdirSync(qjsDir, {recursive: true});
    for (const f of ['quickjs.c', 'quickjs.h', 'cutils.c']) writeFileSync(join(qjsDir, f), 'tampered');
    writeFileSync(join(qjsDir, '.adh-fetch-version'), `quickjs 0.10.1 ${QUICKJS_SHA} ${'0'.repeat(64)}\n`);
    curl = fakeCurl(join(tmp, 'q2'));
    r = runFetch('tools/fetch_quickjs.sh', [], tmp, {ADH_QUICKJS_DIR: join(tmp, 'qjs-cache')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /cached QuickJS-ng/);
    assert.equal(existsSync(curl.log), false);

    const qbdiDir = join(tmp, 'qbdi-cache');
    mkdirSync(join(qbdiDir, 'include', 'QBDI'), {recursive: true});
    mkdirSync(join(qbdiDir, 'lib'), {recursive: true});
    writeFileSync(join(qbdiDir, 'include', 'QBDI', 'VM.h'), 'tampered');
    writeFileSync(join(qbdiDir, 'lib', 'libQBDI.so'), 'tampered');
    writeFileSync(join(qbdiDir, '.adh-fetch-version'), `qbdi 0.12.1 ${QBDI_SHA} ${'0'.repeat(64)}\n`);
    curl = fakeCurl(join(tmp, 'b2'));
    r = runFetch('tools/fetch_qbdi.sh', [], tmp,
      {ADH_QBDI_DIR: qbdiDir, ADH_QBDI_JNILIBS: join(tmp, 'jni2')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /cached QBDI/);
    assert.equal(existsSync(curl.log), false);

    // A requested version change must not reuse an older cache entry.
    const oldCache = join(tmp, 'old-cache', 'dobby');
    mkdirSync(join(oldCache, 'lib', 'arm64-v8a'), {recursive: true});
    mkdirSync(join(oldCache, 'include'), {recursive: true});
    writeFileSync(join(oldCache, 'lib', 'arm64-v8a', 'libdobby.a'), 'old');
    writeFileSync(join(oldCache, 'include', 'dobby.h'), 'old');
    writeFileSync(join(oldCache, '.adh-fetch-version'), `dobby 1.1 ${'1'.repeat(64)} ${'2'.repeat(64)}\n`);
    curl = fakeCurl(join(tmp, 'd3'));
    r = runFetch('tools/fetch_dobby.sh', [], tmp, {ADH_DOBBY_DIR: join(tmp, 'old-cache')}, curl);
    assert.notEqual(r.status, 0, 'fake download body still fails the pinned checksum');
    assert.match(r.stderr, /sha256 mismatch for Dobby 1\.2 AAR/);
    assert.ok(existsSync(curl.log), 'version change must trigger a refetch');
  } finally {
    rmSync(tmp, {recursive: true, force: true});
  }
});

test('fetch scripts require explicit pins for unpinned versions and validate cached LSPlant commits', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'adh-fetch-pins-'));
  try {
    let curl = fakeCurl(join(tmp, 'u1'));
    let r = runFetch('tools/fetch_dobby.sh', [], tmp,
      {DOBBY_VERSION: '9.9', ADH_DOBBY_DIR: join(tmp, 'tp1')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /Dobby version '9\.9' is not pinned/);
    assert.equal(existsSync(curl.log), false);

    curl = fakeCurl(join(tmp, 'u2'));
    r = runFetch('tools/fetch_quickjs.sh', [], tmp,
      {QUICKJS_VERSION: '9.9', ADH_QUICKJS_DIR: join(tmp, 'tp2')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /QuickJS-ng version '9\.9' is not pinned/);
    assert.equal(existsSync(curl.log), false);

    curl = fakeCurl(join(tmp, 'u3'));
    r = runFetch('tools/fetch_qbdi.sh', [], tmp,
      {QBDI_VERSION: '9.9', ADH_QBDI_DIR: join(tmp, 'tp3'), ADH_QBDI_JNILIBS: join(tmp, 'jni3')}, curl);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /QBDI version '9\.9' is not pinned/);
    assert.equal(existsSync(curl.log), false);

    r = runFetch('tools/fetch_lsplant.sh', [], tmp,
      {LSPLANT_VERSION: 'v9.9', ADH_LSPLANT_DIR: join(tmp, 'lsplant-unpinned')});
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /LSPlant version 'v9\.9' is not pinned; set LSPLANT_COMMIT/);

    // A cached checkout whose git HEADs do not match the pinned commits must fail closed.
    const lsp = join(tmp, 'lsplant-cache');
    mkdirSync(join(lsp, 'lsplant', 'src', 'main', 'jni', 'external', 'dex_builder', 'external', 'parallel_hashmap', 'parallel_hashmap'), {recursive: true});
    writeFileSync(join(lsp, 'lsplant', 'src', 'main', 'jni', 'lsplant.cc'), '');
    writeFileSync(join(lsp, 'lsplant', 'src', 'main', 'jni', 'external', 'dex_builder', 'dex_builder.cc'), '');
    writeFileSync(join(lsp, '.adh-fetch-version'),
      `lsplant v6.4 ${LS_PINS.parent} ${LS_PINS.dexBuilder} ${LS_PINS.parallelHashmap}\n`);
    r = runFetch('tools/fetch_lsplant.sh', [], tmp, {ADH_LSPLANT_DIR: lsp});
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /cached LSPlant checkout does not match pinned commits/);

    for (const script of ['tools/fetch_dobby.sh', 'tools/fetch_qbdi.sh', 'tools/fetch_quickjs.sh', 'tools/fetch_lsplant.sh']) {
      r = runFetch(script, ['--help'], tmp);
      assert.equal(r.status, 0, `${script} --help: ${r.stderr}`);
    }
  } finally {
    rmSync(tmp, {recursive: true, force: true});
  }
});

test('workflows keep top-level read permissions, restrict write to publish jobs, and do not persist checkout credentials', () => {
  for (const rel of ['.github/workflows/release.yml', '.github/workflows/cli-release.yml', '.github/workflows/host.yml', '.github/workflows/cli-component.yml']) {
    const text = read(rel);
    const lines = text.split(/\r?\n/);
    let inJobs = false;
    let topPermBlock = false;
    let currentJob = '';
    let jobPermBlock = false;
    const topPerms = [];
    const jobPerms = {};
    const checkouts = [];

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const indent = raw.length - raw.trimStart().length;
      if (indent === 0) {
        inJobs = line === 'jobs:';
        currentJob = '';
        jobPermBlock = false;
        topPermBlock = line === 'permissions:';
        if (line !== 'jobs:' && line !== 'permissions:') topPermBlock = false;
        continue;
      }
      if (topPermBlock) {
        topPerms.push(line);
        continue;
      }
      if (inJobs) {
        if (indent === 2 && /^[A-Za-z0-9_-]+:\s*$/.test(line)) {
          currentJob = line.slice(0, -1);
          jobPerms[currentJob] = [];
          jobPermBlock = false;
          continue;
        }
        if (currentJob && indent === 4) {
          jobPermBlock = line === 'permissions:';
          continue;
        }
        if (currentJob && jobPermBlock && indent > 4) {
          jobPerms[currentJob].push(line);
          continue;
        }
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const m = /^(\s*)- uses:\s*actions\/checkout@/.exec(lines[i]);
      if (!m) continue;
      const baseIndent = m[1].length;
      const block = [lines[i]];
      for (let j = i + 1; j < lines.length; j++) {
        const l = lines[j];
        if (!l.trim()) { block.push(l); continue; }
        const ind = l.length - l.trimStart().length;
        if (ind <= baseIndent) break;
        block.push(l);
      }
      checkouts.push({line: i + 1, text: block.join('\n')});
    }

    assert.ok(topPerms.includes('contents: read'), `${rel} must declare top-level contents: read`);
    assert.ok(!topPerms.some((p) => /^contents:\s*write\b/.test(p)), `${rel} must not grant top-level contents: write`);
    const writeJobs = [];
    for (const [job, perms] of Object.entries(jobPerms)) {
      if (perms.some((p) => /^contents:\s*write\b/.test(p))) {
        assert.match(job, /publish/, `${rel} grants contents: write to non-publish job ${job}`);
        writeJobs.push(job);
      }
    }
    if (rel.endsWith('release.yml')) {
      assert.deepEqual(writeJobs, ['publish'], `${rel} must only grant contents: write to the publish job`);
    } else {
      assert.deepEqual(writeJobs, [], `${rel} must not grant job-level contents: write`);
    }
    for (const checkout of checkouts) {
      assert.match(checkout.text, /persist-credentials:\s*false/, `${rel}:${checkout.line} checkout must set persist-credentials: false`);
    }
    assert.ok(checkouts.length > 0, `${rel} has a checkout step`);
  }
  assert.match(read('.github/workflows/release.yml'), /node tools\/check_release_versions\.mjs/);
  assert.match(read('.github/workflows/release.yml'), /GITHUB_REF_TYPE: \$\{\{ github\.ref_type \}\}/);
});

test('verify scripts use unique temp dirs, targeted agent selection, safe scope restore, and cleanup traps', () => {
  for (const rel of [
    'tools/verify_v12_rebuild.sh', 'tools/verify_v13_recover.sh', 'tools/verify_v95_dex_trycatch.sh',
    'tools/verify_v96_dex_map.sh', 'tools/verify_v04_dexparse.sh', 'tools/verify_v08_dexsearch.sh',
    'tools/verify_v08_xref.sh', 'tools/verify_v09_methodcode.sh', 'tools/verify_v02_dexrepair.sh',
  ]) {
    const text = read(rel);
    assert.doesNotMatch(text, /\/tmp\/base\.dex|\$ROOT\/_dexes|\$ROOT\/_classes\.dex/, rel);
    assert.match(text, /mktemp -d/, `${rel} must use mktemp -d`);
    assert.match(text, /trap 'rm -rf "\$[A-Z_]+"' EXIT/, `${rel} must clean its temp dir via trap`);
  }

  const v42 = read('tools/verify_v42_lsplant.sh');
  assert.match(v42, /x\.online && x\.package === 'com\.adh\.sandbox'/);
  assert.match(v42, /RESULT:SKIP/);

  for (const rel of ['tools/verify_v75_zygisk_memfd.sh', 'tools/verify_v98_injected_java_surface.sh', 'tools/verify_v102_policy.sh']) {
    const text = read(rel);
    assert.match(text, /captureScope\(/, rel);
    assert.match(text, /restoreScope\(/, rel);
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) assert.match(text, new RegExp(sig), `${rel} handles ${sig}`);
  }
  const v27 = read('tools/verify_v27_zygisk.sh');
  assert.match(v27, /__ADH_SCOPE_MISSING__/);
  assert.match(v27, /__ADH_SCOPE_READ_FAILED__/);
  assert.match(v27, /trap 'restore_scope \|\| true; exit 143' TERM/);
  assert.match(v27, /trap 'restore_scope \|\| true; exit 129' HUP/);

  for (const rel of ['tools/verify_v34_ecapture.sh', 'tools/verify_v07.sh', 'tools/verify_v07_flow.sh']) {
    const text = read(rel);
    assert.match(text, /TLS_SERVER_PID/, rel);
    assert.match(text, /kill "\$TLS_SERVER_PID"/, rel);
    assert.match(text, /reverse --remove/, rel);
    assert.match(text, /trap 'cleanup; exit 143' TERM/, rel);
    assert.doesNotMatch(text, /\/tmp\/adh_tls\.log/, rel);
  }
  const v34 = read('tools/verify_v34_ecapture.sh');
  assert.match(v34, /REMOTE_CLEANUP/);
  assert.match(read('tools/ecapture_capture.sh'), /trap cleanup_remote EXIT/);

  const v131 = read('tools/verify_v131_root_watch_mem.sh');
  assert.match(v131, /finally\s*\{/);
  assert.match(v131, /adh_watch_stop/);
  assert.match(v131, /adb\(\['shell', 'rm', '-f', lib\]\)/);
  assert.match(v131, /SIGTERM/);
});

test('scope guard distinguishes missing vs unreadable scope and verifies restores', () => {
  let disk = null;
  const writes = [];
  const root = (cmd) => {
    if (cmd.includes('if [ ! -e /data/adb/adh/scope.json ]')) {
      if (disk === null) return '__ADH_SCOPE_MISSING__\n';
      if (disk === 'NOT_FILE') return '__ADH_SCOPE_NOT_FILE__\n';
      if (disk === 'READ_FAILED') return '__ADH_SCOPE_PRESENT__\n__ADH_SCOPE_READ_FAILED__\n';
      if (disk.startsWith('RAW:')) return `__ADH_SCOPE_PRESENT__\n${disk.slice(4)}\n__ADH_SCOPE_OK__\n`;
      return `__ADH_SCOPE_PRESENT__\n${disk}\n__ADH_SCOPE_OK__\n`;
    }
    const m = /^echo (\S+) \| base64 -d > \/data\/adb\/adh\/scope\.json/.exec(cmd);
    if (m) { writes.push(m[1]); disk = m[1]; return ''; }
    throw new Error('unexpected root command: ' + cmd);
  };

  assert.deepEqual(captureScope(root), {state: 'missing', b64: ''});
  const scopeB64 = Buffer.from('{"version":1,"mode":"allowlist","packages":["com.adh.sandbox"]}').toString('base64');
  disk = scopeB64;
  assert.equal(captureScope(root).state, 'present');
  assert.equal(captureScope(root).b64, scopeB64);
  for (const bad of ['', 'NOT_FILE', 'READ_FAILED', 'RAW:not base64!']) {
    disk = bad;
    assert.equal(captureScope(root).state, 'unreadable', `state for ${JSON.stringify(bad)}`);
  }

  disk = null;
  writes.length = 0;
  let res = restoreScope(root, {state: 'missing', b64: ''});
  assert.equal(res.ok, true);
  assert.deepEqual(writes, [EMPTY_SCOPE_B64]);
  assert.equal(captureScope(root).b64, EMPTY_SCOPE_B64);

  disk = 'something-else';
  writes.length = 0;
  res = restoreScope(root, {state: 'present', b64: scopeB64});
  assert.equal(res.ok, true);
  assert.deepEqual(writes, [scopeB64]);
  assert.equal(captureScope(root).b64, scopeB64);

  writes.length = 0;
  res = restoreScope(root, {state: 'present', b64: ''});
  assert.equal(res.ok, false);
  assert.equal(writes.length, 0, 'must refuse to write an empty snapshot');

  const stubborn = (cmd) => cmd.includes('if [ ! -e /data/adb/adh/scope.json ]')
    ? '__ADH_SCOPE_PRESENT__\nOTHER\n__ADH_SCOPE_OK__\n'
    : '';
  res = restoreScope(stubborn, {state: 'present', b64: scopeB64}, {attempts: 2});
  assert.equal(res.ok, false);
  assert.match(res.detail, /readback mismatch/);
});
