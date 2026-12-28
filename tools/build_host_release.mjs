// Cross-platform prebuilt Host distribution (Windows x64, macOS arm64/x64, Linux x64/arm64):
// no repo checkout, npm install, or Python installation required.
import {chmodSync, cpSync, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync, readdirSync, statSync} from 'node:fs';
import {resolve, dirname, join, relative, isAbsolute, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function defaultCliVersion() {
  try {
    const text = readFileSync(join(repo, 'cli', 'pyproject.toml'), 'utf8');
    const match = /^\s*version\s*=\s*["']([^"']+)["']/m.exec(text);
    if (match) return match[1];
  } catch { /* fall through */ }
  return 'unknown';
}

export function platformTag(platform = process.platform, arch = process.arch) {
  const osName = platform === 'win32' ? 'windows' : platform === 'darwin' ? 'darwin' : platform === 'linux' ? 'linux' : null;
  assert(osName, `unsupported host release platform: ${platform}`);
  assert(['x64', 'arm64'].includes(arch), `unsupported host release arch: ${arch}`);
  return `${osName}-${arch}`;
}

export function runtimePackages(pkg, lock) {
  const result = new Set();
  const visit = name => {
    assert.match(name, /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i);
    if (result.has(name)) return;
    const entry = lock.packages[`node_modules/${name}`];
    assert(entry && !entry.dev, `missing production lock entry: ${name}`);
    result.add(name);
    for (const dependency of Object.keys(entry.dependencies || {})) visit(dependency);
  };
  for (const name of Object.keys(pkg.dependencies || {})) visit(name);
  return [...result].sort();
}

export function ownedChild(parent, child) {
  const root = resolve(parent), target = resolve(parent, child);
  const rel = relative(root, target);
  assert(rel && rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel), 'path outside release directory');
  return target;
}

function copyDereferenced(src, dest, ancestors = new Set()) {
  const st = lstatSync(src);
  const actual = st.isSymbolicLink() ? realpathSync(src) : src;
  const ast = st.isSymbolicLink() ? statSync(actual) : st;
  if (ast.isDirectory()) {
    const canon = realpathSync(actual);
    if (ancestors.has(canon)) return;
    const nextAncestors = new Set(ancestors);
    nextAncestors.add(canon);
    mkdirSync(dest, {recursive: true});
    for (const name of readdirSync(actual)) {
      copyDereferenced(join(actual, name), join(dest, name), nextAncestors);
    }
    return;
  }
  copyFileSync(actual, dest);
  if (process.platform !== 'win32') chmodSync(dest, ast.mode & 0o777);
}

export function inventory(root) {
  const files = {};
  const walk = dir => {
    for (const entry of readdirSync(dir, {withFileTypes: true})) {
      const path = join(dir, entry.name);
      assert(!entry.isSymbolicLink(), `release must not contain links: ${path}`);
      if (entry.isDirectory()) walk(path);
      else {
        const key = relative(root, path).replaceAll('\\', '/');
        assert(!/(^|\/)(\.env[^/]*|captures|adhd-data|capture-history\.sqlite|\.git)(\/|$)/i.test(key), `private data in release: ${key}`);
        files[key] = {bytes: statSync(path).size, sha256: createHash('sha256').update(readFileSync(path)).digest('hex')};
      }
    }
  };
  walk(root);
  return files;
}

export function hostReadme(version, candidate = false, target = 'windows-x64', cliVersion = defaultCliVersion()) {
  const isWin = target.startsWith('windows-');
  const startCmd = isWin ? 'start.cmd' : './start.sh';
  const cliShell = isWin ? 'cli.cmd' : './cli.sh';
  const dataDefault = isWin ? '%LOCALAPPDATA%\\AndroidDecryptHub\\data' : '$HOME/.local/share/android-decrypt-hub/data';
  const lanArgs = isWin
    ? JSON.stringify({action: 'connect', transport: 'lan', address: 'PHONE_IP', port: 8762}).replaceAll('"', '\\"')
    : JSON.stringify({action: 'connect', transport: 'lan', address: 'PHONE_IP', port: 8762});
  const quotedLan = isWin ? `"${lanArgs}"` : `'${lanArgs}'`;
  return `ADH Host ${version} — ${target}${candidate ? '\nLocal candidate — not publicly released; no new real-device acceptance.' : ''}

1. Extract the entire directory, then run ${startCmd} (or run \`adh host start\` from ${cliShell}). There is no browser console; use the CLI or an MCP client.
2. Open ${cliShell} and run:
   adh connect 127.0.0.1:8088
   adh doctor
3. On the matching phone Manager, enable LAN debugging on a trusted network and note its numeric IP and port (or connect USB ADB).
4. In the COMPUTER ${cliShell} terminal (replace PHONE_IP with that phone address):
   adh run devices --arguments ${quotedLan} --json
   adh tasks get OPERATION_ID --include-result --json
   Wait for the SAME operation to reach state=succeeded with a LAN connectionId. queued/running is not success.

adh connect points to the COMPUTER Host HTTP endpoint, never the phone Device port.
Phone LAN first contact requires no USB/ADB, pairing code, computer approval or public-key enrollment.
Any client that can reach the enabled phone port can debug it; TLS encrypts traffic but does not independently authenticate first contact.
Disable LAN debugging to close the listener and existing LAN streams. Unknown effects are not replayed.

Node 24, optional USB ADB adapter (when bundled), and adh CLI (${cliVersion}) are included. No npm/Python install is required.
The phone module, Manager, Device Daemon and Host must be the matching ${version} candidate/release (Binder24, adh.device/1 lan-open). No old-protocol fallback.
New installs store data in ${dataDefault}.
Existing users: set ADH_DATA_DIR and, if used, ADH_CAPTURES_DIR to your ORIGINAL directories before launch.
Never run two Hosts against the same data directory. The ZIP contains no credentials, captures or user configuration.
For LAN-only use, set ADH_LAN_ONLY=1 before launching; this disables the ADB watcher, socket and adapter.
The included CLI is independently versioned ${cliVersion}, built from source.

本包先启动电脑 Host（运行 ${startCmd} 或 \`adh host start\`），再在电脑 ${cliShell} 执行上述 connect / doctor / run / tasks；不将 adh connect 指向手机。
手机模块更新与 Manager 安装见配套发布说明；需要现有支持的 root/Zygisk 环境，不能仅靠 CLI 安装获得手机 Agent。
升级前私下保留原包和原数据；不清空数据、暂停位或 unknown，不让双 Host 共用数据库。
`;
}

function main() {
  const target = platformTag(process.platform, process.arch);
  const isWin = process.platform === 'win32';
  assert.equal(Number(process.versions.node.split('.')[0]), 24, 'release Node must be version 24');
  const args = process.argv.slice(2);
  const candidate = args.includes('--candidate');
  const opt = (name, required = true) => {
    const i = args.indexOf(name);
    if (i < 0 || !args[i + 1]) {
      assert(!required, `missing ${name}`);
      return null;
    }
    return args[i + 1];
  };
  const out = resolve(opt('--out'));
  const cli = resolve(opt('--cli'));
  const adbDirRaw = opt('--adb-dir', isWin);
  const adbDir = adbDirRaw ? resolve(adbDirRaw) : null;
  const pythonLicense = resolve(opt('--python-license'));
  const pyinstallerLicense = resolve(opt('--pyinstaller-license'));
  const cliVersion = opt('--cli-version', false) || defaultCliVersion();

  const pkg = JSON.parse(readFileSync(join(repo, 'daemon/package.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(repo, 'daemon/package-lock.json'), 'utf8'));
  const version = pkg.version;
  const name = `adh-host-v${version}-${target}`;
  const stage = ownedChild(out, name);
  assert(!existsSync(stage), `release stage already exists; refuse overwrite: ${stage}`);
  assert(existsSync(cli), `missing ${cli}`);
  if (isWin) assert(adbDir && existsSync(join(adbDir, 'adb.exe')), `missing adb.exe in ${adbDir}`);

  mkdirSync(stage, {recursive: true});
  for (const folder of ['daemon', 'runtime', 'bin', 'licenses']) mkdirSync(join(stage, folder));
  cpSync(join(repo, 'daemon/src'), join(stage, 'daemon/src'), {recursive: true});
  cpSync(join(repo, 'shared'), join(stage, 'shared'), {recursive: true});
  // npm lifecycle scripts intentionally do not belong in a prebuilt runtime distribution.
  const runtimePkg = {...pkg, scripts: {start: 'node --env-file-if-exists=.env.local src/index.ts'}};
  delete runtimePkg.devDependencies;
  writeFileSync(join(stage, 'daemon/package.json'), JSON.stringify(runtimePkg, null, 2) + '\n');
  copyFileSync(join(repo, 'daemon/package-lock.json'), join(stage, 'daemon/package-lock.json'));
  const dependencies = runtimePackages(pkg, lock);
  for (const dependency of dependencies) {
    cpSync(join(repo, 'daemon/node_modules', dependency), join(stage, 'daemon/node_modules', dependency), {recursive: true, dereference: true});
  }

  const nodeDest = join(stage, 'runtime', isWin ? 'node.exe' : 'node');
  copyFileSync(process.execPath, nodeDest);
  const cliDest = join(stage, isWin ? 'adh.exe' : 'adh');
  copyFileSync(cli, cliDest);
  if (!isWin) {
    chmodSync(nodeDest, 0o755);
    chmodSync(cliDest, 0o755);
  }
  const cliRuntime = join(dirname(cli), '_internal');
  assert(existsSync(cliRuntime), 'CLI must use onedir packaging; do not rely on onefile TEMP extraction');
  copyDereferenced(cliRuntime, join(stage, '_internal'));
  copyFileSync(pythonLicense, join(stage, 'licenses/Python-LICENSE.txt'));
  copyFileSync(pyinstallerLicense, join(stage, 'licenses/PyInstaller-COPYING.txt'));

  if (adbDir) {
    if (isWin) {
      for (const file of ['adb.exe', 'AdbWinApi.dll', 'AdbWinUsbApi.dll']) copyFileSync(join(adbDir, file), join(stage, 'bin', file));
    } else if (existsSync(join(adbDir, 'adb'))) {
      copyFileSync(join(adbDir, 'adb'), join(stage, 'bin/adb'));
      chmodSync(join(stage, 'bin/adb'), 0o755);
    }
    const adbNotice = join(adbDir, 'NOTICE.txt');
    if (existsSync(adbNotice)) copyFileSync(adbNotice, join(stage, 'licenses/Android-platform-tools-NOTICE.txt'));
  }

  for (const file of ['LICENSE', 'NOTICE']) copyFileSync(join(repo, file), join(stage, file));
  cpSync(join(repo, 'third_party_licenses'), join(stage, 'licenses/components'), {recursive: true});

  const nodeLicenseCandidates = [
    join(dirname(process.execPath), 'LICENSE'),
    join(dirname(process.execPath), '..', 'LICENSE'),
    join(dirname(process.execPath), '..', 'share', 'doc', 'node', 'LICENSE'),
  ];
  const nodeLicense = nodeLicenseCandidates.find(p => existsSync(p));
  if (isWin) assert(nodeLicense, 'missing Node LICENSE');
  if (nodeLicense) copyFileSync(nodeLicense, join(stage, 'licenses/Node-LICENSE.txt'));

  if (isWin) {
    const cmd = text => text.replaceAll('\n', '\r\n');
    writeFileSync(join(stage, 'start.cmd'), cmd('@echo off\nsetlocal\nset "PATH=%~dp0bin;%~dp0;%PATH%"\nif not defined ADH_DATA_DIR set "ADH_DATA_DIR=%LOCALAPPDATA%\\AndroidDecryptHub\\data"\ncd /d "%~dp0daemon"\n"%~dp0runtime\\node.exe" --env-file-if-exists=.env.local src/index.ts\nexit /b %errorlevel%\n'));
    writeFileSync(join(stage, 'cli.cmd'), cmd('@echo off\nsetlocal\nset "PATH=%~dp0bin;%~dp0;%PATH%"\ncd /d "%~dp0"\n%COMSPEC% /K\n'));
  } else {
    const startSh = join(stage, 'start.sh');
    const cliSh = join(stage, 'cli.sh');
    writeFileSync(startSh, '#!/usr/bin/env bash\nset -euo pipefail\nDIR="$(cd "$(dirname "$0")" && pwd)"\nexport PATH="$DIR/bin:$DIR:$PATH"\nexport ADH_DATA_DIR="${ADH_DATA_DIR:-$HOME/.local/share/android-decrypt-hub/data}"\ncd "$DIR/daemon"\nexec "$DIR/runtime/node" --env-file-if-exists=.env.local src/index.ts\n');
    writeFileSync(cliSh, '#!/usr/bin/env bash\nset -euo pipefail\nDIR="$(cd "$(dirname "$0")" && pwd)"\nexport PATH="$DIR/bin:$DIR:$PATH"\nexport ADH_HOST_DIR="$DIR"\nif [ "$#" -gt 0 ]; then exec "$DIR/adh" "$@"; fi\nexec "${SHELL:-/bin/bash}" -i\n');
    chmodSync(startSh, 0o755);
    chmodSync(cliSh, 0o755);
  }

  writeFileSync(join(stage, 'README.txt'), hostReadme(version, candidate, target, cliVersion));
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], {cwd: repo, encoding: 'utf8'});
  assert.equal(commit.status, 0);
  const manifest = {version, candidate, platform: target, node: process.version, cliVersion, sourceCommit: commit.stdout.trim(), productionDependencies: dependencies, files: inventory(stage)};
  writeFileSync(join(stage, 'RELEASE-MANIFEST.json'), JSON.stringify(manifest, null, 2) + '\n');
  const zip = ownedChild(out, name + '.zip');
  assert(!existsSync(zip), 'refuse to overwrite published package');
  const result = spawnSync(process.execPath, [join(repo, 'tools/lib/pack_zip.mjs'), zip, stage], {stdio: 'inherit'});
  assert.equal(result.status, 0);
  const digest = createHash('sha256').update(readFileSync(zip)).digest('hex');
  writeFileSync(zip + '.sha256', `${digest}  ${name}.zip\n`);
  console.log(JSON.stringify({path: zip, platform: target, bytes: statSync(zip).size, sha256: digest, files: Object.keys(manifest.files).length, dependencies}));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
