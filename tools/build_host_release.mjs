// Windows Host distribution: no checkout, npm install or Python installation required.
import {cpSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync, statSync} from 'node:fs';
import {resolve, dirname, join, relative, isAbsolute, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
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

function main() {
  assert.equal(process.platform, 'win32', 'this builder produces the Windows x64 distribution');
  assert.equal(process.arch, 'x64');
  assert.equal(Number(process.versions.node.split('.')[0]), 24, 'release Node must be version 24');
  const args = process.argv.slice(2);
  const option = name => { const i = args.indexOf(name); assert(i >= 0 && args[i + 1], `missing ${name}`); return resolve(args[i + 1]); };
  const out = option('--out'), cli = option('--cli'), adbDir = option('--adb-dir');
  const pythonLicense = option('--python-license'), pyinstallerLicense = option('--pyinstaller-license');
  const pkg = JSON.parse(readFileSync(join(repo, 'daemon/package.json'), 'utf8'));
  const lock = JSON.parse(readFileSync(join(repo, 'daemon/package-lock.json'), 'utf8'));
  const version = pkg.version;
  const name = `adh-host-v${version}-windows-x64`;
  const stage = ownedChild(out, name);
  assert(!existsSync(stage), `release stage already exists; refuse overwrite: ${stage}`);
  for (const file of [cli, join(repo, 'daemon/public/index.html'), join(adbDir, 'adb.exe')]) assert(existsSync(file), `missing ${file}`);
  mkdirSync(stage, {recursive: true});
  for (const folder of ['daemon', 'runtime', 'bin', 'licenses']) mkdirSync(join(stage, folder));
  cpSync(join(repo, 'daemon/src'), join(stage, 'daemon/src'), {recursive: true});
  cpSync(join(repo, 'daemon/public'), join(stage, 'daemon/public'), {recursive: true});
  cpSync(join(repo, 'shared'), join(stage, 'shared'), {recursive: true});
  // npm lifecycle scripts intentionally do not belong in a prebuilt runtime distribution.
  const runtimePkg = {...pkg, scripts: {start: 'node --env-file-if-exists=.env.local src/index.ts'}};
  delete runtimePkg.devDependencies;
  writeFileSync(join(stage, 'daemon/package.json'), JSON.stringify(runtimePkg, null, 2) + '\n');
  copyFileSync(join(repo, 'daemon/package-lock.json'), join(stage, 'daemon/package-lock.json'));
  const dependencies = runtimePackages(pkg, lock);
  for (const dependency of dependencies) cpSync(join(repo, 'daemon/node_modules', dependency), join(stage, 'daemon/node_modules', dependency), {recursive: true, dereference: true});
  copyFileSync(process.execPath, join(stage, 'runtime/node.exe'));
  copyFileSync(cli, join(stage, 'adh.exe'));
  const cliRuntime = join(dirname(cli), '_internal');
  assert(existsSync(cliRuntime), 'CLI must use onedir packaging; do not rely on onefile TEMP extraction');
  cpSync(cliRuntime, join(stage, '_internal'), {recursive: true, dereference: true});
  copyFileSync(pythonLicense, join(stage, 'licenses/Python-LICENSE.txt'));
  copyFileSync(pyinstallerLicense, join(stage, 'licenses/PyInstaller-COPYING.txt'));
  for (const file of ['adb.exe', 'AdbWinApi.dll', 'AdbWinUsbApi.dll']) copyFileSync(join(adbDir, file), join(stage, 'bin', file));
  for (const file of ['LICENSE', 'NOTICE']) copyFileSync(join(repo, file), join(stage, file));
  cpSync(join(repo, 'third_party_licenses'), join(stage, 'licenses/components'), {recursive: true});
  for (const [source, target] of [[join(dirname(process.execPath), 'LICENSE'), 'Node-LICENSE.txt'], [join(adbDir, 'NOTICE.txt'), 'Android-platform-tools-NOTICE.txt']]) {
    assert(existsSync(source), `missing runtime license ${source}`);
    copyFileSync(source, join(stage, 'licenses', target));
  }
  const cmd = text => text.replaceAll('\n', '\r\n');
  writeFileSync(join(stage, 'start.cmd'), cmd('@echo off\nsetlocal\nset "PATH=%~dp0bin;%~dp0;%PATH%"\nif not defined ADH_DATA_DIR set "ADH_DATA_DIR=%LOCALAPPDATA%\\AndroidDecryptHub\\data"\ncd /d "%~dp0daemon"\n"%~dp0runtime\\node.exe" --env-file-if-exists=.env.local src/index.ts\nexit /b %errorlevel%\n'));
  writeFileSync(join(stage, 'cli.cmd'), cmd('@echo off\nsetlocal\nset "PATH=%~dp0bin;%~dp0;%PATH%"\ncd /d "%~dp0"\n%COMSPEC% /K\n'));
  writeFileSync(join(stage, 'README.txt'), `ADH Host ${version} — Windows x64\n\n1. Extract the entire directory, then run start.cmd. Open http://127.0.0.1:8088/.\n2. Open cli.cmd and run: adh connect 127.0.0.1:8088\n3. Connect the dedicated phone over USB and select its authenticated device in the panel.\n\nNode 24, ADB, the compiled panel and adh CLI are included. No npm/Python install is required.\nThe phone module and Manager must be the matching ${version} release. There is no old-protocol fallback.\nNew installs store data in %LOCALAPPDATA%\\AndroidDecryptHub\\data.\nExisting users: set ADH_DATA_DIR and, if used, ADH_CAPTURES_DIR to your ORIGINAL directories before launch.\nNever run two Hosts against the same data directory. The ZIP contains no credentials, captures or user configuration.\nThe phone CLI card refers to the COMPUTER terminal, not the phone browser. Custom Host ports need a matching CLI endpoint.\nThe CLI is version 0.2.1; it is independently versioned from the Host.\n\n本包解压后运行 start.cmd；另开 cli.cmd 执行 adh connect 127.0.0.1:8088。\n升级用户先设置原 ADH_DATA_DIR / ADH_CAPTURES_DIR，不要清空原数据，也不要启动两个 Host 共用同一数据库。\n手机模块/Manager 与电脑 Host 配套升级，不兼容旧协议。\n`);
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], {cwd: repo, encoding: 'utf8'});
  assert.equal(commit.status, 0);
  const manifest = {version, platform: 'windows-x64', node: process.version, cliVersion: '0.2.1', sourceCommit: commit.stdout.trim(), productionDependencies: dependencies, files: inventory(stage)};
  writeFileSync(join(stage, 'RELEASE-MANIFEST.json'), JSON.stringify(manifest, null, 2) + '\n');
  const zip = ownedChild(out, name + '.zip');
  assert(!existsSync(zip), 'refuse to overwrite published package');
  const result = spawnSync(process.execPath, [join(repo, 'tools/lib/pack_zip.mjs'), zip, stage], {stdio: 'inherit'});
  assert.equal(result.status, 0);
  const digest = createHash('sha256').update(readFileSync(zip)).digest('hex');
  writeFileSync(zip + '.sha256', `${digest}  ${name}.zip\n`);
  console.log(JSON.stringify({path: zip, bytes: statSync(zip).size, sha256: digest, files: Object.keys(manifest.files).length, dependencies}));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
