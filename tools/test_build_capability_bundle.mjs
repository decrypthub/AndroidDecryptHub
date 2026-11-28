import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync,writeFileSync,mkdirSync,mkdtempSync,cpSync,realpathSync} from 'node:fs';
import {resolve,dirname,join,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';

// Build-contract integration only: Agent CMake/Gradle/companion are shims. The
// root collector uses the REAL NDK, ZIP packing/unpacking and installer chmod run
// on host-owned temporary paths. Never ADB, install an APK, or touch /data/adb.
const repo=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':(process.env.BASH||'/bin/bash');
const sdk=process.env.ANDROID_SDK_ROOT||process.env.ANDROID_HOME||(process.platform==='win32'?`${process.env.USERPROFILE}/AppData/Local/Android/Sdk`:`${process.env.HOME}/Android/Sdk`);
const ndk=process.env.ANDROID_NDK_HOME||`${sdk}/ndk/28.2.13676358`;
const ndkBin=`${ndk}/toolchains/llvm/prebuilt/${process.platform==='win32'?'windows':'linux'}-x86_64/bin`;
const compiler=`${ndkBin}/clang${process.platform==='win32'?'.exe':''}`;
const source=process.env.ADH_BUILD_CONTRACT_SOURCE||repo;
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const slash=path=>path.replaceAll('\\','/');
const quote=value=>"'"+slash(value).replaceAll("'","'\\''")+"'";
let builtBundle;
function put(path,text){mkdirSync(dirname(path),{recursive:true});writeFileSync(path,text,{mode:0o755});}
function run(root,command,env={}){
  const environment={...process.env,ADH_BUILD_DIR:slash(join(root,'agent/build')),ADH_AGENT_CONNECT_PORT:'8761',...env};
  for(const key of Object.keys(environment))if(environment[key]===undefined)delete environment[key];
  const result=spawnSync(bash,['-lc',`cd ${quote(root)} && ${command}`],{cwd:root,encoding:'utf8',timeout:60000,env:environment});
  assert.ifError(result.error);
  return result;
}
function ready(t){
  if(!existsSync(bash)||!existsSync(compiler)){t.skip('Git Bash/Linux bash or real arm64 Android NDK compiler unavailable');return false;}
  const found=spawnSync(bash,['-lc','command -v unzip'],{encoding:'utf8'});
  if(found.status!==0){t.skip('native host unzip unavailable');return false;}
  return true;
}
function fixture(){
  const parent=join(repo,'.tmp');mkdirSync(parent,{recursive:true});const root=mkdtempSync(join(parent,'build-capability-contract-'));
  const real=realpathSync(root),expected=realpathSync(parent);
  assert(real.startsWith(expected+sep)); // Before copied scripts recursively clean .stage/libs/obj.
  for(const child of ['injector/zygisk/libs','injector/zygisk/obj','injector/zygisk/.stage'])assert(!relative(real,resolve(root,child)).startsWith('..'));
  for(const name of ['build_agent.sh','build_root_watch.sh','build_zygisk.sh'])put(join(root,'tools',name),readFileSync(join(source,'tools',name),'utf8'));
  mkdirSync(join(root,'tools/native'),{recursive:true});cpSync(join(repo,'tools/native/root_watch.c'),join(root,'tools/native/root_watch.c'));
  cpSync(join(source,'injector/zygisk/module'),join(root,'injector/zygisk/module'),{recursive:true});
  put(join(root,'injector/zygisk/module/module.prop'),'id=adh\nversion=v0.0.1\n');
  put(join(root,'agent/src/bootstrap/agent_internal.h'),'#define AGENT_VER "0.0.1"\n');
  put(join(root,'agent/CMakeLists.txt'),'# contract fixture; Agent build is shimmed\n');
  put(join(root,'tools/check_release_versions.mjs'),'// Version coherence is tested by its production gate, not this transport/packing fixture.\n');
  put(join(root,'LICENSE'),'fixture-license\n');put(join(root,'NOTICE'),'fixture-notice\n');put(join(root,'third_party_licenses/fixture'),'fixture\n');
  for(const file of ['toolchain.cmake','ninja','strip'])put(join(root,'bin',file),'#!/usr/bin/env bash\nexit 0\n');
  put(join(root,'bin/readelf'),`#!/usr/bin/env bash
if [[ "$*" == *--dyn-syms* ]]; then
  printf '%s\\n' '0: 0 0 FUNC GLOBAL DEFAULT 1 adh_agent_start' '0: 0 0 FUNC GLOBAL DEFAULT 1 adh_agent_set_package' '0: 0 0 FUNC GLOBAL DEFAULT 1 JNI_OnLoad' '0: 0 0 FUNC GLOBAL DEFAULT 1 zygisk_module_entry' '0: 0 0 FUNC GLOBAL DEFAULT 1 zygisk_companion_entry'
fi
`);
  put(join(root,'bin/cmake'),`#!/usr/bin/env bash
set -eu
if [ "$1" = --build ]; then printf 'agent-contract-fixture' > "$2/libadh_agent.so"; exit 0; fi
printf '%s\\n' "$@" >> ${quote(join(root,'cmake-args.txt'))}
while [ "$#" -gt 0 ]; do if [ "$1" = -B ]; then shift; mkdir -p "$1"; fi; shift; done
`);
  put(join(root,'tools/lib/env.sh'),`ROOT=${quote(root)}
SDK=${quote(join(root,'sdk'))}
NDK=${quote(join(root,'ndk'))}
ABI=arm64-v8a
CMAKE=${quote(join(root,'bin/cmake'))}
NINJA=${quote(join(root,'bin/ninja'))}
TOOLCHAIN=${quote(join(root,'bin/toolchain.cmake'))}
ADH_NDK_TOOLCHAIN="$TOOLCHAIN"
ADH_NDK_STRIP=${quote(join(root,'bin/strip'))}
ADH_NDK_BIN=${quote(ndkBin)}
READELF=${quote(join(root,'bin/readelf'))}
export ROOT SDK NDK ABI CMAKE NINJA TOOLCHAIN ADH_NDK_TOOLCHAIN ADH_NDK_STRIP ADH_NDK_BIN READELF
`);
  put(join(root,'sdk/build-tools/99/apksigner'),`#!/usr/bin/env bash\nprintf 'Signer #1 certificate SHA-256 digest: ${'b'.repeat(64)}\\n'\n`);
  put(join(root,'device/gradlew'),`#!/usr/bin/env bash
set -eu
printf '%s\\n' "$@" >> ${quote(join(root,'gradle-args.txt'))}
case "$*" in
  *:manager:assembleDebug*) mkdir -p manager/build/outputs/apk/debug; printf 'manager-fixture' > manager/build/outputs/apk/debug/manager-debug.apk ;;
  *:daemon:assembleDebug*)
    actual="$(sha256sum ${quote(join(root,'agent/build/adh-root-watch'))} | awk '{print $1}')"
    pin=''; for arg in "$@"; do case "$arg" in -PadhRootWatchSha256=*) pin="\${arg#*=}" ;; esac; done
    [ "$pin" = "$actual" ] || { echo 'collector pin missing or not the exact built binary' >&2; exit 43; }
    mkdir -p daemon/build/outputs/apk/debug; printf 'daemon-fixture' > daemon/build/outputs/apk/debug/daemon-debug.apk ;;
esac
`);
  put(join(root,'ndk/ndk-build'),`#!/usr/bin/env bash
set -eu
mkdir -p ${quote(join(root,'injector/zygisk/libs/arm64-v8a'))}
printf 'companion-fixture' > ${quote(join(root,'injector/zygisk/libs/arm64-v8a/libadh.so'))}
if [ "\${ADH_CONTRACT_MUTATE_HELPER:-0}" = 1 ]; then printf 'changed-after-pin' >> ${quote(join(root,'agent/build/adh-root-watch'))}; fi
`);
  mkdirSync(join(root,'agent/build'),{recursive:true});
  put(join(root,'agent/build/CMakeCache.txt'),'ADH_AGENT_LOCAL_RUNTIME:BOOL=OFF\nADH_AGENT_LEGACY_TCP:BOOL=ON\n');
  // Newer-than-source cached .so proves packaging must still reconfigure.
  put(join(root,'agent/build/libadh_agent.so'),'old-legacy-cache');
  return root;
}
function entry(zip,name){
  const bytes=readFileSync(zip),end=bytes.lastIndexOf(Buffer.from([0x50,0x4b,0x05,0x06]));assert(end>=0);
  let cursor=bytes.readUInt32LE(end+16);
  while(bytes.readUInt32LE(cursor)===0x02014b50){
    const length=bytes.readUInt16LE(cursor+28),extra=bytes.readUInt16LE(cursor+30),comment=bytes.readUInt16LE(cursor+32),file=bytes.subarray(cursor+46,cursor+46+length).toString('utf8');
    if(file===name){const local=bytes.readUInt32LE(cursor+42),start=local+30+bytes.readUInt16LE(local+26)+bytes.readUInt16LE(local+28),compressed=bytes.subarray(start,start+bytes.readUInt32LE(cursor+20));return bytes.readUInt16LE(cursor+10)===8?inflateRawSync(compressed):compressed;}
    cursor+=46+length+extra+comment;
  }
  assert.fail(`ZIP entry missing: ${name}`);
}

test('CMake poison cache is overwritten explicitly; compatibility is opt-in, invalid modes fail closed',t=>{
  if(!ready(t))return;const root=fixture();
  let result=run(root,'bash tools/build_agent.sh',{ADH_AGENT_LOCAL_RUNTIME:undefined,ADH_AGENT_LEGACY_TCP:undefined});
  assert.equal(result.status,0,result.stdout+result.stderr);
  let args=readFileSync(join(root,'cmake-args.txt'),'utf8');assert.match(args,/-DADH_AGENT_LOCAL_RUNTIME=ON/);assert.match(args,/-DADH_AGENT_LEGACY_TCP=OFF/);
  result=run(root,'bash tools/build_agent.sh',{ADH_AGENT_LOCAL_RUNTIME:'OFF',ADH_AGENT_LEGACY_TCP:'ON'});assert.equal(result.status,0,result.stderr);
  args=readFileSync(join(root,'cmake-args.txt'),'utf8');assert.match(args,/-DADH_AGENT_LOCAL_RUNTIME=OFF/);assert.match(args,/-DADH_AGENT_LEGACY_TCP=ON/);
  const before=args;result=run(root,'bash tools/build_agent.sh',{ADH_AGENT_LOCAL_RUNTIME:'ON',ADH_AGENT_LEGACY_TCP:'guess'});assert.equal(result.status,2);assert.equal(readFileSync(join(root,'cmake-args.txt'),'utf8'),before);
  result=run(root,'bash tools/build_zygisk.sh',{ADH_AGENT_CONNECT_PORT:'28761'});assert.equal(result.status,2);assert.match(result.stdout+result.stderr,/custom-port Agents are fixture-only/);
});

test('real NDK helper is the daemon SHA pin, ZIP entry and installer requests executable permissions',t=>{
  if(!ready(t))return;const root=fixture();
  const result=run(root,'bash tools/build_zygisk.sh',{ADH_AGENT_LOCAL_RUNTIME:'ON',ADH_AGENT_LEGACY_TCP:'OFF'});assert.equal(result.status,0,result.stdout+result.stderr);
  assert.match(readFileSync(join(root,'cmake-args.txt'),'utf8'),/-DADH_AGENT_LOCAL_RUNTIME=ON/);
  const helper=readFileSync(join(root,'agent/build/adh-root-watch'));assert.equal(helper.subarray(0,4).toString('hex'),'7f454c46');assert.equal(helper.readUInt16LE(18),183);
  assert.match(readFileSync(join(root,'gradle-args.txt'),'utf8'),new RegExp(`-PadhRootWatchSha256=${sha(helper)}`));
  const zip=join(root,'injector/zygisk/dist/adh-zygisk.zip');assert.equal(sha(entry(zip,'bin/adh-root-watch')),sha(helper));builtBundle={zip,hash:sha(helper)};
  const install=join(root,'installed'),tmp=join(root,'installer-temp'),scope=join(root,'protected-device-scope.json');mkdirSync(install);mkdirSync(tmp);put(scope,'{"packages":["untouched.fixture"]}\n');const original=sha(readFileSync(scope));
  const wrapper=join(root,'install-host-fixture.sh');put(wrapper,`#!/usr/bin/env bash
set -euo pipefail
ZIPFILE=${quote(zip)}
MODPATH=${quote(install)}
TMPDIR=${quote(tmp)}
BOOTMODE=false
ui_print(){ printf '%s\\n' "$*"; }
abort(){ printf '%s\\n' "$*" >&2; exit 90; }
set_perm_recursive(){ find "$1" -type d -exec chmod "$4" {} +; find "$1" -type f -exec chmod "$5" {} +; }
set_perm(){ chmod "$4" "$1"; printf 'PERM %s %s\\n' "$1" "$4"; }
sh(){ [ "$1" = "$MODPATH/init-scope.sh" ] || abort 'unexpected shell execution'; printf 'SCOPE_INIT_NOT_EXECUTED_ON_HOST\\n'; }
source ${quote(join(root,'injector/zygisk/module/customize.sh'))}
${process.platform==='win32'?"printf 'WINDOWS_ELF_EXEC_BIT_NOT_A_POSIX_PROOF\\n'":"[ -x \"$MODPATH/bin/adh-root-watch\" ] || abort 'installed collector is not executable'"}
`);
  const installed=run(root,`bash ${quote(wrapper)}`);assert.equal(installed.status,0,installed.stdout+installed.stderr);assert.match(installed.stdout,/PERM .*bin\/adh-root-watch 0755/);assert.match(installed.stdout,/SCOPE_INIT_NOT_EXECUTED_ON_HOST/);
  assert.equal(sha(readFileSync(join(install,'bin/adh-root-watch'))),sha(helper));assert.equal(sha(readFileSync(scope)),original);
  t.diagnostic(JSON.stringify({helper:slash(join(root,'agent/build/adh-root-watch')),sha256:sha(helper),zip:slash(zip),installedHelper:slash(join(install,'bin/adh-root-watch')),scopeUnchanged:true}));
});

test('collector mutation after daemon pin is rejected before packaging',t=>{
  if(!ready(t))return;const root=fixture();
  const result=run(root,'bash tools/build_zygisk.sh',{ADH_AGENT_LOCAL_RUNTIME:'ON',ADH_AGENT_LEGACY_TCP:'OFF',ADH_CONTRACT_MUTATE_HELPER:'1'});
  assert.notEqual(result.status,0);assert.match(result.stdout+result.stderr,/packaged root collector differs/);assert.equal(existsSync(join(root,'injector/zygisk/dist/adh-zygisk.zip')),false);
});

test('installer makes the fixed ELF 0755 on a private local POSIX filesystem',t=>{
  if(process.platform!=='win32'){t.skip('native POSIX chmod/execute-bit already asserted by the host installer test');return;}
  if(!builtBundle){t.skip('bundle prerequisite unavailable; previous contract test reports the cause');return;}
  const available=spawnSync('wsl.exe',['--exec','/bin/sh','-c','command -v unzip && command -v sha256sum && command -v stat'],{encoding:'utf8',timeout:20000});
  if(available.error||available.status!==0){t.skip('WSL POSIX filesystem/unzip unavailable; Windows only proves the real set_perm(0755) call, not Android mode');return;}
  const mapped=spawnSync('wsl.exe',['--exec','wslpath','-u',slash(builtBundle.zip)],{encoding:'utf8',timeout:20000});assert.equal(mapped.status,0,mapped.stderr);
  const script=`set -eu
root=$(mktemp -d /tmp/adh-installer-contract.XXXXXXXX)
case "$root" in /tmp/adh-installer-contract.*) ;; *) exit 91 ;; esac
ZIPFILE="$1"; MODPATH="$root/module"; TMPDIR="$root/temp"; BOOTMODE=false
mkdir -p "$MODPATH" "$TMPDIR"
unzip -p "$ZIPFILE" customize.sh > "$root/customize.sh"
ui_print(){ printf '%s\\n' "$*"; }
abort(){ printf '%s\\n' "$*" >&2; exit 90; }
set_perm_recursive(){ find "$1" -type d -exec chmod "$4" {} +; find "$1" -type f -exec chmod "$5" {} +; }
set_perm(){ chmod "$4" "$1"; }
sh(){ [ "$1" = "$MODPATH/init-scope.sh" ] || abort 'unexpected shell execution'; }
. "$root/customize.sh"
[ "$(stat -c %a "$MODPATH/bin/adh-root-watch")" = 755 ]
[ -x "$MODPATH/bin/adh-root-watch" ]
printf 'POSIX_MODE=755\\n'; sha256sum "$MODPATH/bin/adh-root-watch"
`;
  const result=spawnSync('wsl.exe',['--exec','/bin/sh','-c',script,'adh-host-install',mapped.stdout.trim()],{encoding:'utf8',timeout:30000});
  assert.ifError(result.error);assert.equal(result.status,0,result.stdout+result.stderr);assert.match(result.stdout,/POSIX_MODE=755/);assert(result.stdout.includes(builtBundle.hash));
  t.diagnostic(result.stdout.trim().split(/\r?\n/).slice(-2).join(' | '));
});
