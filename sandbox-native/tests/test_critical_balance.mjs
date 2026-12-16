import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';

const out=fs.mkdtempSync(path.join(os.tmpdir(),'adh-critical-balance-'));
try {
  const jdk=process.env.JAVA_HOME;
  let include=jdk&&path.join(jdk,'include');
  if(!include||!fs.existsSync(path.join(include,'jni.h'))){
    const sdk=process.env.ANDROID_SDK_ROOT||path.join(process.env.LOCALAPPDATA,'Android/Sdk');
    const header=process.env.ADH_JNI_H||path.join(sdk,'ndk/28.2.13676358/toolchains/llvm/prebuilt',process.platform==='win32'?'windows-x86_64':'linux-x86_64','sysroot/usr/include/jni.h');
    include=path.join(out,'jni');fs.mkdirSync(include);fs.copyFileSync(header,path.join(include,'jni.h'));
  }
  const exe=path.join(out,process.platform==='win32'?'probe.exe':'probe');
  for(const [cmd,args] of [[process.env.CC||'gcc',['-std=c11','-O2','-I'+include,'-I'+path.join(include,process.platform==='win32'?'win32':'linux'),'sandbox-native/tests/test_critical_balance.c','sandbox-native/regression_jni.c','sandbox-native/regression_targets.c','-o',exe]],[exe,[]]]){
    const r=spawnSync(cmd,args,{encoding:'utf8',windowsHide:true});
    console.log(JSON.stringify({command:[cmd,...args],status:r.status}));
    process.stdout.write(r.stdout||'');process.stderr.write(r.stderr||'');
    assert.equal(r.status,0,r.error?.message||r.stderr);
  }
} finally {fs.rmSync(out,{recursive:true,force:true});}
