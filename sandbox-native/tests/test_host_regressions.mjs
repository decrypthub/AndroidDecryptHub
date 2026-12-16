import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';

const root=path.resolve('.');
const out=path.join(root,'sandbox-native/.wave4-glue/host');
fs.mkdirSync(out,{recursive:true});
const jdk=process.env.JAVA_HOME;
assert.ok(jdk,'JAVA_HOME is required');
const win=process.platform==='win32';
const dll=path.join(out,win?'regression.dll':'libregression.so');
let include=path.join(jdk,'include');
if (!fs.existsSync(path.join(include,'jni.h'))) {
  // Android Studio's JBR can have javac but omit JNI headers. The NDK's VM-neutral
  // jni.h has the same table ABI on x64; copy ONLY that header, not Android libc headers.
  const sdk=process.env.ANDROID_SDK_ROOT || path.join(process.env.LOCALAPPDATA,'Android/Sdk');
  const header=process.env.ADH_JNI_H || path.join(sdk,'ndk/28.2.13676358/toolchains/llvm/prebuilt',
    win?'windows-x86_64':'linux-x86_64','sysroot/usr/include/jni.h');
  include=path.join(out,'jni-include');fs.mkdirSync(include,{recursive:true});
  fs.copyFileSync(header,path.join(include,'jni.h'));
}
function run(command,args) {
  const r=spawnSync(command,args,{encoding:'utf8',windowsHide:true,timeout:60000});
  console.log(JSON.stringify({command:[command,...args],status:r.status}));
  process.stdout.write(r.stdout||'');process.stderr.write(r.stderr||'');
  assert.equal(r.status,0,r.error?.message||r.stderr);
  return r;
}
run(process.env.CC||'gcc',['-shared','-O2','-std=c11',...(win?[]:['-fPIC']),
  '-I'+include,'-I'+path.join(include,win?'win32':'linux'),
  'sandbox-native/regression_targets.c','sandbox-native/regression_jni.c','sandbox-native/tests/host_sink.c','-o',dll]);
// The Kotlin object has @JvmStatic JNI bridges; this identical-signature host facade
// avoids an Android dependency while executing the unchanged C implementations.
const facade=path.join(out,'Detection.java');
fs.writeFileSync(facade,`package com.adh.sandbox; public final class Detection {
  public static native long stackArgsProbe(); public static native long stackArgsVtableProbe();
  public static native long stackArgsOutValue(); public static native long allFfBufferAddr();
  public static native int allFfBufferChecksum(); public static native double noargDoubleReturn();
  public static native int jniNarrowAFormProbe(); public static native int jniNestedCriticalProbe();
}`);
run(path.join(jdk,'bin',win?'javac.exe':'javac'),['-encoding','UTF-8','-d',out,facade,
  'sandbox-app/app/src/main/java/com/adh/sandbox/RegressionTargets.java',
  'agent/java/com/adh/agent/AdhJavaHookBridge.java','agent/java/com/adh/agent/CryptoInputCapture.java',
  'sandbox-native/tests/RegressionHostProbe.java']);
const result=run(path.join(jdk,'bin',win?'java.exe':'java'),['-Xcheck:jni','-cp',out,'RegressionHostProbe',dll]);
assert.equal(result.stderr,'','CheckJNI/observation must not emit warnings or errors');
assert.ok(!result.stdout.includes('WARNING in native method'),'CheckJNI emitted a native warning');
console.log('PASS host regression suite (Android EFAULT, ART patch installation and multi-process DEX remain device checks)');
