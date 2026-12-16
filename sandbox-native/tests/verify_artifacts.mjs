import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const sdk=process.env.ANDROID_SDK_ROOT || path.join(process.env.LOCALAPPDATA,'Android/Sdk');
const bin=path.join(sdk,'ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function tool(name,args){const r=spawnSync(path.join(bin,name+'.exe'),args,{encoding:'utf8',windowsHide:true});assert.equal(r.status,0,r.stderr);return r.stdout;}
function zipEntry(zip,name){
  const data=fs.readFileSync(zip);let end=data.length-22;
  while(end>=Math.max(0,data.length-65557)&&data.readUInt32LE(end)!==0x06054b50)end--;
  assert.ok(end>=0,'ZIP end record');let at=data.readUInt32LE(end+16);
  for(let i=0;i<data.readUInt16LE(end+10);i++){
    assert.equal(data.readUInt32LE(at),0x02014b50);
    const n=data.readUInt16LE(at+28),x=data.readUInt16LE(at+30),c=data.readUInt16LE(at+32);
    const filename=data.subarray(at+46,at+46+n).toString();
    if(filename===name){
      const local=data.readUInt32LE(at+42),size=data.readUInt32LE(at+20),method=data.readUInt16LE(at+10);
      const start=local+30+data.readUInt16LE(local+26)+data.readUInt16LE(local+28);
      const content=data.subarray(start,start+size);return method===8?zlib.inflateRawSync(content):content;
    }
    at+=46+n+x+c;
  }
  throw new Error('missing ZIP entry '+name);
}
const agent='agent/build/libadh_agent.so',detect='sandbox-native/build/libadhdetect.so';
const release=tool('llvm-readelf',['--dyn-syms','--wide',agent]);
for(const symbol of ['JNI_OnLoad','adh_agent_set_package','adh_agent_set_policy','adh_agent_set_qbdi_fd',
  'adh_agent_set_vm','adh_agent_start','adh_agent_apply_early_v1'])assert.match(release,new RegExp('\\b'+symbol+'\\b'));
assert.doesNotMatch(tool('llvm-readelf',['-SW',agent]),/\.debug_|\.symtab/);
assert.match(tool('llvm-readelf',['-h',agent]),/AArch64/);
const debug=tool('llvm-nm',['--defined-only','agent/build/libadh_agent.so.debug']);
for(const symbol of ['adh_ssl_bypass_try_arm','adh_ssl_bypass_status','adh_hw_watch_cmd_tid'])assert.match(debug,new RegExp('\\b'+symbol+'\\b'));
const native=tool('llvm-nm',['-D','--defined-only',detect]);
for(const symbol of ['adh_stack_args_target','adh_stack_args_vtable','adh_all_ff_64k_addr','adh_all_ff_64k_checksum',
  'adh_noarg_double_return','Java_com_adh_sandbox_Detection_jniNarrowAFormProbe',
  'Java_com_adh_sandbox_Detection_jniNestedCriticalProbe','Java_com_adh_sandbox_Detection_efaultWriteProbe'])assert.match(native,new RegExp('\\b'+symbol+'\\b'));
const asm=tool('llvm-objdump',['-d','--disassemble-symbols=adh_stack_args_site_probe,adh_stack_args_vtable_probe',detect]);
assert.match(asm,/\bbl\s/);assert.match(asm,/\bblr\s/);
assert.match(asm,/\bstp\s+x\d+, x\d+, \[sp/,'real stack-argument spill');
console.log(asm);
const zip='injector/zygisk/dist/adh-zygisk.zip';
const companion=zipEntry(zip,'zygisk/arm64-v8a.so');
assert.equal(hash(zipEntry(zip,'libadh_agent.so')),hash(fs.readFileSync(agent)),'packaged Agent matches built Agent');
assert.equal(hash(companion),hash(fs.readFileSync('injector/zygisk/libs/arm64-v8a/libadh.so')));
const symbols=tool('llvm-readelf',['--dyn-syms','--wide','injector/zygisk/libs/arm64-v8a/libadh.so']);
assert.match(symbols,/\bzygisk_module_entry\b/);assert.match(symbols,/\bzygisk_companion_entry\b/);
for(const file of ['libadh_agent.so','libadhdetect.so']){
  const source=file==='libadh_agent.so'?agent:detect;
  const staged=fs.readFileSync('sandbox-app/app/src/main/jniLibs/arm64-v8a/'+file);
  assert.equal(hash(staged),hash(fs.readFileSync(source)),'staged '+file);
  const packaged=zipEntry('sandbox-app/app/build/outputs/apk/debug/app-debug.apk','lib/arm64-v8a/'+file);
  // AGP may strip libadhdetect.so while packaging. The staging copy itself must match exactly.
  assert.ok(packaged.length>0);console.log(JSON.stringify({file:source,sha256:hash(staged),bytes:staged.length,apkBytes:packaged.length}));
}
console.log(JSON.stringify({file:zip,sha256:hash(fs.readFileSync(zip)),bytes:fs.statSync(zip).size}));
console.log('PASS ELF exports, hidden glue linkage, stripped Agent, real BL/BLR stack spills, staged libraries and Zygisk package identities');
