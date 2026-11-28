"""Compile shipping translation units, not copied implementations or #include .c.

Linux/WSL is required for the actual abstract-UDS / SO_PEERCRED tests. Only
Android logging/property access and unexercised JNI/backend dependencies are
fixtures; accidentally executing a backend dependency aborts the process.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

root, out, fixture = map(Path, sys.argv[1:4])
out.mkdir(parents=True, exist_ok=True)
inc = out / 'include'
(inc / 'android').mkdir(parents=True, exist_ok=True)
(inc / 'sys').mkdir(parents=True, exist_ok=True)
(inc/'android/log.h').write_text('#define ANDROID_LOG_INFO 4\n#define ANDROID_LOG_ERROR 6\n#ifdef __cplusplus\nextern "C" {\n#endif\nint __android_log_print(int,const char*,const char*,...);\n#ifdef __cplusplus\n}\n#endif\n')
(inc/'sys/system_properties.h').write_text('#define PROP_VALUE_MAX 92\nint __system_property_get(const char*,char*);\n')
# JNI dependency surface only; the production Java capture builder/serializer
# executes against deterministic fixture strings/arrays (no copied producer).
(inc/'jni.h').write_text('''#ifndef FIXTURE_JNI_H
#define FIXTURE_JNI_H
typedef const struct JNINativeInterface *JNIEnv;
typedef const struct JNIInvokeInterface *JavaVM;
typedef void *jobject; typedef jobject jclass; typedef jobject jstring;
typedef jobject jbyteArray; typedef jobject jarray; typedef jobject jthrowable;
typedef void *jmethodID; typedef unsigned char jboolean; typedef int jint;
typedef int jsize; typedef signed char jbyte;
typedef struct { char *name; char *signature; void *fnPtr; } JNINativeMethod;
struct JNINativeInterface {
 jsize (*GetArrayLength)(JNIEnv*,jarray);
 void (*GetByteArrayRegion)(JNIEnv*,jbyteArray,jsize,jsize,jbyte*);
 const char *(*GetStringUTFChars)(JNIEnv*,jstring,jboolean*);
 void (*ReleaseStringUTFChars)(JNIEnv*,jstring,const char*);
 jint (*RegisterNatives)(JNIEnv*,jclass,const JNINativeMethod*,jint);
};
#endif
''')
src = root / 'agent/src'
names = ['bootstrap/agent_cmds.c','bootstrap/util.c','bootstrap/io.c','bootstrap/mem.c','bootstrap/mem_read.c','bootstrap/fs.c','capture/capture.c']
controller = (src/'bootstrap/runtime_control.cpp').exists()
if controller:
    names += ['bootstrap/runtime_resources.c', 'bootstrap/runtime_control.cpp', 'bootstrap/runtime_transfers.c', 'trace/paged_store.c','trace/commands.c']
local = (src/'bootstrap/runtime_local.c').exists()
if local:
    names.append('bootstrap/runtime_local.c')
flags = ['-D_GNU_SOURCE','-std=c11','-include','stdint.h','-Wno-format-truncation','-O1','-g','-I'+str(inc),'-I'+str(src)]
sanitizer = ['-fsanitize=address','-fno-omit-frame-pointer'] if os.environ.get('ADH_NATIVE_SANITIZE') == '1' else []
flags += sanitizer
if local:
    flags.append('-DADH_AGENT_LOCAL_RUNTIME=1')
capture_wire=os.environ.get('ADH_NATIVE_CAPTURE_WIRE') == '1'
if os.environ.get('ADH_NATIVE_LSPLANT') == '1' or capture_wire:
    flags += ['-DADH_HAVE_LSPLANT=1','-DADH_LSPLANT_VERSION="fixture-boundary"']
if os.environ.get('ADH_NATIVE_LEGACY_TCP','1') != '0':
    flags.append('-DADH_AGENT_LEGACY_TCP=1')
build = []

def run(command, **kwargs):
    r = subprocess.run(command, capture_output=True, text=True, **kwargs)
    record = {'command': command, 'stdout': r.stdout, 'stderr': r.stderr, 'exit': r.returncode}
    build.append(record)
    if r.returncode:
        (out/'results.json').write_text(json.dumps({'build':build,'cases':{}},ensure_ascii=False,indent=2))
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        sys.exit(r.returncode)
    return r

objects = []
jni_flags=[]
if capture_wire:
    jdk=Path(shutil.which('javac')).resolve().parent.parent
    jni_flags=['-I'+str(jdk/'include'),'-I'+str(jdk/'include/linux')]
    names.append('../../daemon/test/runtime_capture_wire_backend.cpp')
cc = os.environ.get('CC','cc')
for i,name in enumerate(names):
    obj = out/f'{i}.o'
    compile_flags = [x for x in flags if x != '-std=c11'] + ['-std=c++20'] if name.endswith('.cpp') else flags
    run([os.environ.get('CXX','c++') if name.endswith('.cpp') else cc,*(jni_flags if name.endswith('.cpp') else []),*compile_flags,'-c',str(src/name),'-o',str(obj)],timeout=30)
    objects.append(str(obj))
fixture_object = out/'fixture.o'
run([cc,*flags,*(['-DADH_TEST_LOCAL_RUNTIME=1'] if local else []),'-c',str(fixture),'-o',str(fixture_object)],timeout=30)
defined = set()
for obj in [*objects,str(fixture_object)]:
    for line in run(['nm','-g','--defined-only',obj],timeout=10).stdout.splitlines():
        defined.add(line.split()[-1])
missing=set()
for obj in objects:
    for line in run(['nm','-u',obj],timeout=10).stdout.splitlines():
        name=line.split()[-1]
        if (name.startswith('adh_') or name.startswith('cmd_')) and name not in defined and name not in ['adh_early_status_json','adh_capture_got_restore','adh_capture_got_pending']:
            missing.add(name)
stub='#include <stdio.h>\n#include <stdlib.h>\n'
for name in sorted(missing):
    stub+=f'void {name}(void) {{ fputs("UNEXPECTED fixture dependency {name}\\n",stderr); abort(); }}\n'
(out/'unexercised.c').write_text(stub)
exe = out/'fixture'
startup_wrap=['-Wl,--wrap=open'] if fixture.name == 'runtime_startup_native_fixture.c' else []
run([cc,*flags,'-c',str(out/'unexercised.c'),'-o',str(out/'stubs.o')],timeout=30)
run([os.environ.get('CXX','c++') if controller else cc,*sanitizer,str(fixture_object),str(out/'stubs.o'),*objects,'-pthread','-ldl','-Wl,--wrap=pthread_mutex_trylock','-Wl,--wrap=adh_command_dispatch',*startup_wrap,'-o',str(exe)],timeout=30)
modes = sys.argv[4:] or ['smoke','reads','denied','targets','reserved','frames','deadline','busy','one-connection','peer','output-limit','host-stall','fs-safety','fs-limits','long-path','identity-main','identity-remote-base','identity-remote-nice','identity-inferred','identity-mismatch','identity-suffix-mismatch','identity-long-process','events-sources','events-overflow','events-busy','events-invalid','events-frame','events-race','events-utf8','events-text','handoff-fast']
cases = {}
with tempfile.TemporaryDirectory(prefix='adh-runtime-native-',dir='/tmp') as data:
    for mode in modes:
        process='com.adh.fixture'
        if mode.startswith('identity-') and mode!='identity-main': process+=':remote'
        if mode=='identity-long-process': process+='L'*600
        command = [process,mode]
        r = subprocess.run(command,executable=str(exe),capture_output=True,text=True,timeout=20,env={**os.environ,'TMPDIR':data,'ADH_NATIVE_EVIDENCE_DIR':str(out)})
        case = {'command':command,'executable':str(exe),'TMPDIR':data,'stdout':r.stdout,'stderr':r.stderr,'exit':r.returncode}
        cases[mode] = case
        parsed=[]
        for line in r.stdout.splitlines():
            if line.startswith('JSON_FILE='):
                p=Path(line[len('JSON_FILE='):])
                raw=p.read_bytes()
                try:
                    value=json.loads(raw.decode('utf-8','strict'))
                    def scalar_text(v):
                        if isinstance(v,str):v.encode('utf-8','strict')
                        elif isinstance(v,list):
                            for x in v:scalar_text(x)
                        elif isinstance(v,dict):
                            for k,x in v.items():scalar_text(k);scalar_text(x)
                    scalar_text(value)
                except (UnicodeDecodeError,json.JSONDecodeError) as error:
                    case['validationError']={'file':str(p),'type':type(error).__name__,'message':str(error)}
                    print('STRICT_WIRE_VALIDATION_FAILED '+str(error),file=sys.stderr)
                    continue
                assert len(raw)<=786432 and isinstance(value,dict) and value['t']=='cmdResult' and isinstance(value['ok'],bool)
                payloads=[x['payload'] for x in value.get('records',[])]+value.get('jcaptures',[])+value.get('captures',[])
                if mode=='events-utf8':
                    assert len(payloads)==1
                    p=payloads[0];assert p['algo']=='中'*18 and p['algo'].encode('utf-8')==bytes.fromhex('e4b8ad')*18 and p['algoTruncated'] is True and p['algoEncodingInvalid'] is False
                if mode=='events-text':
                    if value['op']=='capture_text':assert value['path']=='中'*79 and value['pathTruncated'] is True and value['pathEncodingInvalid'] is False
                    else:
                        assert len(payloads)==5
                        native=[p for p in payloads if 'func' in p];java=[p for p in payloads if 'algo' in p]
                        assert native[0]['func']=='中'*7 and native[0]['funcTruncated'] is True and native[0]['funcEncodingInvalid'] is False
                        assert native[1]['func']=='N\ufffd\ufffd\ufffdX' and native[1]['funcEncodingInvalid'] is True
                        assert java[0]['algo']=='\U0001f600\0X' and java[0]['algo'].encode('utf-8')==bytes.fromhex('f09f98800058') and java[0]['algoEncodingInvalid'] is False
                        assert java[0]['op']=='line\n"\\end' and java[0]['javaTarget']=='\U0001f600.emoji'
                        assert java[1]['algo']=='中'*18 and java[1]['op']=='中'*5 and java[1]['javaTarget']=='中'*85
                        assert java[1]['algoTruncated'] is True and java[1]['opTruncated'] is True and java[1]['javaTargetTruncated'] is True
                        assert java[2]['algo']=='\ufffdZ' and java[2]['algoEncodingInvalid'] is True and java[2]['opEncodingInvalid'] is True and java[2]['javaTargetEncodingInvalid'] is True
                if value.get('schema')=='adh.events/1':
                    def seq(k):
                        v=value[k]; assert isinstance(v,str) and (v=='0' or v[0] in '123456789' and v.isascii() and v.isdecimal()) and int(v)<=18446744073709551615
                        return int(v)
                    after,nxt,head,oldest=map(seq,['afterSeq','nextSeq','headSeq','oldestSeq'])
                    assert after<=nxt<=head and 0<=oldest<=head
                    ids=[int(r['seq']) for r in value['records']]
                    assert len(ids)<=8 and ids==sorted(set(ids)) and all(after<x<=nxt for x in ids)
                    for item in value['records']:
                        assert str(int(item['seq']))==item['seq'] and item['kind'] in ['native','java'] and isinstance(item['payload'],dict)
                    gap_count=0;prev=after
                    for gap in value['gaps']:
                        a,b=int(gap['fromSeq']),int(gap['toSeq']);assert str(a)==gap['fromSeq'] and str(b)==gap['toSeq'] and gap['reason']=='not-retained'
                        assert prev<a<=b<=nxt and not any(a<=x<=b for x in ids);gap_count+=b-a+1;prev=b
                    assert nxt-after==len(ids)+gap_count
                    assert isinstance(value['more'],bool)
                    assert (bool(ids) and nxt==ids[-1] and nxt<head) if value['more'] else nxt==head
                    for k in ['busy','overwritten']:
                        v=value['dropped'][k];assert isinstance(v,str) and str(int(v))==v and 0<=int(v)<=head
                parsed.append({'file':str(p),'bytes':len(raw),'jsonValid':True,'op':value['op'],'ok':value['ok'],'size':value.get('size'),'truncated':value.get('truncated'),'path':value.get('path'),'schema':value.get('schema'),'records':len(value.get('records',[])),'headSeq':value.get('headSeq'),'gaps':value.get('gaps')})
        case['validatedJson']=parsed
        print(r.stdout,end='')
        if r.stderr:
            print(r.stderr,file=sys.stderr,end='')
(out/'results.json').write_text(json.dumps({'build':build,'cases':cases},ensure_ascii=False,indent=2))
sys.exit(0 if all(r['exit']==0 and not r.get('validationError') for r in cases.values()) else 1)
