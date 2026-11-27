"""Compile shipping translation units, not copied implementations or #include .c.

Linux/WSL is required for the actual abstract-UDS / SO_PEERCRED tests. Only
Android logging/property access and unexercised JNI/backend dependencies are
fixtures; accidentally executing a backend dependency aborts the process.
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

root, out, fixture = map(Path, sys.argv[1:4])
out.mkdir(parents=True, exist_ok=True)
inc = out / 'include'
(inc / 'android').mkdir(parents=True, exist_ok=True)
(inc / 'sys').mkdir(parents=True, exist_ok=True)
(inc/'android/log.h').write_text('#define ANDROID_LOG_INFO 4\n#define ANDROID_LOG_ERROR 6\nint __android_log_print(int,const char*,const char*,...);\n')
(inc/'sys/system_properties.h').write_text('#define PROP_VALUE_MAX 92\nint __system_property_get(const char*,char*);\n')
# Opaque JNI declarations only. No VM/table implementation is copied or tested.
(inc/'jni.h').write_text('''#ifndef FIXTURE_JNI_H
#define FIXTURE_JNI_H
typedef const struct JNINativeInterface *JNIEnv;
typedef const struct JNIInvokeInterface *JavaVM;
typedef void *jobject; typedef jobject jclass; typedef jobject jstring;
typedef jobject jbyteArray; typedef jobject jarray; typedef jobject jthrowable;
typedef void *jmethodID; typedef unsigned char jboolean; typedef int jint;
#endif
''')
src = root / 'agent/src'
names = ['bootstrap/agent_cmds.c','bootstrap/util.c','bootstrap/io.c','bootstrap/mem.c','bootstrap/mem_read.c','bootstrap/fs.c']
local = (src/'bootstrap/runtime_local.c').exists()
if local:
    names.append('bootstrap/runtime_local.c')
flags = ['-D_GNU_SOURCE','-std=c11','-include','stdint.h','-Wno-format-truncation','-O1','-g','-I'+str(inc),'-I'+str(src)]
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
cc = os.environ.get('CC','cc')
for i,name in enumerate(names):
    obj = out/f'{i}.o'
    run([cc,*flags,'-c',str(src/name),'-o',str(obj)],timeout=30)
    objects.append(str(obj))
defined = set()
for obj in objects:
    for line in run(['nm','-g','--defined-only',obj],timeout=10).stdout.splitlines():
        defined.add(line.split()[-1])
missing=set()
for obj in objects:
    for line in run(['nm','-u',obj],timeout=10).stdout.splitlines():
        name=line.split()[-1]
        if (name.startswith('adh_') or name.startswith('cmd_')) and name not in defined and name != 'adh_early_status_json':
            missing.add(name)
stub='#include <stdio.h>\n#include <stdlib.h>\n'
for name in sorted(missing):
    stub+=f'void {name}(void) {{ fputs("UNEXPECTED fixture dependency {name}\\n",stderr); abort(); }}\n'
(out/'unexercised.c').write_text(stub)
exe = out/'fixture'
run([cc,*flags,*(['-DADH_TEST_LOCAL_RUNTIME=1'] if local else []),str(fixture),str(out/'unexercised.c'),*objects,'-pthread','-ldl','-o',str(exe)],timeout=30)
modes = sys.argv[4:] or ['smoke','reads','denied','targets','reserved','frames','deadline','busy','one-connection','peer','output-limit','host-stall','fs-safety','fs-limits','long-path','identity-main','identity-remote-base','identity-remote-nice','identity-inferred','identity-mismatch','identity-suffix-mismatch','identity-long-process']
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
                value=json.loads(raw)
                assert len(raw)<=786432 and isinstance(value,dict) and value['t']=='cmdResult' and isinstance(value['ok'],bool)
                parsed.append({'file':str(p),'bytes':len(raw),'jsonValid':True,'op':value['op'],'ok':value['ok'],'size':value.get('size'),'truncated':value.get('truncated'),'path':value.get('path')})
        case['validatedJson']=parsed
        print(r.stdout,end='')
        if r.stderr:
            print(r.stderr,file=sys.stderr,end='')
(out/'results.json').write_text(json.dumps({'build':build,'cases':cases},ensure_ascii=False,indent=2))
sys.exit(0 if all(r['exit']==0 for r in cases.values()) else 1)
