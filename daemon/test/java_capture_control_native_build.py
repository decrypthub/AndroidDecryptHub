"""Compile both complete shipping Java control/owner TUs, no substring extraction.
JNI uses the platform JNI C++ table ABI; only ART installation and scheduling are adapters.
"""
from pathlib import Path
import json, os, shutil, subprocess, sys
root,out=map(Path,sys.argv[1:3]);out.mkdir(parents=True,exist_ok=True)
inc=out/'include';(inc/'android').mkdir(parents=True,exist_ok=True)
(inc/'android/log.h').write_text('#define ANDROID_LOG_INFO 4\n#define ANDROID_LOG_ERROR 6\nextern "C" int __android_log_print(int,const char*,const char*,...);\n')
(inc/'android/api-level.h').write_text('extern "C" int android_get_device_api_level(void);\n')
(inc/'lsplant.hpp').write_text('''#pragma once
#include <functional>
#include <string_view>
#include <jni.h>
namespace lsplant {
struct InitInfo {std::function<void*(void*,void*)> inline_hooker;std::function<bool(void*)> inline_unhooker;std::function<void*(std::string_view)> art_symbol_resolver,art_symbol_prefix_resolver;std::string_view generated_class_name,generated_source_name,generated_field_name,generated_method_name;};
bool Init(JNIEnv*,const InitInfo&);jobject Hook(JNIEnv*,jobject,jobject,jobject);bool UnHook(JNIEnv*,jobject);bool IsHooked(JNIEnv*,jobject);
}
''')
jdk=Path(shutil.which('javac')).resolve().parent.parent
flags=['-D_GNU_SOURCE','-std=c++20','-O0','-g','-ffunction-sections','-fdata-sections','-I'+str(inc),'-I'+str(jdk/'include'),'-I'+str(jdk/'include/linux'),'-I'+str(root/'agent/src'),'-I'+str(root/'daemon/test')]
build=[]
def run(command):
 r=subprocess.run(command,capture_output=True,text=True,timeout=60);build.append({'command':command,'stdout':r.stdout,'stderr':r.stderr,'exit':r.returncode})
 if r.returncode:
  (out/'results.json').write_text(json.dumps({'build':build,'cases':{}},ensure_ascii=False,indent=2));sys.stderr.write(r.stderr);sys.exit(r.returncode)
 return r
objects=[]
for name in ['daemon/test/java_capture_control_full_fixture.cpp','daemon/test/java_capture_owner_full_fixture.cpp','agent/src/bootstrap/runtime_control.cpp']:
 obj=out/(Path(name).stem+'.o');run(['c++',*flags,'-MMD','-MF',str(obj)+'.d','-c',str(root/name),'-o',str(obj)]);objects.append(str(obj))
exe=out/'fixture'
run(['c++',*objects,'-pthread','-ldl','-Wl,--gc-sections','-Wl,--wrap=pthread_create','-Wl,--wrap=pthread_detach','-Wl,--wrap=usleep','-Wl,--wrap=adh_javahook_install_unlock','-o',str(exe)])
dependencies='\n'.join(p.read_text() for p in out.glob('*.o.d'))
production_sources=[str(root/p) for p in ['agent/src/hook/java_crypto.cpp','agent/src/hook/java_lsplant.cpp','agent/src/bootstrap/runtime_control.cpp'] if str(root/p) in dependencies]
assert len(production_sources)==3, 'whole shipping TUs missing from compiler dependency graph'
cases={}
for mode in sys.argv[3:]:
 r=subprocess.run([str(exe),mode],capture_output=True,text=True,timeout=20);cases[mode]={'command':[str(exe),mode],'stdout':r.stdout,'stderr':r.stderr,'exit':r.returncode};sys.stdout.write(r.stdout);sys.stderr.write(r.stderr)
(out/'results.json').write_text(json.dumps({'build':build,'productionSources':production_sources,'cases':cases},ensure_ascii=False,indent=2))
sys.exit(0 if all(v['exit']==0 for v in cases.values()) else 1)
