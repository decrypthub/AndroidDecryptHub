#!/usr/bin/env python3
"""Linux/WSL focused checks. No shared build, device, or persistent runtime changes.

python3 agent/test/wave1_safety.py --output /tmp/adh-wave1
Use --source-root SNAPSHOT for identical baseline/rollback checks (headers fall
back to --repo-root). All generated files and literal command logs live in output.
"""
import argparse
import atexit
import ctypes
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[2])
parser.add_argument("--source-root", type=Path)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
repo = args.repo_root.resolve()
source = (args.source_root or repo).resolve()
out = args.output.resolve()
out.mkdir(parents=True, exist_ok=True)
log = []
failures = []
atexit.register(lambda: (out / "commands.json").write_text(json.dumps(log, indent=2, ensure_ascii=False)))


def run(command, **kwargs):
    result = subprocess.run([str(x) for x in command], text=True, capture_output=True, timeout=45, **kwargs)
    log.append({"command": [str(x) for x in command], "stdout": result.stdout,
                "stderr": result.stderr, "exit": result.returncode})
    return result


def check(name, function):
    try:
        function()
        print("PASS", name, flush=True)
    except Exception as error:
        failures.append(name)
        print("FAIL", name, str(error), flush=True)


def require(condition, message="unexpected result"):
    if not condition:
        raise AssertionError(message)


stub = out / "include"
(stub / "android").mkdir(parents=True, exist_ok=True)
(stub / "sys").mkdir(exist_ok=True)
(stub / "android/log.h").write_text("#pragma once\n#define ANDROID_LOG_INFO 4\n#define ANDROID_LOG_ERROR 6\nstatic inline int __android_log_print(int l,const char*t,const char*f,...){return 0;}\n")
(stub / "sys/system_properties.h").write_text("#pragma once\n#define PROP_VALUE_MAX 92\nstatic inline int __system_property_get(const char*k,char*v){*v=0;return 0;}\n")
(stub / "jni.h").write_text("""#pragma once
#define JNI_OK 0
typedef int jint; typedef long long jlong; typedef unsigned char jboolean;
typedef void *jintArray; typedef void *jobjectArray; typedef void *jstring;
struct JNINativeMethod {}; struct JavaVM {};
struct JNIEnv { int GetJavaVM(JavaVM**v){*v=nullptr;return 0;}
const char *GetStringUTFChars(jstring,void*){return nullptr;}
void ReleaseStringUTFChars(jstring,const char*){} };
""")
inc = ["-I" + str(stub), "-I" + str(repo / "agent/src/bootstrap")]
cflags = ["-D_GNU_SOURCE", "-include", "stdint.h", "-O2", "-g", "-ffunction-sections", "-fdata-sections", *inc]


def compile_exe(name, files, cpp=False):
    exe = out / name
    result = run(["c++" if cpp else "cc", "-std=c++20" if cpp else "-std=c11",
                  *cflags, *files, "-Wl,--gc-sections", "-pthread", "-o", exe])
    require(result.returncode == 0, result.stderr)
    return exe


for name in ("util.c", "mem.c", "mem_read.c"):
    shutil.copyfile(source / "agent/src/bootstrap" / name, out / name)
util_so = out / "util.so"
require(run(["cc", "-std=c11", *cflags, "-shared", "-fPIC", out / "util.c", "-o", util_so]).returncode == 0)
util = ctypes.CDLL(str(util_so))
util.json_get_str.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
util.json_escape.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]


def string_cases():
    for wire, expected in [(b'"abc"', b"abc"), (b'"\\u4e2d"', "中".encode()),
                           (b'"\\ud83d\\ude00"', "😀".encode()), (b'"\\udbff\\udfff"', "\U0010ffff".encode())]:
        buffer = ctypes.create_string_buffer(64)
        rc = util.json_get_str(b'{"k":' + wire + b'}', b"k", buffer, 64)
        log.append({"json_get_str": wire.decode(), "result": rc, "bytes": buffer.value.hex()})
        require(rc == 1 and buffer.value == expected, repr((wire, rc, buffer.value)))
    for wire, capacity in [(b'"abcd"', 4), (b'"\\ud83d\\ude00"', 4), (b'"unterminated', 64),
                           (b'"\\ud800"', 64), (b'"\\udc00"', 64), (b'"\\u12"', 64), (b'"\\u0000"', 64)]:
        buffer = ctypes.create_string_buffer(capacity)
        rc = util.json_get_str(b'{"k":' + wire + b'}', b"k", buffer, capacity)
        require(rc == 0 and buffer.value == b"", repr((wire, rc, buffer.value)))
    buffer = ctypes.create_string_buffer(1)
    require(util.json_get_str(b'{"k":""}', b"k", buffer, 1) == 1)
    require(util.json_get_str(b'{"k":"x"}', b"k", buffer, 0) == 0)


def escape_cases():
    raw = bytes(range(1, 32)) + b'"\\utf8:' + "😀".encode()
    buffer = ctypes.create_string_buffer(1024)
    util.json_escape(raw, buffer, len(buffer))
    require(json.loads(b'"' + buffer.value + b'"') == raw.decode())
    for capacity in range(1, 8):
        buffer = ctypes.create_string_buffer(capacity)
        util.json_escape(b"\x01", buffer, capacity)
        require(buffer.value in (b"", b"\\u0001"))


check("JSON surrogate pairs, invalid escapes and truncation", string_cases)
check("JSON control-character round trip and bounded escapes", escape_cases)
memory = compile_exe("memory", [repo / "agent/test/wave1_memory.c", out / "util.c", out / "mem.c", out / "mem_read.c"])
for case in ("fd-race", "sigbus-checked", "sigbus-command", "guard", "rwx"):
    def memory_case(case=case):
        result = run([memory, case])
        require(result.returncode == 0, f"exit={result.returncode} stdout={result.stdout} stderr={result.stderr}")
    check("memory " + case, memory_case)

controller_source = source / "agent/src/bootstrap/runtime_control.cpp"
shutil.copyfile(controller_source, out / "runtime_control_under_test.cpp")
controller = compile_exe("controller", [repo / "agent/test/wave1_controller.cpp", "-I" + str(out)], True)
for extra in ([], ["bootstrap"]):
    def controller_case(extra=extra):
        result = run([controller, *extra])
        require(result.returncode == 0, f"exit={result.returncode} stdout={result.stdout} stderr={result.stderr}")
    check("controller " + ("bootstrap epoch zero" if extra else "700 resource cycles and fencing"), controller_case)

# Extract only the real scope parser/open helper; the complete Android TU is
# independently checked with the NDK. No substitute parser is tested here.
main = (source / "injector/zygisk/jni/main.cpp").read_text()
start = main.index("class ScopeJson") if "class ScopeJson" in main else main.index("static bool package_in_scope")
scope = main[start:main.index("// One family flag", start)]
scope_cpp = out / "scope.cpp"
scope_cpp.write_text("#include <cstdio>\n#include <cstdlib>\n#include <cstring>\n#include <cerrno>\n#include <string>\n#include <unistd.h>\n#include <fcntl.h>\nstatic const char *kScopePath;\n" + scope + "\nint main(int n,char**v){kScopePath=v[1];return package_in_scope(v[2])?0:1;}\n")
scope_exe = compile_exe("scope", [scope_cpp], True)


def scope_cases():
    fixture = out / "scope.json"
    cases = [('{"packages":["com.fixture"]}', True), (' { "packages" : [ "com.fixture", "other" ], "policy":{"x":[true,null,1.5e-3]}} ', True),
             ('{"policy":{"com.fixture":true}}', False), ('{"packages":["com\\u002efixture"]}', True),
             ('{"policy":{"packages":["com.fixture"]}}', False), ('{"packages":["com.fixture"]', False),
             ('{"packages":["com.fixture"]} garbage', False), ('{"packages":[{"x":"com.fixture"}]}', False),
             ('{"packages":["com.fixture"],"packages":[]}', False), ('{"packages":["com.fixture"],"x":[1,]}', False),
             ('{"packages":["com.fixture"],"x":"\\ud800"}', False), ('{"packages":["com.fixture:"]}', False),
             ('{"packages":["com.fixture"]}' + ' ' * 65536, False), ('{"packages":["com.fixture"]}' + ' ' * (65536 - 28), False)]
    for document, expected in cases:
        fixture.write_bytes(document.encode())
        result = run([scope_exe, fixture, "com.fixture"])
        require((result.returncode == 0) == expected, repr((document[:100], result.returncode)))


check("scope exact top-level strings; malformed/nested/oversized denied", scope_cases)


def abi_fd_case():
    shutil.copyfile(source / "injector/zygisk/jni/zygisk.hpp", out / "zygisk.hpp")
    helper = main[main.index("static int open_agent_fd"):main.index("static int copy_agent_to_memfd")]
    cpp = out / "zygisk_fd.cpp"
    cpp.write_text('''#include <cassert>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <string>
#include <type_traits>
#include <dirent.h>
#include <fcntl.h>
#include "zygisk.hpp"
#define LOGE(...) ((void)0)
#define note(...) ((void)0)
static const char *kAgentName="libadh_agent.so",*kQbdiName="libQBDI.so",*directory;
static int calls,fail_call;
static int module_dir(void*){return open(directory,O_RDONLY|O_DIRECTORY);}
static bool exempt(int fd){assert(fcntl(fd,F_GETFD)>=0);return ++calls!=fail_call;}
static int count(){int n=0;DIR*d=opendir("/proc/self/fd");assert(d);while(readdir(d))n++;closedir(d);return n;}
''' + helper + '''
static_assert(offsetof(zygisk::internal::api_table,exemptFd)==4*sizeof(void*));
static_assert(offsetof(zygisk::internal::api_table,connectCompanion)==6*sizeof(void*));
static_assert(offsetof(zygisk::internal::api_table,setOption)==7*sizeof(void*));
static_assert(offsetof(zygisk::internal::api_table,getModuleDir)==8*sizeof(void*));
static_assert(offsetof(zygisk::internal::api_table,getFlags)==9*sizeof(void*));
static_assert(std::is_same_v<decltype(zygisk::internal::api_table::pltHookRegister),void(*)(dev_t,ino_t,const char*,void*,void**)>);
int main(int,char**v){directory=v[1];zygisk::internal::api_table table{};table.getModuleDir=module_dir;table.exemptFd=exempt;
zygisk::Api api{};api.impl=&table;std::string path;
for(int fail=0;fail<3;fail++){fail_call=fail;calls=0;int before=count(),q=-1;int a=open_agent_fd(&api,&path,&q);
if(fail==1){assert(a<0&&q<0);}else{assert(a>=0);assert((q>=0)==(fail!=2));}
if(a>=0)close(a);if(q>=0)close(q);assert(count()==before);}
std::string agent=std::string(directory)+"/libadh_agent.so";unlink(agent.c_str());int before=count(),q=-1;assert(open_agent_fd(&api,&path,&q)<0&&q<0&&count()==before);
puts("v4 API slot/signature checks and agent/QBDI exemption failure paths leak-free");}
''')
    exe = compile_exe("zygisk_fd", [cpp, "-I" + str(out)], True)
    directory = out / "module"
    directory.mkdir(exist_ok=True)
    for name in ("libadh_agent.so", "libQBDI.so"):
        (directory / name).write_text("fixture")
    result = run([exe, directory])
    require(result.returncode == 0, result.stdout + result.stderr)


check("official v4 ABI slots and fail-closed FD exemption", abi_fd_case)


def wide_integer_case():
    commands = (source / "agent/src/bootstrap/agent_cmds.c").read_text()
    begin = commands.index('char naction')
    branch = commands[begin:commands.index('} else if (strcmp(op, "native_call")', begin)]
    fixture = out / "wide.cpp"
    fixture.write_text('#include <cstdio>\n#include <cstring>\n#include "' + str(repo / 'agent/src/hook/native_hooks.h') + '"\n#include "' + str(repo / 'agent/src/trace/qbdi_trace.h') + '''"
extern "C" {
#include "agent_internal.h"
int send_line(int,const char*s){puts(s);return 0;}
}
static int accepted;
template<class... T> void cmd_native_hook(T...){accepted=1;}
static int dispatch_fixture(const char*line){int fd=-1;const char*id="fixture";
''' + branch + '''return 0;}
int main(int n,char**v){dispatch_fixture(v[1]);return accepted?0:1;}
''')
    exe = compile_exe("wide", [fixture, util_so, "-Wl,-rpath," + str(out)], True)
    limits = {"writeReg": (-1, 8), "writeOff": (0, 65535), "errno": (0, 4095), "traceInsns": (0, 65536), "argIndex": (-1, 7)}
    for field, (low, high) in limits.items():
        for value in (low, high, high + 1, low - 1, 2**32 + 1, 2**63 - 1, -2**63):
            payload = json.dumps({field: value}, separators=(",", ":"))
            result = run([exe, payload])
            require((result.returncode == 0) == (low <= value <= high), repr((field, value, result.returncode, result.stdout)))
    require(run([exe, '{}']).returncode == 0, "absent optional values lost defaults")


check("native_hook wide integer ranges before narrowing", wide_integer_case)


def installer_case():
    install = out / "install"
    install.mkdir(exist_ok=True)
    extracted = install / "tmp"
    extracted.mkdir(exist_ok=True)
    state = install / "state"
    state.mkdir(exist_ok=True)
    (state / "scope.json").write_text('{"packages":["existing.fixture"]}')
    saved = (state / "scope.json").read_bytes()
    installer = (source / "injector/zygisk/module/customize.sh").read_text().replace("/data/adb/adh", str(state))
    (install / "customize.sh").write_text(installer)
    entries = ["module.prop", "zygisk/arm64-v8a.so", "libadh_agent.so", "daemon.apk", "bin/adh-root-watch", "LICENSE", "NOTICE", "third_party_licenses/fixture", "device-daemon", "action.sh", "post-fs-data.sh", "sepolicy.rule", "service.sh", "init-scope.sh", "customize.sh"]
    for missing in (None, "service.sh", "daemon.apk", "LICENSE"):
        archive = install / "module.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for name in entries:
                if name != missing:
                    body = (repo / "injector/zygisk/module/init-scope.sh").read_bytes() if name == "init-scope.sh" else b"fixture\n"
                    z.writestr(name, body)
        destination = install / (missing or "complete").replace(".", "_")
        destination.mkdir(exist_ok=True)
        env = dict(os.environ, ZIPFILE=str(archive), MODPATH=str(destination), TMPDIR=str(extracted), BOOTMODE="false")
        result = run(["sh", "-c", 'abort(){ echo "$*" >&2; exit 3; }; ui_print(){ echo "$*"; }; set_perm(){ :; }; set_perm_recursive(){ :; }; . "$1"', "fixture", install / "customize.sh"], env=env)
        require(result.returncode == (3 if missing else 0), repr((missing, result.returncode, result.stdout, result.stderr)))
        require((state / "scope.json").read_bytes() == saved, "existing scope changed")


check("installer required extraction failures and existing scope preservation", installer_case)
for script in ("customize.sh", "service.sh", "action.sh"):
    result = run(["sh", "-n", source / "injector/zygisk/module" / script])
    require(result.returncode == 0, result.stderr)


def watchdog_case():
    fixture = out / "watchdog"
    fixture.mkdir(exist_ok=True)
    state = fixture / "state"
    state.mkdir(exist_ok=True)
    (fixture / "module.prop").write_text("description=fixture\n")
    (fixture / "daemon.apk").write_text("fixture")
    (state / "zygisk_loaded").touch()
    stale_lock = state / "device_daemon.supervisor"
    stale_lock.mkdir(exist_ok=True)
    (stale_lock / "owner").write_text("999999999 stale-generation\n")
    (state / "device_daemon.pid").write_text(str(os.getpid()))
    (fixture / "service.sh").write_text((source / "injector/zygisk/module/service.sh").read_text().replace("/data/adb/adh", str(state)))
    daemon = fixture / "device-daemon"
    daemon.write_text('#!/bin/bash\nstate="' + str(state) + '"\nn=$(cat "$state/starts" 2>/dev/null || echo 0)\nn=$((n+1))\necho "$n" >"$state/starts"\n[ "$n" -gt 2 ] || exit 0\necho $$ >"$state/device_daemon.pid"\necho 1 >"$state/device_daemon_ready"\nexec -a adh-device-daemon /bin/sleep 60\n')
    daemon.chmod(0o755)
    bindir = fixture / "bin"
    bindir.mkdir(exist_ok=True)
    for name, body in {"sleep": "#!/bin/sh\n/bin/sleep 0.01\n", "unshare": "#!/bin/sh\nexit 1\n"}.items():
        (bindir / name).write_text(body); (bindir / name).chmod(0o755)
    env = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"])
    first = subprocess.Popen(["sh", str(fixture / "service.sh")], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not (state / "device_daemon_ready").exists():
            time.sleep(.02)
        require((state / "device_daemon_ready").exists(), "daemon never became ready")
        result = run(["sh", fixture / "service.sh"], env=env)
        require(result.returncode == 0)
        require((state / "starts").read_text().strip() == "3", "duplicate daemon/restart churn")
        first.wait(timeout=30)
        stdout, stderr = first.communicate()
        log.append({"command": ["sh", str(fixture / "service.sh")], "stdout": stdout, "stderr": stderr, "exit": first.returncode})
        require(first.returncode == 0)
        require("状态：运行中" in (fixture / "module.prop").read_text())
    finally:
        if first.poll() is None:
            first.terminate(); first.wait(timeout=5)
        if not any(entry.get("command") == ["sh", str(fixture / "service.sh")] for entry in log):
            stdout, stderr = first.communicate()
            log.append({"command": ["sh", str(fixture / "service.sh")], "stdout": stdout, "stderr": stderr, "exit": first.returncode})
        pidfile = state / "device_daemon.pid"
        if pidfile.exists():
            pid = int(pidfile.read_text())
            if Path(f"/proc/{pid}/cmdline").exists():
                cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
                if cmdline.startswith(b"adh-device-daemon\0"):
                    os.kill(pid, signal.SIGTERM)


check("boot watchdog retries, readiness, generation lock and duplicate suppression", watchdog_case)


def missing_daemon_case():
    fixture = out / "missing-daemon"
    fixture.mkdir(exist_ok=True)
    state = fixture / "state"
    state.mkdir(exist_ok=True)
    (state / "zygisk_loaded").touch()
    (fixture / "module.prop").write_text("description=fixture\n")
    (fixture / "service.sh").write_text((source / "injector/zygisk/module/service.sh").read_text().replace("/data/adb/adh", str(state)))
    result = run(["sh", fixture / "service.sh"])
    require(result.returncode == 0)
    require("状态：运行中" not in (fixture / "module.prop").read_text(), "loader marker incorrectly reported a live daemon")


check("loader marker alone never reports a running daemon", missing_daemon_case)


def action_user_case():
    fixture = out / "action"
    fixture.mkdir(exist_ok=True)
    commands = fixture / "calls"
    pm = fixture / "pm"
    am = fixture / "am"
    pm.write_text('#!/bin/sh\necho "pm $*" >>"' + str(commands) + '"\n[ "$1" != path ]\n')
    am.write_text('#!/bin/sh\necho "am $*" >>"' + str(commands) + '"\n')
    pm.chmod(0o755); am.chmod(0o755)
    (fixture / "manager.apk").write_text("fixture")
    (fixture / "action.sh").write_text((source / "injector/zygisk/module/action.sh").read_text().replace("/system/bin/pm", str(pm)).replace("/system/bin/am", str(am)))
    result = run(["sh", fixture / "action.sh"])
    require(result.returncode == 0)
    lines = commands.read_text().splitlines()
    require(len(lines) == 3 and all("--user 0" in line for line in lines), repr(lines))


check("Manager path/install/start explicitly select Android user zero", action_user_case)
(out / "commands.json").write_text(json.dumps(log, indent=2, ensure_ascii=False))
(out / "result.json").write_text(json.dumps({"source": str(source), "failures": failures}, indent=2))
print(f"RESULT {len(failures)} failures; evidence {out}")
raise SystemExit(bool(failures))
