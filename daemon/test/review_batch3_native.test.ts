import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = path.resolve(process.env.ADH_COLD_ROOT || fileURLToPath(new URL('../../', import.meta.url)));
const read = (rel: string) => fs.readFileSync(path.join(root, rel), 'utf8').replaceAll('\r\n', '\n');
const slice = (src: string, start: string, end: string) => {
  const a = src.indexOf(start);
  assert.ok(a >= 0, `missing start ${start}`);
  const b = src.indexOf(end, a + start.length);
  assert.ok(b > a, `missing end ${end}`);
  return src.slice(a, b);
};

// ---- source contracts for the native/injector review batch ----

test('H1: target-thread reads/writes use process_vm_readv/writev, not guarded signal-handler swaps', () => {
  const memRead = read('agent/src/bootstrap/mem_read.c');
  assert.match(memRead, /ssize_t adh_mem_read_safe\(/);
  assert.match(memRead, /process_vm_readv\(/);
  assert.match(memRead, /ssize_t adh_mem_write_safe\(/);
  assert.match(memRead, /process_vm_writev\(/);
  assert.match(memRead, /never installs a process SIGSEGV\/SIGBUS handler/);
  const cap = read('agent/src/capture/capture.c');
  assert.doesNotMatch(cap, /adh_mem_read_direct\s*\(/);
  assert.match(cap, /adh_mem_read_safe\(r->data/);
  assert.match(cap, /adh_mem_read_safe\(bytes/);
  const safePath = slice(cap, 'static size_t capture_safe_path', 'static void io_path');
  assert.match(safePath, /adh_mem_read_safe/);
  assert.match(safePath, /char chunk\[/);
  assert.doesNotMatch(safePath, /adh_mem_read_direct/);
  const rec = read('agent/src/hook/native_hooks_record.cpp');
  assert.doesNotMatch(rec, /adh_mem_read_direct/);
  assert.match(rec, /hook_mem_copy\(orig_sp/);
  assert.match(rec, /hook_mem_copy\(fp,/);
  const mem = read('agent/src/bootstrap/mem.c');
  const writeChecked = slice(mem, 'int adh_mem_write_checked', 'static int prot_from_perms');
  assert.match(writeChecked, /adh_mem_write_safe/);
  assert.doesNotMatch(writeChecked, /adh_mem_copy_guarded/);
});

test('H2: controller reply limit matches the local channel and oversized replies are deterministic', () => {
  const ctl = read('agent/src/bootstrap/runtime_control.cpp');
  assert.match(ctl, /MAX_RESULT=ADH_RUNTIME_LOCAL_MAX_OUT-8192/);
  assert.match(ctl, /adh_frame_capture_oversized\(\)/);
  assert.match(ctl, /RESPONSE_TOO_LARGE/);
  assert.match(ctl, /else if\(oversized\)\{entry->state="partial"/);
  const io = read('agent/src/bootstrap/io.c');
  assert.match(io, /g_capture_oversized/);
  assert.match(io, /int adh_frame_capture_oversized\(void\)/);
  assert.match(read('agent/src/bootstrap/mem.c'), /MAX_HITS_BYTES = 512u << 10/);
  const inspect = read('agent/src/runtime/inspection.c');
  assert.match(inspect, /INSPECT_REPLY_BUDGET/);
  assert.match(inspect, /\\"truncated\\":%s/);
  assert.match(read('agent/src/runtime/java_enum.cpp'), /JAVA_ENUM_JSON_BUDGET/);
  const art = read('agent/src/runtime/art.c');
  assert.match(art, /DEX_REPLY_BUDGET/);
  assert.match(art, /\\"truncated\\":%s/);
});

test('H3: inline/site code reads validate readable range and avoid raw target dereferences', () => {
  const nh = read('agent/src/hook/native_hooks.cpp');
  assert.match(nh, /parse_code_addr_strict/);
  assert.match(nh, /prologue_perms/);
  assert.match(nh, /adh_mem_region_of\(taddr/);
  assert.match(nh, /adh_mem_read_safe\(prologue/);
  assert.doesNotMatch(nh, /memcpy\(prologue, target, sizeof\(prologue\)\)/);
  assert.doesNotMatch(nh, /memcmp\(prologue, target/);
  const site = read('agent/src/hook/site_hooks.c');
  assert.match(site, /range_readable_len/);
  assert.match(site, /!r->exec \|\| !r->read \|\| !r->is_file/);
  assert.match(site, /adh_mem_read_safe\(insn/);
  assert.match(site, /chunk_buf/);
  assert.doesNotMatch(site, /unsigned int insn = \*p;/);
  assert.doesNotMatch(site, /\*\(unsigned int \*\)stub/);
});

test('M21: strict address parsing and 4-byte alignment reject trailing garbage/overflow/unaligned targets', () => {
  const nh = read('agent/src/hook/native_hooks.cpp');
  assert.match(nh, /parse_code_addr_strict/);
  assert.match(nh, /\(v & 3ull\) != 0/);
  assert.match(nh, /addr must be a nonzero 4-byte-aligned address without trailing text/);
  const actions = read('agent/src/runtime/actions.c');
  assert.match(actions, /addr_value & 3ull/);
  const commands = read('agent/src/trace/commands.c');
  assert.match(commands, /\(addr & 3ull\) != 0/);
  assert.match(commands, /\(v & 3ull\) != 0/);
  assert.match(commands, /\(lo & 3ull\) != 0/);
});

test('M22/M23: hw_watch after uses retval for x0 and consumes its one-shot config', () => {
  const rec = read('agent/src/hook/native_hooks_record.cpp');
  assert.match(rec, /adh_hw_watch_arm_for_hook\(hook_uid, retval, regs\)/);
  const hw = read('agent/src/hook/hw_watch.cpp');
  assert.match(hw, /int adh_hw_watch_arm_for_hook\(int hook_uid, uint64_t retval, const uint64_t \*regs\)/);
  assert.match(hw, /if \(reg == 0\) base = retval;/);
  assert.match(hw, /else if \(reg >= 1 && reg <= 8\) base = regs\[reg\];/);
  const consume = slice(hw, 'int adh_hw_watch_arm_for_hook', 'int adh_hw_watch_config_after');
  assert.match(consume, /g_after\[i\]\.hook_uid = 0;/);
  assert.match(consume, /found = 1;/);
  assert.match(hw, /oneShot/);
});

test('M24: vtable status reads live slots safely and reports unreadable', () => {
  const slot = read('agent/src/hook/slot_hooks.c');
  assert.doesNotMatch(slot, /ctx->entries\[i\]\.at \? \*ctx->entries\[i\]\.at/);
  assert.match(slot, /adh_mem_read_safe\(&now/);
  assert.match(slot, /"unreadable"/);
});

test('M25/M26: LSPlant init is serialized with the caller JNIEnv and bridge DEX is content-verified', () => {
  const java = read('agent/src/hook/java_lsplant.cpp');
  assert.doesNotMatch(java, /g_init_env/);
  assert.doesNotMatch(java, /g_init_once/);
  assert.doesNotMatch(java, /pthread_once\(&g_init_once/);
  assert.match(java, /static pthread_mutex_t g_init_lock/);
  assert.match(java, /static void do_init\(JNIEnv \*env\)/);
  assert.match(java, /lsplant::Init\(env, info\)/);
  assert.match(java, /if \(!g_init_attempted\) \{/);
  assert.match(java, /static bool bridge_dex_matches_embedded\(/);
  assert.match(java, /memcmp\(buf, ADH_JAVA_HOOK_BRIDGE_DEX \+ off/);
  assert.match(java, /published bridge dex failed embedded-content verification/);
  assert.match(java, /if \(!bridge_dex_matches_embedded\(bridge_dex_path\.c_str\(\)\)\)/);
});

test('M27: nested/non-scalar controller arguments are rejected before flattening', () => {
  const local = read('agent/src/bootstrap/runtime_local.c');
  assert.ok(local.includes("c=='{'||c=='['"), 'scalar arg gate must reject object/array');
  assert.match(local, /error_reply\(fd,id,op,"INVALID_ARGUMENT"\)/);
});

test('M28: java_call numeric parsing is strict JSON syntax, full consumption, ERANGE and finite checked', () => {
  const jc = read('agent/src/runtime/java_call.cpp');
  assert.match(jc, /invalid JSON number: leading zero/);
  assert.match(jc, /invalid JSON number: expected exponent digits/);
  assert.match(jc, /static bool parse_json_int_strict/);
  assert.match(jc, /static bool parse_json_double_strict/);
  assert.match(jc, /errno == ERANGE/);
  assert.match(jc, /!std::isfinite\(v\)/);
  assert.match(jc, /end != text\.c_str\(\) \+ text\.size\(\)/);
  assert.match(jc, /trailing characters after args JSON array/);
  assert.doesNotMatch(jc, /strtol\(arg\.text/);
  assert.doesNotMatch(jc, /strtoll\(arg\.text/);
  assert.doesNotMatch(jc, /strtod\(arg\.text/);
});

test('M29: dynamic strings in native emitters are JSON-escaped', () => {
  const onload = read('agent/src/runtime/jni_onload.c');
  assert.match(onload, /json_escape\(ctx->module, modj/);
  assert.match(onload, /push_onload_watch_miss/);
  assert.match(onload, /json_escape\(base \? base : "", basej/);
  assert.match(onload, /json_escape\(g_watch_module, wmj/);
  assert.match(onload, /json_escape\(g_watch_error, wej/);
  assert.match(onload, /json_escape\(module, modj/);
  assert.match(read('agent/src/hook/slot_hooks.c'), /json_escape\(ctx->entries\[i\]\.mod, modj/);
  assert.match(read('agent/src/hook/site_hooks.c'), /json_escape\(ctx->sites\[i\]\.mod, modj/);
  const hooks = read('agent/src/runtime/jni_hooks.c');
  assert.match(hooks, /json_escape\(id, idj/);
  assert.match(hooks, /"\\"registrations\\":\["/);
  const actions = read('agent/src/runtime/actions.c');
  assert.match(actions, /json_escape\(symbol \? symbol : "", symbolj/);
  const dl = read('agent/src/runtime/dlopen_watch.c');
  assert.match(dl, /json_escape\(action \? action : "", actionj/);
});

test('H17: companion line protocol rejects control/newline injection on both sides', () => {
  const main = read('injector/zygisk/jni/main.cpp');
  assert.match(main, /static bool valid_process_token\(const char \*name, size_t max_len\)/);
  assert.match(main, /valid_process_token\(package\.c_str\(\), 255\)/);
  assert.match(main, /valid_process_token\(pkg_name\.c_str\(\), 255\)/);
  assert.ok(main.includes('if(!package||uid<=0||!valid_process_token(package,255))return{};'));
  assert.match(main, /if \(!valid_process_token\(pkg, 255\)\)/);
  assert.match(main, /bool bad_bytes = false;/);
  assert.match(main, /if \(c < 0x20 \|\| c == 0x7f\) \{ bad_bytes = true; break; \}/);
  assert.match(main, /companion refused request with control characters/);
  const serve = slice(main, 'static void companion_serve', 'REGISTER_ZYGISK_COMPANION');
  assert.doesNotMatch(serve, /scope %s\\n/); // validated pkg is still formatted, but check validation precedes use
  assert.match(serve, /if \(!valid_process_token\(pkg, 255\)\)/);
});

// ---- compiled host fixture: H1 safe memory reads, M27 nested reject, H2 oversize handling ----

const fixture = fileURLToPath(new URL('review_batch3_native_fixture.c', import.meta.url));
const builder = fileURLToPath(new URL('runtime_local_native_build.py', import.meta.url));
const base = path.resolve(fileURLToPath(new URL('../../.tmp/', import.meta.url)));
fs.mkdirSync(base, { recursive: true });
const dir = fs.mkdtempSync(path.join(base, 'review-batch3-native-'));
const linux = (p: string) => process.platform === 'win32'
  ? '/mnt/' + p[0].toLowerCase() + p.slice(2).replaceAll('\\', '/') : p;
const win = process.platform === 'win32';
const probeArgs = win
  ? ['--user', 'root', '--exec', 'sh', '-c', 'command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null && test "$(id -u)" = 0']
  : ['-c', 'command -v cc >/dev/null && command -v c++ >/dev/null && command -v nm >/dev/null && command -v python3 >/dev/null'];
const probe = spawnSync(win ? 'wsl.exe' : 'sh', probeArgs, { encoding: 'utf8', windowsHide: true, timeout: 30000 });
const toolchain = probe.status === 0;
let elevated = win;
if (!win && typeof process.getuid === 'function' && process.getuid() === 0) elevated = true;
if (!win && !elevated && toolchain) {
  elevated = spawnSync('unshare', ['-r', 'true'], { encoding: 'utf8', windowsHide: true, timeout: 10000 }).status === 0;
}
const modes = elevated ? ['mem-safe', 'local-controller'] : ['mem-safe'];
let evidence: any;
let result: ReturnType<typeof spawnSync> | undefined;
if (toolchain) {
  const py = win ? ['wsl.exe', '--user', 'root', '--exec', 'python3'] : elevated && !(typeof process.getuid === 'function' && process.getuid() === 0)
    ? ['unshare', '-r', 'python3'] : ['python3'];
  const args = [...py.slice(1), linux(builder), linux(root), linux(dir), linux(fixture), ...modes];
  result = spawnSync(py[0], args, {
    encoding: 'utf8', windowsHide: true, timeout: 180000,
    env: { ...process.env, ...(win ? {} : {}) },
  });
  if (fs.existsSync(path.join(dir, 'results.json'))) {
    evidence = JSON.parse(fs.readFileSync(path.join(dir, 'results.json'), 'utf8'));
  }
}
after(() => {
  assert.ok(path.resolve(dir).startsWith(base + path.sep));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('compiled shipping native fixture: H1 safe mem / M27 nested args / H2 deterministic oversize', {
  skip: toolchain ? false : 'host C/C++/nm/python3 toolchain unavailable; isolated fixture never uses adb',
}, () => {
  assert.ok(evidence, String(result?.stderr || result?.error || 'missing compiled fixture evidence'));
  for (const row of evidence.build) assert.equal(row.exit, 0, row.stderr);
  assert.ok(evidence.build.some((r: any) => r.command.includes('-c') && r.command.some((p: string) => p.endsWith('/bootstrap/mem_read.c'))));
  assert.ok(evidence.build.some((r: any) => r.command.includes('-c') && r.command.some((p: string) => p.endsWith('/bootstrap/runtime_local.c'))));
  assert.ok(evidence.build.some((r: any) => r.command.includes('-c') && r.command.some((p: string) => p.endsWith('/bootstrap/runtime_control.cpp'))));
  const expectPass: Record<string, RegExp> = {
    'mem-safe': /^PASS production target-thread safe readers\/writers/m,
    'local-controller': /^PASS production nested controller args rejected and oversized handler reply/m,
  };
  for (const mode of modes) {
    const row = evidence.cases[mode];
    assert.ok(row, String(result?.stderr || `missing fixture mode ${mode}`));
    assert.equal(row.exit, 0, `${row.stdout}\n${row.stderr}`);
    assert.equal(row.stderr, '');
    assert.match(String(row.stdout), expectPass[mode]);
  }
});

