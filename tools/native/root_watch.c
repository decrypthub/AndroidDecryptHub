// Root-side collector. perf records the real target execution; no ptrace, app patch,
// function replay, SELinux change, or in-process agent dependency is involved.
//
// 2026-11-13: a run may watch up to four hardware slots on the same thread and, on every
// event, read small memory windows derived from the sampled registers. These process reads
// happen AFTER perf delivers the record; the target has already resumed. Only the register
// set and PERF_SAMPLE_STACK_USER are kernel snapshots of the hit. The Host can resolve
// windows wholly covered by that stack snapshot; heap reads are asynchronous evidence.
//
// 2026-12-25 (2.0 VMP upgrades):
// - mode=profile: zero-patch PERF_COUNT_SW_CPU_CLOCK sampling (period=<us>) with full
//   IP + TID + callchain + ARM64 registers + optional stack.
// - tid=0 (explicit process-wide allThreads mode): scans /proc/<pid>/task at startup and
//   periodically during the run to auto-attach newly spawned VMP worker threads.
// - dyn=REG[+/-OFF]:WIDTH:MODE: two-stage dynamic hardware watchpoint — when bp[0] hits on
//   a thread, computes addr = regs[REG] + OFF and dynamically arms HW_BREAKPOINT_{W|R|RW}
//   on that hitting TID for per-call heap/VM-context buffers.
// 2026-12-25 (2.1 short-lived worker thread upgrades):
// - scope=per-cpu (with tid=0): opens perf_event_open(pid=-1, cpu=c) across every CPU in
//   /sys/devices/system/cpu/possible and filters sample_pid == target_pid. Catches newly
//   spawned short-lived worker threads on their very first instruction without /proc/task lag.
// - exclude_main=1: ignores sample_tid == pid (main-thread noise) before pause/dynamicWatch/quota.
// - stop_on_hit=1: sends SIGSTOP on matching Stage-1 hits, waits briefly for TASK_STOPPED,
//   arms Stage-2 dynamicWatch + reads mem= windows consistently, then immediately sends SIGCONT
//   (with signal/atexit SIGCONT safeguards so the target process can never be left frozen).
// - dyn=[@]REG[+/-OFF][@POST_OFF]:WIDTH:MODE: optional leading '@' dereferences a pointer stored
//   in a VM context struct (*(REG+OFF)+POST_OFF) before arming the Stage-2 watchpoint.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef BPF_PSEUDO_MAP_FD
#define BPF_PSEUDO_MAP_FD 1
#endif
#ifndef BPF_ATOMIC
#define BPF_ATOMIC 0xc0
#endif
#ifndef BPF_FETCH
#define BPF_FETCH 0x01
#endif

#define VERSION "ADH_ROOT_WATCH_V1"
// https://github.com/torvalds/linux/blob/v5.10/arch/arm64/include/uapi/asm/perf_regs.h
#define REGS 33 // Linux arm64 perf ABI: x0..x29, lr, sp, pc (not pstate).
#define PAGES_SINGLE 256
#define PAGES_MULTI 32
#define PAGES_PERCPU 128
#define MAX_BP_SPECS_PERF 4
#define MAX_BP_SPECS 16
#define HW_BREAKPOINT_RET 0x80000000U
#define MAX_WATCH_SLOTS 256
#define MAX_TRACKED_TIDS 256
#define MAX_KNOWN_TIDS 8192
#define MAX_CPUS 128
#define MAX_DYN_ARMS 16
#define MAX_MEM 6
#define MAX_MEM_BYTES 1024
#define MAX_MEM_TOTAL 4096
#define MAX_MEM_BYTES_UPROBE 32768
#define MAX_MEM_TOTAL_UPROBE 65536
#define MAX_REG_FILTER_VALS 16
#define MAX_EVENTS_BP 2048
#define MAX_EVENTS_PROFILE 8192
#define MAX_EVENTS_UPROBE 8192
#define MAX_BIN_OUT_BYTES (32ULL * 1024 * 1024)
#define GATE_MAP_ENTRIES 4096

static volatile sig_atomic_t stopping;
static volatile sig_atomic_t g_stopped_pid;
static void resume_target(void) {
    pid_t p = (pid_t)g_stopped_pid;
    if (p > 0) {
        g_stopped_pid = 0;
        (void)kill(p, SIGCONT);
    }
}
static void on_signal(int sig) {
    (void)sig;
    resume_target();
    stopping = 1;
}
static int64_t millis(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
static int fail(const char *stage) {
    printf("{\"ready\":false,\"stage\":\"%s\",\"errno\":%d,\"error\":\"%s\"}\n", stage, errno, strerror(errno));
    return 1;
}
// Numeric grammar is shared with the Host/Device validators: 0x/0X hex requires explicit
// prefix and at least one hex digit; everything else is base-10 with no leading-zero form
// (so "010" is rejected rather than silently parsed as octal). Never use base 0.
static int number(const char *s, uint64_t *out) {
    if (!s || !*s || *s == '-' || *s == '+') return 0;
    int base = 10;
    const char *digits = s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; digits = s + 2; if (!*digits) return 0; }
    if (base == 10 && digits[0] == '0' && digits[1]) return 0;
    for (const char *p = digits; *p; p++) {
        if (base == 16) {
            if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F'))) return 0;
        } else if (!(*p >= '0' && *p <= '9')) return 0;
    }
    char *end = NULL; errno = 0; uint64_t v = strtoull(digits, &end, base);
    if (errno || !end || end == digits || *end) return 0;
    *out = v;
    return 1;
}
static int parse_signed_offset(const char *s, const char *end, int64_t *out) {
    if (!s || !end || s >= end) return 0;
    const char *p = s;
    if (*p == '+' || *p == '-') p++;
    if (p >= end) return 0;
    int base = 10;
    const char *digits = p;
    if (end - p >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; digits = p + 2; if (digits >= end) return 0; }
    else if (p[0] == '0' && end - p > 1) return 0; // reject leading-zero decimal offsets
    for (const char *q = digits; q < end; q++) {
        if (base == 16) {
            if (!((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f') || (*q >= 'A' && *q <= 'F'))) return 0;
        } else if (!(*q >= '0' && *q <= '9')) return 0;
    }
    size_t len = (size_t)(end - s);
    char buf[40];
    if (len >= sizeof(buf)) return 0;
    memcpy(buf, s, len); buf[len] = 0;
    char *stop = NULL; errno = 0;
    long long v = strtoll(buf, &stop, base == 16 ? 0 : 10);
    if (errno || !stop || stop != buf + len) return 0;
    *out = (int64_t)v;
    return 1;
}
static int is_uuid(const char *s) {
    if (!s || strlen(s) != 36) return 0;
    for (int i = 0; i < 36; i++) {
        char c = s[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (c != '-') return 0; }
        else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}
static int valid_stop_file(const char *path) {
    if (!path || path[0] != '/' || strstr(path, "..") != NULL) return 0;
    const char *legacy = "/data/local/tmp/adh-root-watch-stop-";
    size_t legacy_len = strlen(legacy);
    if (!strncmp(path, legacy, legacy_len)) return is_uuid(path + legacy_len);
    const char *slash = strrchr(path, '/');
    if (!slash) return 0;
    const char *name = slash + 1;
    size_t nlen = strlen(name);
    if (nlen != 41 || strcmp(name + 36, ".stop") != 0) return 0;
    char uuid[37]; memcpy(uuid, name, 36); uuid[36] = 0;
    return is_uuid(uuid);
}
static int valid_bin_out_file(const char *path) {
    if (!path || path[0] != '/' || strstr(path, "..") != NULL) return 0;
    size_t plen = strlen(path);
    if (plen < 41 || plen > 240 || strcmp(path + plen - 4, ".bin") != 0) return 0;
    const char *tmp_pref = "/data/local/tmp/adh-root-watch-";
    if (!strncmp(path, tmp_pref, strlen(tmp_pref))) return 1;
    const char *slash = strrchr(path, '/');
    if (!slash) return 0;
    const char *name = slash + 1;
    if (strlen(name) != 40) return 0;
    char uuid[37]; memcpy(uuid, name, 36); uuid[36] = 0;
    return is_uuid(uuid);
}
static void ring_copy(void *out, const unsigned char *ring, size_t size, uint64_t at, size_t n) {
    size_t off = at % size, first = n < size - off ? n : size - off;
    memcpy(out, ring + off, first);
    if (first < n) memcpy((char *)out + first, ring, n - first);
}
static uint64_t u64(const unsigned char *p) { uint64_t n; memcpy(&n, p, 8); return n; }

// ---- memory windows -------------------------------------------------------
// Grammar: [@]REG[+/-OFFSET][:LEN]
//   "x13:32"       bytes at the address held in x13
//   "@x12+0x40:16" dereference (x12+0x40), then read 16 bytes at that pointer
// REG is x0..x30, sp, lr or pc. OFFSET accepts 0x.. or decimal. LEN defaults to 16.
struct memspec { char text[64]; int reg; int depth; unsigned len; int64_t off[4]; };
static struct memspec mems[MAX_MEM];
static int mem_count;
static unsigned mem_total_bytes;

struct reg_filter_spec {
    int enabled;
    int is_range;
    int reg;
    int count;
    uint64_t values[MAX_REG_FILTER_VALS];
    uint64_t range_lo;
    uint64_t range_hi;
};
static struct reg_filter_spec g_reg_filter;
static uint64_t g_reg_filtered = 0;

struct gate_spec {
    int enabled;
    uint64_t arm_addr;
    uint64_t ttl_ms;
};
static struct gate_spec g_gate;
// Gate HASH map value: timestamp plus the arming task_struct pointer. Comparing the current
// task pointer on capture prevents a reused TID from inheriting an unexpired gate entry when
// the original thread exits within ttl_ms. The map is bounded at GATE_MAP_ENTRIES; the
// collector periodically prunes entries older than ttl_ms, and a failed arm update increments
// ctrl[6] (gateOverflow, fail-closed and reported as incomplete).
struct gate_map_value {
    uint64_t armed_ns;
    uint64_t task;
};
enum post_filter_kind {
    PF_NONE = 0,
    PF_AES128 = 1,
    PF_AES256 = 2,
    PF_AES_ANY = 3,
    PF_ZLIB = 4,
    PF_MIN_ENTROPY = 5,
    PF_ASCII_PREFIX = 6
};
static int g_post_filter = PF_NONE;
static int g_use_ebpf_uprobe = 0;
static int g_fallback_perf = 0;
static int g_did_fallback_perf = 0;
static const char *g_bin_out_path = NULL;
static FILE *g_bin_out_fp = NULL;
static uint64_t g_bin_out_offset = 0;
static int g_bin_out_error = 0;

static const char *post_filter_name(int pf) {
    switch (pf) {
        case PF_AES128: return "aes128_sched";
        case PF_AES256: return "aes256_sched";
        case PF_AES_ANY: return "aes_sched";
        case PF_ZLIB: return "zlib_magic";
        case PF_MIN_ENTROPY: return "min_entropy";
        case PF_ASCII_PREFIX: return "ascii_prefix";
        default: return NULL;
    }
}

static int reg_of(const char *s, size_t n) {
    if (n == 2 && s[0] == 'x' && s[1] >= '0' && s[1] <= '9') return s[1] - '0';
    if (n == 3 && s[0] == 'x' && s[1] >= '1' && s[1] <= '3' && s[2] >= '0' && s[2] <= '9') {
        int v = (s[1] - '0') * 10 + (s[2] - '0');
        return v <= 30 ? v : -1;
    }
    if (n == 2 && !strncmp(s, "lr", 2)) return 30;
    if (n == 2 && !strncmp(s, "sp", 2)) return 31;
    if (n == 2 && !strncmp(s, "pc", 2)) return 32;
    return -1;
}
static int parse_mem(const char *text) {
    if (mem_count >= MAX_MEM || !text || !*text) return 0;
    struct memspec m; memset(&m, 0, sizeof(m));
    if (strlen(text) >= sizeof(m.text)) return 0;
    snprintf(m.text, sizeof(m.text), "%s", text);
    const char *p = text;
    while (*p == '@' && m.depth < 3) { m.depth++; p++; }
    if (*p == '@') return 0; // more than 3 leading dereferences
    const char *colon = strchr(p, ':');
    const char *head_end = colon ? colon : p + strlen(p);
    if (head_end <= p) return 0;
    // Grammar: @{0,3}REG[+/-OFF](@[+-]HOP)*[:LEN], with at most `depth` hop segments after
    // the register segment. The first segment is REG[+/-OFF]; every later '@'-separated
    // segment is the offset added before that hop's dereference. Unconsumed trailing syntax
    // (for example x0@0x10:8 with zero leading '@') is rejected, never silently ignored.
    const char *seg = p;
    const char *at = memchr(seg, '@', (size_t)(head_end - seg));
    const char *seg_end = at ? at : head_end;
    const char *sign = NULL;
    for (const char *q = seg; q < seg_end; q++) if (*q == '+' || *q == '-') { sign = q; break; }
    size_t reg_len = sign ? (size_t)(sign - seg) : (size_t)(seg_end - seg);
    m.reg = reg_of(seg, reg_len);
    if (m.reg < 0) return 0;
    if (sign && !parse_signed_offset(sign, seg_end, &m.off[0])) return 0;
    int hops = 0;
    const char *q = at;
    while (q && q < head_end) {
        const char *hs = q + 1;
        const char *next = memchr(hs, '@', (size_t)(head_end - hs));
        const char *he = next ? next : head_end;
        if (he == hs) return 0; // bare '@' hop
        if (hops >= m.depth) return 0; // trailing/unconsumed hop syntax or hop count > leading '@'
        if (!parse_signed_offset(hs, he, &m.off[hops + 1])) return 0;
        hops++;
        q = next;
    }
    m.len = 16;
    unsigned max_win = g_use_ebpf_uprobe ? MAX_MEM_BYTES_UPROBE : MAX_MEM_BYTES;
    unsigned max_tot = g_use_ebpf_uprobe ? MAX_MEM_TOTAL_UPROBE : MAX_MEM_TOTAL;
    if (colon) {
        uint64_t v = 0;
        const char *len = colon + 1;
        if (len[0] == '0' && (len[1] == 'x' || len[1] == 'X') && len[2] == '0') return 0; // leading-zero hex like Host/Device
        if (!number(len, &v) || v == 0 || v > max_win) return 0;
        m.len = (unsigned)v;
    }
    if (mem_total_bytes + m.len > max_tot) return 0;
    mem_total_bytes += m.len;
    mems[mem_count++] = m;
    return 1;
}

static int parse_reg_filter(const char *text) {
    if (!text || !*text || g_reg_filter.enabled) return 0;
    const char *eq = strchr(text, '=');
    if (!eq || eq == text || !eq[1]) return 0;
    int reg = reg_of(text, (size_t)(eq - text));
    if (reg < 0 || reg >= REGS) return 0;
    const char *p = eq + 1;
    // Range form: filter=x21=0x6c80000000..0x6c80200000 (inclusive)
    const char *dots = strstr(p, "..");
    if (dots) {
        size_t l1 = (size_t)(dots - p);
        const char *p2 = dots + 2;
        size_t l2 = strlen(p2);
        if (l1 < 3 || l1 > 18 || l2 < 3 || l2 > 18 || p[0] != '0' || p2[0] != '0') return 0;
        char b1[24], b2[24];
        memcpy(b1, p, l1); b1[l1] = 0;
        memcpy(b2, p2, l2); b2[l2] = 0;
        uint64_t lo = 0, hi = 0;
        if (!number(b1, &lo) || !number(b2, &hi) || lo > hi) return 0;
        g_reg_filter.enabled = 1;
        g_reg_filter.is_range = 1;
        g_reg_filter.reg = reg;
        g_reg_filter.range_lo = lo;
        g_reg_filter.range_hi = hi;
        return 1;
    }
    int count = 0;
    while (*p) {
        if (count >= MAX_REG_FILTER_VALS) return 0;
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len < 3 || len > 18 || p[0] != '0' || (p[1] != 'x' && p[1] != 'X')) return 0;
        char buf[24];
        memcpy(buf, p, len);
        buf[len] = 0;
        uint64_t v = 0;
        if (!number(buf, &v)) return 0;
        g_reg_filter.values[count++] = v;
        if (!comma) break;
        p = comma + 1;
        if (!*p) return 0;
    }
    if (count == 0) return 0;
    g_reg_filter.enabled = 1;
    g_reg_filter.is_range = 0;
    g_reg_filter.reg = reg;
    g_reg_filter.count = count;
    return 1;
}

static int parse_gate(const char *text) {
    if (!text || !*text || g_gate.enabled) return 0;
    const char *colon = strchr(text, ':');
    if (!colon || colon == text || !colon[1]) return 0;
    char abuf[32];
    size_t alen = (size_t)(colon - text);
    if (alen == 0 || alen >= sizeof(abuf)) return 0;
    memcpy(abuf, text, alen); abuf[alen] = 0;
    uint64_t arm = 0, ttl = 0;
    if (!number(abuf, &arm) || !number(colon + 1, &ttl) || arm == 0 || (arm & 3u) != 0 || ttl < 1 || ttl > 10000) return 0;
    g_gate.enabled = 1;
    g_gate.arm_addr = arm;
    g_gate.ttl_ms = ttl;
    return 1;
}

// ---- two-stage dynamic watchpoint spec: dyn=[@]REG[+/-OFF][@POST_OFF]:WIDTH:w|r|rw --
struct dyn_spec {
    int enabled;
    int deref;
    int reg;
    int64_t offset;
    int64_t post_offset;
    uint32_t width;
    uint32_t type;
    char mode_str[4];
};
static struct dyn_spec g_dyn;

static int parse_dyn(const char *text) {
    if (!text || !*text || g_dyn.enabled) return 0;
    const char *p = text;
    int deref = 0;
    if (*p == '@') { deref = 1; p++; }
    const char *c1 = strchr(p, ':');
    if (!c1) return 0;
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2) return 0;
    const char *at_post = NULL;
    for (const char *q = p; q < c1; q++) if (*q == '@') { at_post = q; break; }
    if (at_post && !deref) return 0;
    const char *seg1_end = at_post ? at_post : c1;
    size_t head_len = (size_t)(seg1_end - p);
    const char *sign = NULL;
    for (size_t i = 0; i < head_len; i++) if (p[i] == '+' || p[i] == '-') { sign = p + i; break; }
    size_t reg_len = sign ? (size_t)(sign - p) : head_len;
    int reg = reg_of(p, reg_len);
    if (reg < 0 || reg > 31) return 0;
    int64_t off = 0, post_off = 0;
    if (sign && !parse_signed_offset(sign, seg1_end, &off)) return 0;
    if (at_post) {
        if (at_post + 1 == c1) return 0;
        if (!parse_signed_offset(at_post + 1, c1, &post_off)) return 0;
    }
    char wbuf[16];
    size_t wlen = (size_t)(c2 - (c1 + 1));
    if (wlen == 0 || wlen >= sizeof(wbuf)) return 0;
    memcpy(wbuf, c1 + 1, wlen); wbuf[wlen] = 0;
    uint64_t width = 0;
    if (!number(wbuf, &width) || !(width == 1 || width == 2 || width == 4 || width == 8)) return 0;
    const char *ms = c2 + 1;
    uint32_t type = !strcmp(ms, "w") ? HW_BREAKPOINT_W : !strcmp(ms, "r") ? HW_BREAKPOINT_R :
                    !strcmp(ms, "rw") ? HW_BREAKPOINT_RW : 0;
    if (!type) return 0;
    g_dyn.enabled = 1;
    g_dyn.deref = deref;
    g_dyn.reg = reg;
    g_dyn.offset = off;
    g_dyn.post_offset = post_off;
    g_dyn.width = (uint32_t)width;
    g_dyn.type = type;
    snprintf(g_dyn.mode_str, sizeof(g_dyn.mode_str), "%s", ms);
    return 1;
}

// Root reading another process' memory is allowed on this product ROM; both routes are tried
// so an SELinux denial on one is reported as data, never as "no window".
static int read_target(pid_t pid, uint64_t addr, void *buf, size_t n) {
    struct iovec local = { buf, n }, remote = { (void *)(uintptr_t)addr, n };
    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) == (ssize_t)n) return 0;
    char path[40]; snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t got = pread(fd, buf, n, (off_t)addr);
    close(fd);
    return got == (ssize_t)n ? 0 : -1;
}
static void print_hex(const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

// ---- perf slot table (breakpoints, profile slots, multi-thread & dynamic) -
struct bp_cfg {
    uint64_t addr;
    uint32_t width;
    uint32_t type;
};
static struct bp_cfg bp_cfgs[MAX_BP_SPECS];
static int bp_cfg_count;

struct perf_slot {
    int bp_index;      // 0..3 for configured slots, 10+ for dynamic stage-2 watchpoints
    int is_dynamic;
    int is_profile;
    int is_per_cpu;
    int cpu;
    pid_t tid;
    uint64_t addr;
    uint32_t width;
    uint32_t type;
    int fd;
    size_t map_size, data_size;
    struct perf_event_mmap_page *meta;
    unsigned char *data;
};
static struct perf_slot slots[MAX_WATCH_SLOTS];
static struct pollfd slot_pfds[MAX_WATCH_SLOTS];
static int slot_count;

static pid_t tracked_tids[MAX_TRACKED_TIDS];
static int tracked_tid_count;

struct dyn_armed { pid_t tid; uint64_t addr; };
static struct dyn_armed dyn_arms[MAX_DYN_ARMS];
static int dyn_arm_count;

static int g_per_cpu = 0;
static int g_exclude_main = 0;
static int g_new_threads_only = 0;
static int g_stop_on_hit = 0;
static int g_possible_cpus = 0;
static int g_opened_cpus = 0;
static uint64_t g_other_pid_filtered = 0;
static uint64_t g_main_thread_filtered = 0;
static uint64_t g_known_thread_filtered = 0;
static pid_t g_known_tids[MAX_KNOWN_TIDS];
static int g_known_tid_count = 0;

static void snapshot_known_tids(pid_t pid) {
    g_known_tid_count = 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/task", (int)pid);
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && g_known_tid_count < MAX_KNOWN_TIDS) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        uint64_t tv = 0;
        if (!number(de->d_name, &tv) || tv == 0 || tv > INT32_MAX) continue;
        g_known_tids[g_known_tid_count++] = (pid_t)tv;
    }
    closedir(d);
}
static int tid_was_known(pid_t tid) {
    for (int i = 0; i < g_known_tid_count; i++) if (g_known_tids[i] == tid) return 1;
    return 0;
}

static int parse_possible_cpus(int *out, int cap) {
    int count = 0;
    FILE *f = fopen("/sys/devices/system/cpu/possible", "r");
    if (f) {
        char buf[256] = "";
        if (fgets(buf, sizeof(buf), f)) {
            const char *p = buf;
            while (*p && count < cap) {
                while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r' || *p == '\t') p++;
                if (!*p) break;
                char *end = NULL;
                long lo = strtol(p, &end, 10);
                if (end == p || lo < 0 || lo >= MAX_CPUS) break;
                long hi = lo;
                if (*end == '-') {
                    char *end2 = NULL;
                    hi = strtol(end + 1, &end2, 10);
                    if (end2 == end + 1 || hi < lo || hi >= MAX_CPUS) break;
                    end = end2;
                }
                for (long c = lo; c <= hi && count < cap; c++) out[count++] = (int)c;
                p = end;
            }
        }
        fclose(f);
    }
    if (count == 0) {
        long n = sysconf(_SC_NPROCESSORS_CONF);
        if (n <= 0) n = 1;
        if (n > cap) n = cap;
        for (int c = 0; c < (int)n; c++) out[count++] = c;
    }
    return count;
}

static int open_perf_slot(struct perf_slot *s, pid_t tid, int cpu, int bp_index, int is_profile, int is_dynamic,
                          uint64_t addr, uint64_t width, uint32_t type, uint64_t period_us,
                          uint64_t stack_bytes, size_t pages) {
    struct perf_event_attr attr = {0};
    attr.size = sizeof(attr);
    if (is_profile) {
        attr.type = PERF_TYPE_SOFTWARE;
        attr.config = PERF_COUNT_SW_CPU_CLOCK;
        attr.sample_period = period_us * 1000ULL;
        attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME |
                           PERF_SAMPLE_CALLCHAIN | PERF_SAMPLE_REGS_USER;
    } else {
        attr.type = PERF_TYPE_BREAKPOINT;
        attr.bp_type = type;
        attr.bp_addr = addr;
        attr.bp_len = width;
        attr.sample_period = 1;
        attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_ADDR |
                           PERF_SAMPLE_CALLCHAIN | PERF_SAMPLE_REGS_USER;
    }
    attr.sample_regs_user = (UINT64_C(1) << REGS) - 1;
    if (stack_bytes) { attr.sample_type |= PERF_SAMPLE_STACK_USER; attr.sample_stack_user = stack_bytes; }
    // mmap of a task event with inherit enabled is rejected on the reference kernel.
    // Multi-thread coverage uses either per-TID /proc/<pid>/task scanning (allThreads)
    // or system-wide per-CPU events (pid=-1, cpu=c) filtered by sample_pid == target_pid.
    attr.inherit = 0; attr.disabled = 1; attr.exclude_kernel = 1; attr.exclude_hv = 1; attr.wakeup_events = 1;
    int fd = syscall(__NR_perf_event_open, &attr, (int)tid, cpu, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t data_size = page * pages, map_size = data_size + page;
    struct perf_event_mmap_page *meta = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (meta == MAP_FAILED) { int err = errno; close(fd); errno = err; return -1; }
    s->bp_index = bp_index;
    s->is_dynamic = is_dynamic;
    s->is_profile = is_profile;
    s->is_per_cpu = (tid == -1 && cpu >= 0);
    s->cpu = cpu;
    s->tid = tid;
    s->addr = addr;
    s->width = (uint32_t)width;
    s->type = type;
    s->fd = fd;
    s->map_size = map_size;
    s->data_size = data_size;
    s->meta = meta;
    s->data = (unsigned char *)meta + page;
    return 0;
}
static void close_perf_slot(struct perf_slot *s) {
    if (s->fd >= 0) { (void)ioctl(s->fd, PERF_EVENT_IOC_DISABLE, 0); munmap(s->meta, s->map_size); close(s->fd); }
    s->fd = -1;
}
static void remove_perf_slot(int idx) {
    pid_t removed_tid = slots[idx].tid;
    close_perf_slot(&slots[idx]);
    if (idx < slot_count - 1) {
        slots[idx] = slots[slot_count - 1];
        slot_pfds[idx] = slot_pfds[slot_count - 1];
    }
    slot_count--;
    if (removed_tid > 0) {
        int still_used = 0;
        for (int i = 0; i < slot_count; i++) {
            if (slots[i].tid == removed_tid) { still_used = 1; break; }
        }
        if (!still_used) {
            for (int i = 0; i < tracked_tid_count; i++) {
                if (tracked_tids[i] == removed_tid) {
                    tracked_tids[i] = tracked_tids[tracked_tid_count - 1];
                    tracked_tid_count--;
                    break;
                }
            }
        }
    }
}
static int tid_is_tracked(pid_t tid) {
    for (int i = 0; i < tracked_tid_count; i++) if (tracked_tids[i] == tid) return 1;
    return 0;
}
static int attach_per_cpu(uint64_t stack_bytes, int *err_out) {
    int cpus[MAX_CPUS];
    int ncpus = parse_possible_cpus(cpus, MAX_CPUS);
    g_possible_cpus = ncpus;
    g_opened_cpus = 0;
    int last_err = 0;
    for (int ci = 0; ci < ncpus; ci++) {
        int cpu = cpus[ci];
        if (slot_count + bp_cfg_count > MAX_WATCH_SLOTS) { last_err = ENOSPC; break; }
        int base = slot_count;
        int cpu_ok = 1;
        for (int i = 0; i < bp_cfg_count; i++) {
            struct perf_slot s; memset(&s, 0, sizeof(s)); s.fd = -1;
            if (open_perf_slot(&s, (pid_t)-1, cpu, i, 0, 0,
                               bp_cfgs[i].addr, bp_cfgs[i].width, bp_cfgs[i].type, 0, stack_bytes, PAGES_PERCPU)) {
                last_err = errno;
                cpu_ok = 0;
                break;
            }
            slots[slot_count] = s;
            slot_pfds[slot_count].fd = s.fd;
            slot_pfds[slot_count].events = POLLIN;
            slot_pfds[slot_count].revents = 0;
            slot_count++;
        }
        if (cpu_ok) {
            g_opened_cpus++;
        } else {
            for (int j = base; j < slot_count; j++) close_perf_slot(&slots[j]);
            slot_count = base;
            // Offline/hotplugged CPUs return ENODEV; continue opening remaining CPUs.
            if (last_err != ENODEV && g_opened_cpus == 0 && ci == ncpus - 1) break;
        }
    }
    if (g_opened_cpus <= 0) {
        if (err_out) *err_out = last_err ? last_err : ENODEV;
        return -1;
    }
    return g_opened_cpus;
}
static int attach_tid(pid_t tid, int is_profile, uint64_t period_us, uint64_t stack_bytes,
                      size_t pages, int enable_now, int *err_out) {
    if (tid_is_tracked(tid)) return 0;
    int need = is_profile ? 1 : bp_cfg_count;
    if (slot_count + need > MAX_WATCH_SLOTS || tracked_tid_count >= MAX_TRACKED_TIDS) {
        if (err_out) *err_out = ENOSPC;
        return -1;
    }
    int base = slot_count;
    for (int i = 0; i < need; i++) {
        struct perf_slot s; memset(&s, 0, sizeof(s)); s.fd = -1;
        uint64_t a = is_profile ? 0 : bp_cfgs[i].addr;
        uint32_t w = is_profile ? 0 : bp_cfgs[i].width;
        uint32_t t = is_profile ? 0 : bp_cfgs[i].type;
        if (open_perf_slot(&s, tid, -1, i, is_profile, 0, a, w, t, period_us, stack_bytes, pages)) {
            int err = errno;
            for (int j = base; j < slot_count; j++) close_perf_slot(&slots[j]);
            slot_count = base;
            if (err_out) *err_out = err;
            return -1;
        }
        slots[slot_count] = s;
        slot_pfds[slot_count].fd = s.fd;
        slot_pfds[slot_count].events = POLLIN;
        slot_pfds[slot_count].revents = 0;
        slot_count++;
    }
    if (enable_now) {
        for (int j = base; j < slot_count; j++) (void)ioctl(slots[j].fd, PERF_EVENT_IOC_ENABLE, 0);
    }
    tracked_tids[tracked_tid_count++] = tid;
    return 1;
}
static int scan_process_threads(pid_t pid, int is_profile, uint64_t period_us,
                                uint64_t stack_bytes, int enable_now) {
    char path[64]; snprintf(path, sizeof(path), "/proc/%d/task", (int)pid);
    DIR *d = opendir(path);
    if (!d) return 0;
    int attached = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        uint64_t tv = 0;
        if (!number(de->d_name, &tv) || tv == 0 || tv > INT32_MAX) continue;
        int rc = attach_tid((pid_t)tv, is_profile, period_us, stack_bytes, PAGES_MULTI, enable_now, NULL);
        if (rc > 0) attached++;
    }
    closedir(d);
    return attached;
}
static int dyn_already_armed(pid_t tid, uint64_t addr) {
    for (int i = 0; i < dyn_arm_count; i++) {
        if (dyn_arms[i].tid == tid && dyn_arms[i].addr == addr) return 1;
    }
    return 0;
}
static int arm_dynamic_watch(pid_t tid, uint64_t addr, uint64_t stack_bytes, char *err_buf, size_t err_sz) {
    if (!g_dyn.enabled) return 0;
    if (!addr || (addr % g_dyn.width) != 0) {
        snprintf(err_buf, err_sz, "unaligned-or-null-addr");
        return -1;
    }
    if (dyn_already_armed(tid, addr)) return 0;
    if (dyn_arm_count >= MAX_DYN_ARMS || slot_count >= MAX_WATCH_SLOTS) {
        snprintf(err_buf, err_sz, "dynamic-watch-limit");
        return -1;
    }
    struct perf_slot s; memset(&s, 0, sizeof(s)); s.fd = -1;
    size_t pages = (tracked_tid_count > 1 || g_per_cpu) ? PAGES_MULTI : PAGES_SINGLE;
    if (open_perf_slot(&s, tid, -1, 10 + dyn_arm_count, 0, 1, addr, g_dyn.width, g_dyn.type, 0, stack_bytes, pages)) {
        snprintf(err_buf, err_sz, "perf_event_open-errno-%d", errno);
        return -1;
    }
    if (ioctl(s.fd, PERF_EVENT_IOC_ENABLE, 0)) {
        int e = errno;
        close_perf_slot(&s);
        snprintf(err_buf, err_sz, "enable-errno-%d", e);
        return -1;
    }
    slots[slot_count] = s;
    slot_pfds[slot_count].fd = s.fd;
    slot_pfds[slot_count].events = POLLIN;
    slot_pfds[slot_count].revents = 0;
    slot_count++;
    dyn_arms[dyn_arm_count].tid = tid;
    dyn_arms[dyn_arm_count].addr = addr;
    dyn_arm_count++;
    return 1;
}

static int wait_tid_stopped(pid_t pid, pid_t tid) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", (int)pid, (int)tid);
    for (int attempt = 0; attempt < 40; attempt++) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[512];
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n > 0) {
                buf[n] = 0;
                const char *rp = strrchr(buf, ')');
                if (rp && rp[1] == ' ' && (rp[2] == 'T' || rp[2] == 't')) return 1;
            }
        }
        usleep(50);
    }
    return 0;
}

struct mem_capture {
    uint64_t addr;
    const char *err;
    unsigned char buf[MAX_MEM_BYTES];
    int paused_consistent;
};

static void capture_mem(pid_t pid, const uint64_t *regs, struct mem_capture *out, int paused_consistent) {
    for (int i = 0; i < mem_count; i++) {
        struct memspec *m = &mems[i];
        uint64_t addr = (uint64_t)((int64_t)regs[m->reg] + m->off[0]);
        const char *err = NULL;
        for (int d = 0; d < m->depth && !err; d++) {
            uint64_t ptr = 0;
            if (read_target(pid, addr, &ptr, 8)) err = "unreadable-pointer";
            else if (!ptr) err = "null-pointer";
            else addr = (uint64_t)((int64_t)ptr + m->off[d + 1]);
        }
        if (!err && read_target(pid, addr, out[i].buf, m->len)) err = "unreadable";
        out[i].addr = addr;
        out[i].err = err;
        out[i].paused_consistent = paused_consistent;
    }
}

static void print_mem(const struct mem_capture *caps) {
    if (!mem_count) return;
    printf(",\"mem\":[");
    for (int i = 0; i < mem_count; i++) {
        const struct memspec *m = &mems[i];
        const struct mem_capture *c = &caps[i];
        const char *src = c->paused_consistent ? "process-memory-sigstop-paused" : "process-memory-after-sample";
        printf("%s{\"spec\":\"%s\",\"addr\":\"0x%llx\",\"source\":\"%s\",\"snapshotConsistent\":%s",
               i ? "," : "", m->text, (unsigned long long)c->addr, src,
               c->paused_consistent ? "true" : "false");
        if (c->err) printf(",\"error\":\"%s\"}", c->err);
        else { printf(",\"hex\":\""); print_hex(c->buf, m->len); printf("\"}"); }
    }
    printf("]");
}

static volatile uint64_t fixture_value;
static volatile uint64_t fixture_ptr;
static volatile uint64_t percpu_main_val;
static volatile uint64_t percpu_main_ptr;
static volatile uint64_t percpu_worker_val;
static volatile uint64_t percpu_worker_ptr;
static volatile uint64_t percpu_sink;

static int handle_sample(const struct perf_slot *slot, unsigned char *body, size_t n,
                         pid_t pid, pid_t expected_tid, uint64_t stack_bytes, uint64_t *samples,
                         int self_test, int self_test_percpu, uint64_t *self_ok, uint64_t addr) {
    // Profile samples omit PERF_SAMPLE_ADDR (8 bytes); breakpoint samples include it.
    size_t hdr_size = slot->is_profile ? 32 : 40;
    if (n < hdr_size) return 0;
    uint64_t ip = u64(body);
    uint32_t sample_pid, sample_tid;
    memcpy(&sample_pid, body + 8, 4);
    memcpy(&sample_tid, body + 12, 4);
    uint64_t time_ns = u64(body + 16);
    uint64_t address = slot->is_profile ? ip : u64(body + 24);
    uint64_t count = u64(body + (slot->is_profile ? 24 : 32));
    if (count > (n - hdr_size) / 8) return 0;
    if ((pid_t)sample_pid != pid) {
        if (g_per_cpu) g_other_pid_filtered++;
        return 0;
    }
    if (expected_tid > 0 && (pid_t)sample_tid != expected_tid) return 0;
    if (g_exclude_main && (pid_t)sample_tid == pid) {
        g_main_thread_filtered++;
        return 0;
    }
    if (g_new_threads_only && tid_was_known((pid_t)sample_tid)) {
        g_known_thread_filtered++;
        return 0;
    }
    size_t regoff = hdr_size + (size_t)count * 8;
    if (regoff + 8 + REGS * 8 > n || u64(body + regoff) != PERF_SAMPLE_REGS_ABI_64) return 0;
    uint64_t regs[REGS]; memcpy(regs, body + regoff + 8, sizeof(regs));
    if (g_reg_filter.enabled) {
        uint64_t rv = regs[g_reg_filter.reg];
        int matched = 0;
        if (g_reg_filter.is_range) {
            matched = (rv >= g_reg_filter.range_lo && rv <= g_reg_filter.range_hi);
        } else {
            for (int fi = 0; fi < g_reg_filter.count; fi++) {
                if (g_reg_filter.values[fi] == rv) { matched = 1; break; }
            }
        }
        if (!matched) {
            g_reg_filtered++;
            return 0;
        }
    }
    size_t stackoff = regoff + 8 + sizeof(regs); uint64_t captured = 0, reserved = 0;
    if (stack_bytes) {
        if (stackoff + 8 > n) return 0;
        reserved = u64(body + stackoff);
        if (reserved > stack_bytes || reserved > n - stackoff - 8 ||
            (reserved && stackoff + 8 + reserved + 8 > n)) return 0;
        if (reserved) captured = u64(body + stackoff + 8 + reserved);
        if (captured > reserved) return 0;
    }
    // Optional brief SIGSTOP around Stage-2 dynamicWatch arming + mem= snapshot.
    // Target is ALWAYS resumed via SIGCONT before stdout I/O, and signal/atexit guards also SIGCONT.
    int paused_target = 0, pause_confirmed = 0;
    int need_pause = g_stop_on_hit && !slot->is_dynamic && !slot->is_profile &&
                     (mem_count > 0 || (g_dyn.enabled && slot->bp_index == 0));
    if (need_pause) {
        g_stopped_pid = pid;
        if (kill(pid, SIGSTOP) == 0) {
            paused_target = 1;
            pause_confirmed = wait_tid_stopped(pid, (pid_t)sample_tid);
        } else {
            g_stopped_pid = 0;
        }
    }
    // Two-stage dynamic hardware watchpoint: when Stage-1 bp[0] hits on a thread,
    // immediately arm HW_BREAKPOINT_{W|R|RW} on (regs[dyn.reg] + dyn.offset) [or deref] for THAT TID.
    int dyn_rc = 0;
    uint64_t dyn_target = 0;
    char dyn_err[64] = "";
    if (g_dyn.enabled && !slot->is_dynamic && !slot->is_profile && slot->bp_index == 0) {
        uint64_t base_addr = (uint64_t)((int64_t)regs[g_dyn.reg] + g_dyn.offset);
        if (g_dyn.deref) {
            uint64_t ptr = 0;
            if (read_target(pid, base_addr, &ptr, 8) != 0) {
                snprintf(dyn_err, sizeof(dyn_err), "deref-unreadable");
                dyn_rc = -1;
            } else if (!ptr) {
                snprintf(dyn_err, sizeof(dyn_err), "deref-null");
                dyn_rc = -1;
            } else {
                dyn_target = (uint64_t)((int64_t)ptr + g_dyn.post_offset);
                dyn_rc = arm_dynamic_watch((pid_t)sample_tid, dyn_target, stack_bytes, dyn_err, sizeof(dyn_err));
            }
        } else {
            dyn_target = base_addr;
            dyn_rc = arm_dynamic_watch((pid_t)sample_tid, dyn_target, stack_bytes, dyn_err, sizeof(dyn_err));
        }
    }
    struct mem_capture mem_caps[MAX_MEM];
    if (mem_count > 0) capture_mem(pid, regs, mem_caps, paused_target && pause_confirmed);
    if (paused_target) resume_target();

    (*samples)++;
    printf("{\"seq\":%llu,\"bp\":%d,%s\"ip\":\"0x%llx\",\"pid\":%u,\"tid\":%u,\"timeNs\":\"%llu\",\"addr\":\"0x%llx\",\"regs\":[",
           (unsigned long long)*samples, slot->bp_index,
           slot->is_dynamic ? "\"dynamic\":true," : (slot->is_profile ? "\"profile\":true," : ""),
           (unsigned long long)ip, sample_pid, sample_tid,
           (unsigned long long)time_ns, (unsigned long long)address);
    for (int j = 0; j < REGS; j++) printf("%s\"0x%llx\"", j ? "," : "", (unsigned long long)regs[j]);
    printf("],\"chain\":[");
    size_t emitted_chain = count < 64 ? (size_t)count : 64;
    for (size_t j = 0; j < emitted_chain; j++) printf("%s\"0x%llx\"", j ? "," : "", (unsigned long long)u64(body + hdr_size + j * 8));
    printf("],\"chainTruncated\":%s", count > 64 ? "true" : "false");
    if (slot->is_per_cpu) printf(",\"cpu\":%d", slot->cpu);
    if (paused_target) printf(",\"pausedTarget\":true,\"pauseConfirmed\":%s", pause_confirmed ? "true" : "false");
    if (dyn_rc > 0) {
        printf(",\"dynamicWatchArmed\":{\"tid\":%u,\"addr\":\"0x%llx\",\"width\":%u,\"mode\":\"%s\"}",
               sample_tid, (unsigned long long)dyn_target, g_dyn.width, g_dyn.mode_str);
    } else if (dyn_rc < 0 && dyn_err[0]) {
        printf(",\"dynamicWatchError\":\"%s\"", dyn_err);
    }
    print_mem(mem_caps);
    printf(",\"stack\":{\"addr\":\"0x%llx\",\"requested\":%llu,\"got\":%llu,\"hex\":\"",
           (unsigned long long)regs[31], (unsigned long long)stack_bytes, (unsigned long long)captured);
    for (size_t j = 0; j < captured; j++) printf("%02x", body[stackoff + 8 + j]);
    puts("\"}}"); fflush(stdout);
    if (ferror(stdout)) stopping = 1;
    if (self_test && regs[0] == addr && regs[1] == (uint64_t)(uintptr_t)&fixture_value) *self_ok |= 1;
    if (self_test && slot->bp_index == 1) *self_ok |= 2;
    if (self_test_percpu) {
        if (!slot->is_dynamic && (pid_t)sample_tid != pid && paused_target && dyn_rc > 0) *self_ok |= 1;
        if (slot->is_dynamic && (pid_t)sample_tid != pid && address == (uint64_t)(uintptr_t)&percpu_worker_val) *self_ok |= 2;
    }
    return 1;
}

__attribute__((naked, noinline)) static void fixture(volatile uint64_t *p, uint64_t value) {
    __asm__ volatile("str x1, [x0]\nret");
}
__attribute__((naked, noinline)) static void fixture_load(volatile uint64_t *p) {
    __asm__ volatile("ldr x0, [x0]\nret");
}
__attribute__((noinline)) static void percpu_stage1_target(volatile uint64_t *ptr_slot) {
    // Realistic short-lived worker entry: x0 = &ptr_slot where *ptr_slot = &target_val.
    // Brief compute loop (~2-3ms) simulating VM interpreter setup before writing M,
    // then stores marker value to *ptr_slot so Stage-2 HW_BREAKPOINT_W catches it.
    volatile uint64_t *dst = (volatile uint64_t *)(uintptr_t)(*ptr_slot);
    uint64_t acc = 0x12345678ULL;
    for (int i = 0; i < 400000; i++) acc = (acc * 6364136223846793005ULL) + 1ULL;
    percpu_sink = acc;
    *dst = UINT64_C(0xdeadbeefcafebabe);
}
static void *percpu_worker_fn(void *arg) {
    (void)arg;
    percpu_stage1_target(&percpu_worker_ptr);
    return NULL;
}

// ---- eBPF + uprobe in-kernel collector backend ----------------------------
// Fixed, parameterized eBPF bytecode template (zero arbitrary bytecode upload).
// Runs synchronously inside the target thread's kernel uprobe context before
// returning to userspace: filters PID/TID/exclude_main/new_threads/regFilter
// and snapshots all 33 ARM64 registers + up to 6 mem= windows (up to 3-hop
// deref via bpf_probe_read_user) + optional user stack with zero SIGSTOP skid.

#define UPROBE_MEM_UNSET     0u
#define UPROBE_MEM_OK        1u
#define UPROBE_MEM_ERR_DEREF 2u
#define UPROBE_MEM_ERR_NULL  3u
#define UPROBE_MEM_ERR_READ  4u

struct uprobe_ev_hdr {
    uint64_t seq;
    uint64_t time_ns;
    uint64_t ip;
    uint32_t pid;
    uint32_t tid;
    uint32_t bp_idx;
    uint32_t stack_got;
    uint32_t flags;
    uint32_t pad;
    uint64_t regs[REGS];
    uint64_t mem_addr[MAX_MEM];
    uint32_t mem_status[MAX_MEM];
    uint32_t mem_got[MAX_MEM];
};
_Static_assert(sizeof(struct uprobe_ev_hdr) == 408, "uprobe_ev_hdr must be 408 bytes");

static const uint8_t RW_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};
static const uint32_t RW_AES_RCON[10] = {
    0x01000000u,0x02000000u,0x04000000u,0x08000000u,0x10000000u,
    0x20000000u,0x40000000u,0x80000000u,0x1b000000u,0x36000000u,
};
static inline uint32_t rw_subword(uint32_t w) {
    return ((uint32_t)RW_AES_SBOX[(w >> 24) & 0xffu] << 24) |
           ((uint32_t)RW_AES_SBOX[(w >> 16) & 0xffu] << 16) |
           ((uint32_t)RW_AES_SBOX[(w >> 8) & 0xffu] << 8) |
           (uint32_t)RW_AES_SBOX[w & 0xffu];
}
static inline uint32_t rw_rotword(uint32_t w) { return (w << 8) | (w >> 24); }
static inline uint32_t rw_rd32(const uint8_t *p, int be) {
    if (!be) { uint32_t v; memcpy(&v, p, 4); return v; }
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static int find_aes128_sched_key(const uint8_t *buf, size_t n, uint8_t key_out[16]) {
    if (!buf || n < 176) return 0;
    for (int be = 0; be <= 1; be++) {
        for (size_t off = 0; off + 176 <= n; off += 4) {
            const uint8_t *p = buf + off;
            uint32_t w0 = rw_rd32(p, be), w1 = rw_rd32(p + 4, be);
            uint32_t w2 = rw_rd32(p + 8, be), w3 = rw_rd32(p + 12, be);
            if ((w0 | w1 | w2 | w3) == 0) continue;
            uint32_t w4 = rw_rd32(p + 16, be), w5 = rw_rd32(p + 20, be);
            if (w4 != (w0 ^ rw_subword(rw_rotword(w3)) ^ RW_AES_RCON[0]) || w5 != (w1 ^ w4)) continue;
            int ok = 1;
            for (int i = 6; i < 44; i++) {
                uint32_t xp = rw_rd32(p + (size_t)(i - 1) * 4, be);
                uint32_t x4 = rw_rd32(p + (size_t)(i - 4) * 4, be);
                uint32_t v  = rw_rd32(p + (size_t)i * 4, be);
                uint32_t x  = ((i & 3) == 0) ? (rw_subword(rw_rotword(xp)) ^ RW_AES_RCON[i / 4 - 1]) : xp;
                if (v != (x4 ^ x)) { ok = 0; break; }
            }
            if (ok) {
                uint32_t kw[4] = { w0, w1, w2, w3 };
                for (int k = 0; k < 4; k++) {
                    key_out[k * 4 + 0] = (uint8_t)(kw[k] >> 24);
                    key_out[k * 4 + 1] = (uint8_t)(kw[k] >> 16);
                    key_out[k * 4 + 2] = (uint8_t)(kw[k] >> 8);
                    key_out[k * 4 + 3] = (uint8_t)(kw[k] & 0xffu);
                }
                return 1;
            }
        }
    }
    return 0;
}

static int find_aes256_sched_key(const uint8_t *buf, size_t n, uint8_t key_out[32]) {
    if (!buf || n < 240) return 0;
    for (int be = 0; be <= 1; be++) {
        for (size_t off = 0; off + 240 <= n; off += 4) {
            const uint8_t *p = buf + off;
            uint32_t kw[8];
            uint32_t any = 0;
            for (int k = 0; k < 8; k++) { kw[k] = rw_rd32(p + (size_t)k * 4, be); any |= kw[k]; }
            if (any == 0) continue;
            uint32_t w8 = rw_rd32(p + 32, be), w9 = rw_rd32(p + 36, be);
            if (w8 != (kw[0] ^ rw_subword(rw_rotword(kw[7])) ^ RW_AES_RCON[0]) || w9 != (kw[1] ^ w8)) continue;
            int ok = 1;
            for (int i = 10; i < 60; i++) {
                uint32_t xp = rw_rd32(p + (size_t)(i - 1) * 4, be);
                uint32_t x8 = rw_rd32(p + (size_t)(i - 8) * 4, be);
                uint32_t v  = rw_rd32(p + (size_t)i * 4, be);
                uint32_t x = xp;
                if ((i % 8) == 0) x = rw_subword(rw_rotword(xp)) ^ RW_AES_RCON[i / 8 - 1];
                else if ((i % 8) == 4) x = rw_subword(xp);
                if (v != (x8 ^ x)) { ok = 0; break; }
            }
            if (ok) {
                for (int k = 0; k < 8; k++) {
                    key_out[k * 4 + 0] = (uint8_t)(kw[k] >> 24);
                    key_out[k * 4 + 1] = (uint8_t)(kw[k] >> 16);
                    key_out[k * 4 + 2] = (uint8_t)(kw[k] >> 8);
                    key_out[k * 4 + 3] = (uint8_t)(kw[k] & 0xffu);
                }
                return 1;
            }
        }
    }
    return 0;
}
static int match_zlib_magic(const uint8_t *buf, size_t n) {
    if (!buf || n < 2) return 0;
    size_t scan = n < 16 ? n - 1 : 15;
    for (size_t i = 0; i < scan; i++) {
        uint8_t b0 = buf[i], b1 = buf[i + 1];
        if (b0 == 0x78 && (b1 == 0x01 || b1 == 0x5e || b1 == 0x9c || b1 == 0xda)) return 1;
        if (b0 == 0x1f && b1 == 0x8b) return 1;
    }
    return 0;
}
static int match_ascii_prefix(const uint8_t *buf, size_t n) {
    if (!buf || n < 8) return 0;
    for (size_t i = 0; i < 8; i++) {
        uint8_t c = buf[i];
        if (!((c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n')) return 0;
    }
    return 1;
}
static double rw_approx_log2(double x) {
    if (x <= 0.0) return 0.0;
    int exp2 = 0;
    while (x >= 2.0) { x *= 0.5; exp2++; }
    while (x < 1.0) { x *= 2.0; exp2--; }
    // x in [1, 2): fast Padé/polynomial ln(x)/ln(2) accurate to <0.002
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double ln_x = 2.0 * y * (1.0 + y2 * (1.0 / 3.0 + y2 * (1.0 / 5.0 + y2 * (1.0 / 7.0))));
    return (double)exp2 + ln_x * 1.4426950408889634;
}
static int match_min_entropy(const uint8_t *buf, size_t n, double thresh) {
    if (!buf || n < 64) return 0;
    uint32_t counts[256];
    memset(counts, 0, sizeof(counts));
    size_t scan = n > 4096 ? 4096 : n;
    for (size_t i = 0; i < scan; i++) counts[buf[i]]++;
    double ent = 0.0, dn = (double)scan;
    for (int i = 0; i < 256; i++) {
        if (counts[i]) {
            double p = (double)counts[i] / dn;
            ent -= p * rw_approx_log2(p);
        }
    }
    return ent >= thresh;
}

static int bpf_sys(enum bpf_cmd cmd, union bpf_attr *attr) {
    return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}
static struct bpf_insn bpf_in(uint8_t code, uint8_t dst, uint8_t src, int16_t off, int32_t imm) {
    struct bpf_insn ins;
    memset(&ins, 0, sizeof(ins));
    ins.code = code; ins.dst_reg = dst; ins.src_reg = src; ins.off = off; ins.imm = imm;
    return ins;
}
static int bpf_map_create(uint32_t type, uint32_t ksz, uint32_t vsz, uint32_t maxe) {
    union bpf_attr ma;
    memset(&ma, 0, sizeof(ma));
    ma.map_type = type; ma.key_size = ksz; ma.value_size = vsz; ma.max_entries = maxe;
    return bpf_sys(BPF_MAP_CREATE, &ma);
}
static int bpf_map_update_u32(int fd, uint32_t key, uint32_t val) {
    union bpf_attr ua;
    memset(&ua, 0, sizeof(ua));
    ua.map_fd = (uint32_t)fd;
    ua.key = (uint64_t)(uintptr_t)&key;
    ua.value = (uint64_t)(uintptr_t)&val;
    ua.flags = BPF_ANY;
    return bpf_sys(BPF_MAP_UPDATE_ELEM, &ua);
}
static int bpf_map_lookup(int fd, uint32_t key, void *dst) {
    union bpf_attr la;
    memset(&la, 0, sizeof(la));
    la.map_fd = (uint32_t)fd;
    la.key = (uint64_t)(uintptr_t)&key;
    la.value = (uint64_t)(uintptr_t)dst;
    return bpf_sys(BPF_MAP_LOOKUP_ELEM, &la);
}
static int bpf_map_delete(int fd, uint32_t key) {
    union bpf_attr da;
    memset(&da, 0, sizeof(da));
    da.map_fd = (uint32_t)fd;
    da.key = (uint64_t)(uintptr_t)&key;
    return bpf_sys(BPF_MAP_DELETE_ELEM, &da);
}
static uint64_t mono_ns(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}
static int prune_expired_gate_entries(int gate_fd, uint64_t ttl_ns) {
    if (gate_fd < 0 || ttl_ns == 0) return 0;
    uint32_t key = 0, next = 0;
    int removed = 0;
    for (int scanned = 0; scanned < GATE_MAP_ENTRIES; scanned++) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.map_fd = (uint32_t)gate_fd;
        attr.key = (uint64_t)(uintptr_t)&key;
        attr.next_key = (uint64_t)(uintptr_t)&next;
        if (bpf_sys(BPF_MAP_GET_NEXT_KEY, &attr) != 0) break;
        struct gate_map_value val;
        memset(&val, 0, sizeof(val));
        uint64_t now = mono_ns();
        if (bpf_map_lookup(gate_fd, next, &val) == 0 && val.armed_ns && now > val.armed_ns && now - val.armed_ns > ttl_ns) {
            if (bpf_map_delete(gate_fd, next) == 0) removed++;
        }
        key = next;
    }
    return removed;
}
static int resolve_uprobe_mapping(pid_t pid, uint64_t raw_vaddr, char *path_out, size_t path_sz, uint64_t *off_out) {
    uint64_t vaddr = raw_vaddr & UINT64_C(0x00ffffffffffffff);
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(maps_path, "r");
    if (!f) return -1;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0, pgoff = 0, inode = 0;
        char perms[8] = "", dev[32] = "", path[600] = "";
        int nf = sscanf(line, "%llx-%llx %7s %llx %31s %llu %599[^\n]",
                        &lo, &hi, perms, &pgoff, dev, &inode, path);
        if (nf < 6 || vaddr < lo || vaddr >= hi) continue;
        if (perms[2] != 'x') { errno = EACCES; break; }
        char *pp = path;
        while (*pp == ' ' || *pp == '\t') pp++;
        if (pp[0] != '/') { errno = ENOENT; break; }
        size_t plen = strlen(pp);
        if (plen >= 10 && !strcmp(pp + plen - 10, " (deleted)")) { errno = ENOENT; break; }
        if (plen >= path_sz) { errno = ENAMETOOLONG; break; }
        memcpy(path_out, pp, plen + 1);
        *off_out = (uint64_t)pgoff + (vaddr - (uint64_t)lo);
        found = 1;
        break;
    }
    fclose(f);
    if (!found && !errno) errno = ENOENT;
    return found ? 0 : -1;
}
static int read_uprobe_pmu_type(void) {
    int utype = 7;
    FILE *f = fopen("/sys/bus/event_source/devices/uprobe/type", "r");
    if (f) {
        int v = 0;
        if (fscanf(f, "%d", &v) == 1 && v > 0) utype = v;
        fclose(f);
    }
    return utype;
}
static int read_uprobe_retprobe_bit(void) {
    int bit = 0;
    FILE *f = fopen("/sys/bus/event_source/devices/uprobe/format/retprobe", "r");
    if (f) {
        int v = 0;
        if (fscanf(f, "config:%d", &v) == 1 && v >= 0 && v < 64) bit = v;
        fclose(f);
    }
    return bit;
}

#define BPF_MAX_INSNS 4096
#define BPF_MAX_LABELS 256
#define BPF_MAX_FIXUPS 1024

struct bpf_builder {
    struct bpf_insn insns[BPF_MAX_INSNS];
    int n;
    int label_pos[BPF_MAX_LABELS];
    int label_cnt;
    int fix_at[BPF_MAX_FIXUPS];
    int fix_lbl[BPF_MAX_FIXUPS];
    int fix_cnt;
    int overflow;
};
static void bb_init(struct bpf_builder *b) {
    memset(b, 0, sizeof(*b));
    for (int i = 0; i < BPF_MAX_LABELS; i++) b->label_pos[i] = -1;
}
static void bb_emit(struct bpf_builder *b, struct bpf_insn ins) {
    if (b->n >= BPF_MAX_INSNS) { b->overflow = 1; return; }
    b->insns[b->n++] = ins;
}
static void bb_lddw(struct bpf_builder *b, uint8_t dst, uint64_t val) {
    bb_emit(b, bpf_in(BPF_LD | BPF_DW | BPF_IMM, dst, 0, 0, (int32_t)(val & 0xffffffffULL)));
    bb_emit(b, bpf_in(0, 0, 0, 0, (int32_t)((val >> 32) & 0xffffffffULL)));
}
static void bb_ld_map(struct bpf_builder *b, uint8_t dst, int fd) {
    bb_emit(b, bpf_in(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, fd));
    bb_emit(b, bpf_in(0, 0, 0, 0, 0));
}
static int bb_label(struct bpf_builder *b) {
    if (b->label_cnt >= BPF_MAX_LABELS) { b->overflow = 1; return 0; }
    return b->label_cnt++;
}
static void bb_bind(struct bpf_builder *b, int lbl) {
    if (lbl >= 0 && lbl < BPF_MAX_LABELS) b->label_pos[lbl] = b->n;
}
static void bb_jmp(struct bpf_builder *b, uint8_t code, uint8_t dst, uint8_t src, int32_t imm, int lbl) {
    if (b->fix_cnt >= BPF_MAX_FIXUPS) { b->overflow = 1; return; }
    b->fix_at[b->fix_cnt] = b->n;
    b->fix_lbl[b->fix_cnt] = lbl;
    b->fix_cnt++;
    bb_emit(b, bpf_in(code, dst, src, 0, imm));
}
static void bb_inc_ctrl(struct bpf_builder *b, int ctrl_fd, uint32_t key_idx) {
    int lbl_skip = bb_label(b);
    bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, (int32_t)key_idx));
    bb_ld_map(b, 1, ctrl_fd);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem));
    bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_skip);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1));
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 1, 0, BPF_ADD));
    bb_bind(b, lbl_skip);
}
static int bb_finalize(struct bpf_builder *b) {
    if (b->overflow) return -1;
    for (int i = 0; i < b->label_cnt; i++) if (b->label_pos[i] < 0) return -1;
    for (int i = 0; i < b->fix_cnt; i++) {
        int j = b->fix_at[i];
        int off = b->label_pos[b->fix_lbl[i]] - j - 1;
        if (off < -32768 || off > 32767) return -1;
        b->insns[j].off = (int16_t)off;
    }
    return 0;
}

static int build_and_load_gate_prog(int gate_fd, int ctrl_fd, uint32_t target_pid) {
    struct bpf_builder *b = (struct bpf_builder *)calloc(1, sizeof(*b));
    if (!b) { errno = ENOMEM; return -1; }
    bb_init(b);
    int lbl_exit = bb_label(b);
    // key tid (low32) at fp-8; value {armed_ns, task} at fp-24..fp-9.
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_pid_tgid));
    bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 10, 0, -8, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 1, 0, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_RSH | BPF_K, 1, 0, 0, 32));
    bb_jmp(b, BPF_JMP | BPF_JNE | BPF_K, 1, 0, (int32_t)target_pid, lbl_exit);
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ktime_get_ns));
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -24, 0));
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_task));
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 10, 0, -16, 0));
    bb_ld_map(b, 1, gate_fd);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -24));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, BPF_ANY));
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_update_elem));
    int lbl_updated = bb_label(b);
    bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_updated);
    bb_inc_ctrl(b, ctrl_fd, 6);
    bb_bind(b, lbl_updated);
    bb_bind(b, lbl_exit);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0));
    bb_emit(b, bpf_in(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    if (bb_finalize(b) != 0) { free(b); errno = EINVAL; return -1; }
    union bpf_attr pa;
    memset(&pa, 0, sizeof(pa));
    pa.prog_type = BPF_PROG_TYPE_KPROBE;
    pa.insn_cnt = (uint32_t)b->n;
    pa.insns = (uint64_t)(uintptr_t)b->insns;
    pa.license = (uint64_t)(uintptr_t)"GPL";
    int fd = bpf_sys(BPF_PROG_LOAD, &pa);
    free(b);
    return fd;
}

static int build_and_load_uprobe_prog(int ctrl_fd, int ev_fd, int known_tids_fd,
                                      int gate_fd, uint64_t gate_ttl_ns,
                                      uint32_t target_pid, uint32_t expected_tid,
                                      uint32_t bp_idx, int is_retprobe,
                                      uint64_t maximum, uint32_t ring_slots,
                                      const uint32_t *mem_data_off,
                                      uint32_t stack_data_off, uint64_t stack_bytes,
                                      int use_atomic_fetch, int log_on_fail) {
    struct bpf_builder *b = (struct bpf_builder *)calloc(1, sizeof(*b));
    if (!b) { errno = ENOMEM; return -1; }
    bb_init(b);
    int lbl_exit = bb_label(b);

    // r6 = ctx (struct pt_regs *)
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 6, 1, 0, 0));

    // Fetch current pid/tgid: low32 = tid -> [r10-8], high32 = pid -> [r10-12]
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_pid_tgid));
    bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 10, 0, -8, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 1, 0, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_RSH | BPF_K, 1, 0, 0, 32));
    bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 10, 1, -12, 0));

    // Defense-in-depth PID check
    int lbl_pid_ok = bb_label(b);
    bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, (int32_t)target_pid, lbl_pid_ok);
    bb_inc_ctrl(b, ctrl_fd, 4);
    bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_exit);
    bb_bind(b, lbl_pid_ok);

    // Optional single-TID filter
    if (expected_tid > 0) {
        bb_emit(b, bpf_in(BPF_LDX | BPF_W | BPF_MEM, 2, 10, -8, 0));
        bb_jmp(b, BPF_JMP | BPF_JNE | BPF_K, 2, 0, (int32_t)expected_tid, lbl_exit);
    }

    // Optional exclude_main filter
    if (g_exclude_main) {
        int lbl_not_main = bb_label(b);
        bb_emit(b, bpf_in(BPF_LDX | BPF_W | BPF_MEM, 2, 10, -8, 0));
        bb_jmp(b, BPF_JMP | BPF_JNE | BPF_K, 2, 0, (int32_t)target_pid, lbl_not_main);
        bb_inc_ctrl(b, ctrl_fd, 2);
        bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_exit);
        bb_bind(b, lbl_not_main);
    }

    // Optional new_threads_only filter (skip TIDs that existed at arm time)
    if (g_new_threads_only && known_tids_fd >= 0) {
        int lbl_new_tid = bb_label(b);
        bb_ld_map(b, 1, known_tids_fd);
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8));
        bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem));
        bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_new_tid);
        bb_inc_ctrl(b, ctrl_fd, 3);
        bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_exit);
        bb_bind(b, lbl_new_tid);
    }

    // Optional temporal TID gate: only pass if the arm uprobe fired on this exact task
    // (same tid AND same task_struct pointer, so a reused TID cannot inherit a stale entry)
    // within gate_ttl_ns.
    if (gate_fd >= 0 && gate_ttl_ns > 0) {
        int lbl_gate_miss = bb_label(b);
        int lbl_gate_ok = bb_label(b);
        bb_ld_map(b, 1, gate_fd);
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8));
        bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem));
        bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_gate_miss);
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 8, 0, 0, 0)); // r8 = armed_ns
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 9, 0, 8, 0)); // r9 = arming task pointer
        bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_current_task));
        bb_jmp(b, BPF_JMP | BPF_JNE | BPF_X, 0, 9, 0, lbl_gate_miss);
        bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ktime_get_ns));
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_SUB | BPF_X, 0, 8, 0, 0)); // r0 = now - armed_ns
        bb_lddw(b, 2, gate_ttl_ns);
        bb_jmp(b, BPF_JMP | BPF_JLE | BPF_X, 0, 2, 0, lbl_gate_ok);
        bb_bind(b, lbl_gate_miss);
        bb_inc_ctrl(b, ctrl_fd, 5);
        bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_exit);
        bb_bind(b, lbl_gate_ok);
    }

    // Optional in-kernel register filter (pt_regs->regs[reg] matches exact set or [range_lo..range_hi])
    if (g_reg_filter.enabled) {
        int lbl_reg_ok = bb_label(b);
        int lbl_reg_miss = bb_label(b);
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 1, 6, (int16_t)(g_reg_filter.reg * 8), 0));
        if (g_reg_filter.is_range) {
            bb_lddw(b, 2, g_reg_filter.range_lo);
            bb_jmp(b, BPF_JMP | BPF_JLT | BPF_X, 1, 2, 0, lbl_reg_miss);
            bb_lddw(b, 2, g_reg_filter.range_hi);
            bb_jmp(b, BPF_JMP | BPF_JLE | BPF_X, 1, 2, 0, lbl_reg_ok);
        } else {
            for (int fi = 0; fi < g_reg_filter.count; fi++) {
                bb_lddw(b, 2, g_reg_filter.values[fi]);
                bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_X, 1, 2, 0, lbl_reg_ok);
            }
        }
        bb_bind(b, lbl_reg_miss);
        bb_inc_ctrl(b, ctrl_fd, 1);
        bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_exit);
        bb_bind(b, lbl_reg_ok);
    }

    // Reserve next sequence number from ctrl[0]
    bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0));
    bb_ld_map(b, 1, ctrl_fd);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem));
    bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_exit);
    if (use_atomic_fetch) {
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 1));
        bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 1, 0, BPF_ADD | BPF_FETCH));
    } else {
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 1, 0, 0, 0));
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 1));
        bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 2, 0, BPF_ADD));
    }
    // r1 = 0-based index; stop recording once r1 >= maximum (ctrl[0] retains exact total hits)
    bb_jmp(b, BPF_JMP | BPF_JGE | BPF_K, 1, 0, (int32_t)maximum, lbl_exit);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 1, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, 1));
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 10, 2, -24, 0)); // seq = idx + 1
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_AND | BPF_K, 1, 0, 0, (int32_t)(ring_slots - 1)));
    bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 10, 1, -16, 0)); // slot key

    // Lookup ev_fd[slot]
    bb_ld_map(b, 1, ev_fd);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -16));
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_map_lookup_elem));
    bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_exit);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 7, 0, 0, 0)); // r7 = ev_hdr *

    // Clear seq while populating slot so readers never observe torn data
    bb_emit(b, bpf_in(BPF_ST | BPF_DW | BPF_MEM, 7, 0, 0, 0));

    // Header fields
    bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ktime_get_ns));
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 7, 0, 8, 0)); // time_ns
    bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 1, 6, 32 * 8, 0)); // pc
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 7, 1, 16, 0));
    bb_emit(b, bpf_in(BPF_LDX | BPF_W | BPF_MEM, 1, 10, -12, 0)); // pid
    bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 7, 1, 24, 0));
    bb_emit(b, bpf_in(BPF_LDX | BPF_W | BPF_MEM, 1, 10, -8, 0)); // tid
    bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 7, 1, 28, 0));
    bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, 32, (int32_t)bp_idx));
    bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, 36, 0)); // stack_got
    bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, 40, is_retprobe ? 1 : 0)); // flags
    bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, 44, 0));

    // All 33 ARM64 registers (x0..x30, sp, pc) at pt_regs[0..32] -> ev_hdr.regs[0..32]
    for (int r = 0; r < REGS; r++) {
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 1, 6, (int16_t)(r * 8), 0));
        bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 7, 1, (int16_t)(48 + r * 8), 0));
    }

    // In-kernel mem= snapshots (up to 6 windows, up to 3 deref hops, 1KB chunked reads up to 16KB/window)
    for (int i = 0; i < mem_count; i++) {
        const struct memspec *m = &mems[i];
        int lbl_next_mem = bb_label(b);
        int16_t addr_off = (int16_t)(312 + i * 8);
        int16_t st_off = (int16_t)(360 + i * 4);
        int16_t got_off = (int16_t)(384 + i * 4);
        bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, got_off, 0));
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 8, 6, (int16_t)(m->reg * 8), 0));
        if (m->off[0] != 0) {
            bb_lddw(b, 2, (uint64_t)m->off[0]);
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_X, 8, 2, 0, 0));
        }
        for (int d = 0; d < m->depth; d++) {
            int lbl_deref_ok = bb_label(b);
            int lbl_nonnull = bb_label(b);
            bb_emit(b, bpf_in(BPF_ST | BPF_DW | BPF_MEM, 10, 0, -32, 0));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 1, 10, 0, 0));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 1, 0, 0, -32));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 8));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 3, 8, 0, 0));
            bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_probe_read_user));
            bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0, lbl_deref_ok);
            bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 7, 8, addr_off, 0));
            bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, st_off, UPROBE_MEM_ERR_DEREF));
            bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_next_mem);
            bb_bind(b, lbl_deref_ok);
            bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 8, 10, -32, 0));
            bb_jmp(b, BPF_JMP | BPF_JNE | BPF_K, 8, 0, 0, lbl_nonnull);
            bb_emit(b, bpf_in(BPF_ST | BPF_DW | BPF_MEM, 7, 0, addr_off, 0));
            bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, st_off, UPROBE_MEM_ERR_NULL));
            bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_next_mem);
            bb_bind(b, lbl_nonnull);
            if (m->off[d + 1] != 0) {
                bb_lddw(b, 2, (uint64_t)m->off[d + 1]);
                bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_X, 8, 2, 0, 0));
            }
        }
        bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 7, 8, addr_off, 0));
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 9, 0, 0, 0)); // r9 = bytes copied
        int lbl_chunks_done = bb_label(b);
        for (uint32_t coff = 0; coff < m->len; coff += 1024u) {
            uint32_t chunk = (m->len - coff < 1024u) ? (m->len - coff) : 1024u;
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 1, 7, 0, 0));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 1, 0, 0, (int32_t)(mem_data_off[i] + coff)));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, (int32_t)chunk));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 3, 8, 0, 0));
            if (coff > 0) bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, (int32_t)coff));
            bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_probe_read_user));
            bb_jmp(b, BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, lbl_chunks_done);
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 9, 0, 0, (int32_t)chunk));
        }
        bb_bind(b, lbl_chunks_done);
        bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 7, 9, got_off, 0));
        int lbl_read_fail = bb_label(b);
        bb_jmp(b, BPF_JMP | BPF_JEQ | BPF_K, 9, 0, 0, lbl_read_fail);
        bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, st_off, UPROBE_MEM_OK));
        bb_jmp(b, BPF_JMP | BPF_JA, 0, 0, 0, lbl_next_mem);
        bb_bind(b, lbl_read_fail);
        bb_emit(b, bpf_in(BPF_ST | BPF_W | BPF_MEM, 7, 0, st_off, UPROBE_MEM_ERR_READ));
        bb_bind(b, lbl_next_mem);
    }

    // Optional in-kernel user stack snapshot in <=1024B chunks
    if (stack_bytes > 0) {
        int lbl_stack_done = bb_label(b);
        bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 8, 6, 31 * 8, 0)); // sp
        bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 9, 0, 0, 0)); // stack_got
        for (uint64_t off = 0; off < stack_bytes; off += 1024) {
            uint32_t chunk = (uint32_t)((stack_bytes - off) < 1024 ? (stack_bytes - off) : 1024);
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 1, 7, 0, 0));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 1, 0, 0, (int32_t)(stack_data_off + off)));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, (int32_t)chunk));
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_X, 3, 8, 0, 0));
            if (off > 0) bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, (int32_t)off));
            bb_emit(b, bpf_in(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_probe_read_user));
            bb_jmp(b, BPF_JMP | BPF_JNE | BPF_K, 0, 0, 0, lbl_stack_done);
            bb_emit(b, bpf_in(BPF_ALU64 | BPF_ADD | BPF_K, 9, 0, 0, (int32_t)chunk));
        }
        bb_bind(b, lbl_stack_done);
        bb_emit(b, bpf_in(BPF_STX | BPF_W | BPF_MEM, 7, 9, 36, 0));
    }

    // Publish seq LAST so userspace never reads an in-progress slot
    bb_emit(b, bpf_in(BPF_LDX | BPF_DW | BPF_MEM, 1, 10, -24, 0));
    bb_emit(b, bpf_in(BPF_STX | BPF_DW | BPF_MEM, 7, 1, 0, 0));

    bb_bind(b, lbl_exit);
    bb_emit(b, bpf_in(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0));
    bb_emit(b, bpf_in(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    if (bb_finalize(b) != 0) {
        free(b);
        errno = EINVAL;
        return -1;
    }

    union bpf_attr pa;
    memset(&pa, 0, sizeof(pa));
    pa.prog_type = BPF_PROG_TYPE_KPROBE;
    pa.insn_cnt = (uint32_t)b->n;
    pa.insns = (uint64_t)(uintptr_t)b->insns;
    pa.license = (uint64_t)(uintptr_t)"GPL";
    int fd = bpf_sys(BPF_PROG_LOAD, &pa);
    if (fd < 0 && log_on_fail) {
        int saved_err = errno;
        char *logbuf = (char *)calloc(1, 262144);
        if (logbuf) {
            pa.log_level = 1;
            pa.log_buf = (uint64_t)(uintptr_t)logbuf;
            pa.log_size = 262144;
            int fd2 = bpf_sys(BPF_PROG_LOAD, &pa);
            if (fd2 >= 0) {
                fd = fd2;
            } else {
                fprintf(stderr, "ebpf verifier rejected uprobe prog (errno=%d insns=%d):\n%s\n",
                        saved_err, b->n, logbuf);
                errno = saved_err;
            }
            free(logbuf);
        } else {
            errno = saved_err;
        }
    }
    free(b);
    return fd;
}

static volatile uint64_t uprobe_test_val;
static volatile uint64_t uprobe_test_ptr;

__attribute__((naked, noinline)) static uint64_t uprobe_fixture_asm(volatile uint64_t *ptr_slot, uint64_t tag) {
    __asm__ volatile(
        "movz x0, #0xc0de\n"
        "movk x0, #0x1337, lsl #16\n"
        "ret\n");
}

struct ebpf_v2_holder {
    uint64_t pad0;
    uint64_t pad1;
    uint64_t data_plus_16; /* stored at offset +0x10; points to buf + 0x10 -> @@x0+0x10@-0x10 reads buf[0..4095] */
};
static struct ebpf_v2_holder ebpf_v2_box;
static uint8_t ebpf_v2_bigbuf[4096];

__attribute__((naked, noinline)) static void ebpf_v2_gate_arm_asm(void) {
    __asm__ volatile("nop\nret\n");
}
__attribute__((naked, noinline)) static uint64_t ebpf_v2_capture_asm(volatile void *holder, uint64_t tag) {
    __asm__ volatile(
        "movz x0, #0x2222\n"
        "ret\n");
}

static void build_test_aes128_sched(const uint8_t key16[16], uint8_t out176[176]) {
    uint32_t w[44];
    for (int i = 0; i < 4; i++) {
        w[i] = ((uint32_t)key16[i * 4] << 24) | ((uint32_t)key16[i * 4 + 1] << 16)
             | ((uint32_t)key16[i * 4 + 2] << 8) | (uint32_t)key16[i * 4 + 3];
    }
    for (int i = 4; i < 44; i++) {
        uint32_t t = w[i - 1];
        if ((i & 3) == 0) t = rw_subword(rw_rotword(t)) ^ RW_AES_RCON[i / 4 - 1];
        w[i] = w[i - 4] ^ t;
    }
    memcpy(out176, w, 176);
}

static int emit_uprobe_event(const unsigned char *raw, uint32_t ev_vsz, uint64_t seq_out,
                             const uint32_t *mem_data_off,
                             uint32_t stack_data_off, uint64_t stack_bytes,
                             int self_test_mode, uint64_t *self_ok) {
    struct uprobe_ev_hdr hdr;
    memcpy(&hdr, raw, sizeof(hdr));
    uint8_t aes_key[32];
    int aes_bits = 0;
    const char *pf_matched = NULL;
    if (g_post_filter != PF_NONE) {
        int matched = 0;
        for (int i = 0; i < mem_count && !matched; i++) {
            uint32_t mlen = hdr.mem_got[i] <= mems[i].len ? hdr.mem_got[i] : mems[i].len;
            if (hdr.mem_status[i] != UPROBE_MEM_OK || mlen == 0) continue;
            const uint8_t *mb = raw + mem_data_off[i];
            if ((g_post_filter == PF_AES128 || g_post_filter == PF_AES_ANY) && mlen >= 176 &&
                find_aes128_sched_key(mb, mlen, aes_key)) {
                aes_bits = 128; pf_matched = "aes128_sched"; matched = 1;
            } else if ((g_post_filter == PF_AES256 || g_post_filter == PF_AES_ANY) && mlen >= 240 &&
                       find_aes256_sched_key(mb, mlen, aes_key)) {
                aes_bits = 256; pf_matched = "aes256_sched"; matched = 1;
            } else if (g_post_filter == PF_ZLIB && match_zlib_magic(mb, mlen)) {
                pf_matched = "zlib_magic"; matched = 1;
            } else if (g_post_filter == PF_MIN_ENTROPY && match_min_entropy(mb, mlen, 7.2)) {
                pf_matched = "min_entropy"; matched = 1;
            } else if (g_post_filter == PF_ASCII_PREFIX && match_ascii_prefix(mb, mlen)) {
                pf_matched = "ascii_prefix"; matched = 1;
            }
        }
        if (!matched) return 0;
    }

    uint64_t bin_off = 0;
    uint32_t bin_bytes = 0;
    if (g_bin_out_fp) {
        struct { uint32_t magic; uint32_t payload_len; uint64_t seq; } fh;
        fh.magic = 0x42484441u; // "ADHB"
        fh.payload_len = ev_vsz;
        fh.seq = seq_out;
        uint64_t frame_bytes = (uint64_t)sizeof(fh) + (uint64_t)ev_vsz;
        if (!g_bin_out_error && (g_bin_out_offset > MAX_BIN_OUT_BYTES || frame_bytes > MAX_BIN_OUT_BYTES - g_bin_out_offset)) {
            g_bin_out_error = 1;
            stopping = 1;
        }
        if (!g_bin_out_error) {
            bin_off = g_bin_out_offset;
            if (fwrite(&fh, sizeof(fh), 1, g_bin_out_fp) == 1 && fwrite(raw, 1, ev_vsz, g_bin_out_fp) == ev_vsz) {
                bin_bytes = (uint32_t)frame_bytes;
                g_bin_out_offset += bin_bytes;
            } else {
                g_bin_out_error = 1; // partial frame write is an error, never silently accepted
                stopping = 1;
            }
        }
    }

    int is_ret = (hdr.flags & 1u) != 0;
    printf("{\"seq\":%llu,\"bp\":%u,%s\"backend\":\"ebpf_uprobe\",\"ip\":\"0x%llx\",\"pid\":%u,\"tid\":%u,\"timeNs\":\"%llu\",\"addr\":\"0x%llx\"",
           (unsigned long long)seq_out, hdr.bp_idx,
           is_ret ? "\"retprobe\":true," : "",
           (unsigned long long)hdr.ip, hdr.pid, hdr.tid,
           (unsigned long long)hdr.time_ns, (unsigned long long)hdr.ip);
    if (aes_bits > 0) {
        printf(",\"aesKeyBits\":%d,\"aesKeyHex\":\"", aes_bits);
        print_hex(aes_key, (size_t)(aes_bits / 8));
        printf("\"");
    }
    if (pf_matched) printf(",\"postFilterMatched\":\"%s\"", pf_matched);
    if (bin_bytes > 0) {
        printf(",\"binOffset\":%llu,\"binBytes\":%u", (unsigned long long)bin_off, bin_bytes);
    }
    printf(",\"regs\":[");
    for (int j = 0; j < REGS; j++) printf("%s\"0x%llx\"", j ? "," : "", (unsigned long long)hdr.regs[j]);
    printf("],\"chain\":[],\"chainTruncated\":false");
    if (mem_count > 0) {
        printf(",\"mem\":[");
        for (int i = 0; i < mem_count; i++) {
            const struct memspec *m = &mems[i];
            uint32_t st = hdr.mem_status[i];
            uint32_t got_len = hdr.mem_got[i] <= m->len ? hdr.mem_got[i] : m->len;
            printf("%s{\"spec\":\"%s\",\"addr\":\"0x%llx\",\"requested\":%u,\"got\":%u,\"source\":\"ebpf-uprobe-in-kernel\",\"snapshotConsistent\":%s",
                   i ? "," : "", m->text, (unsigned long long)hdr.mem_addr[i], m->len,
                   st == UPROBE_MEM_OK ? got_len : 0u,
                   (st == UPROBE_MEM_OK && got_len == m->len) ? "true" : "false");
            if (st == UPROBE_MEM_OK && got_len > 0) {
                if (bin_bytes > 0) {
                    printf(",\"binDataOff\":%u}", mem_data_off[i]);
                } else {
                    printf(",\"hex\":\"");
                    print_hex(raw + mem_data_off[i], got_len);
                    printf("\"}");
                }
            } else {
                const char *err = st == UPROBE_MEM_ERR_DEREF ? "unreadable-pointer"
                                : st == UPROBE_MEM_ERR_NULL ? "null-pointer"
                                : "unreadable";
                printf(",\"error\":\"%s\"}", err);
            }
        }
        printf("]");
    }
    uint32_t got = hdr.stack_got <= stack_bytes ? hdr.stack_got : (uint32_t)stack_bytes;
    printf(",\"stack\":{\"addr\":\"0x%llx\",\"requested\":%llu,\"got\":%u,\"hex\":\"",
           (unsigned long long)hdr.regs[31], (unsigned long long)stack_bytes, got);
    if (got > 0 && bin_bytes == 0) print_hex(raw + stack_data_off, got);
    puts("\"}}");
    fflush(stdout);
    if (ferror(stdout)) stopping = 1;

    if (self_test_mode == 1) {
        if (!is_ret && hdr.bp_idx == 0 && hdr.regs[1] == UINT64_C(0x55aa55aa) &&
            mem_count >= 1 && hdr.mem_status[0] == UPROBE_MEM_OK) {
            uint64_t got_val = 0;
            memcpy(&got_val, raw + mem_data_off[0], 8);
            if (got_val == UINT64_C(0xfeedfacecafebeef)) *self_ok |= 1;
        }
        if (is_ret && hdr.bp_idx == 1 && hdr.regs[0] == UINT64_C(0x1337c0de)) {
            *self_ok |= 2;
        }
    } else if (self_test_mode == 2) {
        static const uint8_t want_key[16] = {
            0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
            0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
        };
        if (!is_ret && hdr.bp_idx == 0 && hdr.regs[1] == UINT64_C(0x55aa1234) &&
            mem_count >= 1 && hdr.mem_status[0] == UPROBE_MEM_OK && hdr.mem_got[0] == 4096 &&
            aes_bits == 128 && memcmp(aes_key, want_key, 16) == 0) {
            *self_ok |= 1;
        }
    }
    return 1;
}

static int run_ebpf_uprobe(pid_t pid, pid_t expected_tid, uint64_t duration, uint64_t maximum,
                           uint64_t stack_bytes, const char *stop_file,
                           int self_test_mode, int test_child, int *gate) {
    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    (void)setrlimit(RLIMIT_MEMLOCK, &rlim);

    // Resolve every configured uprobe virtual address to (backing file path, file offset)
    static char uprobe_paths[MAX_BP_SPECS][600];
    uint64_t uprobe_offs[MAX_BP_SPECS];
    for (int i = 0; i < bp_cfg_count; i++) {
        errno = 0;
        if (resolve_uprobe_mapping(pid, bp_cfgs[i].addr, uprobe_paths[i], sizeof(uprobe_paths[i]), &uprobe_offs[i]) != 0) {
            if (g_fallback_perf && !self_test_mode && !g_gate.enabled && bp_cfg_count <= MAX_BP_SPECS_PERF) {
                int any_ret = 0;
                for (int k = 0; k < bp_cfg_count; k++) if (bp_cfgs[k].type == HW_BREAKPOINT_RET) any_ret = 1;
                int fallback_ok = !any_ret && g_post_filter == PF_NONE && expected_tid == 0 &&
                                  maximum <= MAX_EVENTS_BP && mem_total_bytes <= MAX_MEM_TOTAL;
                for (int mi = 0; fallback_ok && mi < mem_count; mi++) if (mems[mi].len > MAX_MEM_BYTES) fallback_ok = 0;
                if (!fallback_ok) {
                    if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
                    errno = EINVAL;
                    return fail("fallback-unsupported");
                }
                return -42; // caller seamlessly switches to perf per-CPU HW breakpoints
            }
            if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
            return fail("uprobe-not-file-backed");
        }
    }
    static char gate_path[600];
    uint64_t gate_off = 0;
    if (g_gate.enabled) {
        errno = 0;
        if (resolve_uprobe_mapping(pid, g_gate.arm_addr, gate_path, sizeof(gate_path), &gate_off) != 0) {
            if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
            return fail("gate-not-file-backed");
        }
    }

    // Compute exact dynamic record layout
    uint32_t mem_data_off[MAX_MEM] = {0};
    uint32_t cur_off = (uint32_t)sizeof(struct uprobe_ev_hdr);
    for (int i = 0; i < mem_count; i++) {
        mem_data_off[i] = cur_off;
        cur_off += (mems[i].len + 7u) & ~7u;
    }
    uint32_t stack_data_off = cur_off;
    uint32_t ev_vsz = stack_data_off + (uint32_t)stack_bytes;
    ev_vsz = (ev_vsz + 7u) & ~7u;

    // Choose power-of-2 ring_slots fitting inside <=32 MiB. Slots must be >= effective maximum:
    // if the budget cannot hold all requested events, cap maximum to ring_slots instead of
    // rotating slots while userspace may still be copying them (prevents torn events).
    uint32_t ring_slots = 64;
    while (ring_slots < maximum && ring_slots < 8192) ring_slots <<= 1;
    while (ring_slots > 64 && (uint64_t)ring_slots * (uint64_t)ev_vsz > (32ULL << 20)) ring_slots >>= 1;
    if ((uint64_t)ring_slots * (uint64_t)ev_vsz > (32ULL << 20)) {
        if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
        errno = EOVERFLOW;
        return fail("ring-budget");
    }
    if (maximum > ring_slots) maximum = ring_slots;

    int ctrl_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 8);
    int ev_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, ev_vsz, ring_slots);
    int known_fd = -1;
    int gate_fd = -1;
    int gate_prog_fd = -1;
    int gate_perf_fd = -1;
    void *gate_perf_ring = MAP_FAILED;
    if (g_new_threads_only) known_fd = bpf_map_create(BPF_MAP_TYPE_HASH, 4, 4, MAX_KNOWN_TIDS);
    if (g_gate.enabled) gate_fd = bpf_map_create(BPF_MAP_TYPE_HASH, 4, sizeof(struct gate_map_value), GATE_MAP_ENTRIES);
    if (ctrl_fd < 0 || ev_fd < 0 || (g_new_threads_only && known_fd < 0) || (g_gate.enabled && gate_fd < 0)) {
        int e = errno;
        if (ctrl_fd >= 0) close(ctrl_fd);
        if (ev_fd >= 0) close(ev_fd);
        if (known_fd >= 0) close(known_fd);
        if (gate_fd >= 0) close(gate_fd);
        if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
        errno = e;
        return fail("bpf-map-create");
    }

    if (g_new_threads_only && known_fd >= 0) {
        snapshot_known_tids(pid);
        for (int i = 0; i < g_known_tid_count; i++) {
            (void)bpf_map_update_u32(known_fd, (uint32_t)g_known_tids[i], 1u);
        }
    }

    int prog_fds[MAX_BP_SPECS];
    int perf_fds[MAX_BP_SPECS];
    void *perf_rings[MAX_BP_SPECS];
    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    size_t pring_sz = page_sz * 17;
    for (int i = 0; i < MAX_BP_SPECS; i++) { prog_fds[i] = -1; perf_fds[i] = -1; perf_rings[i] = MAP_FAILED; }

    int use_atomic_fetch = 1;
    int load_err = 0;
    uint64_t gate_ttl_ns = g_gate.enabled ? (g_gate.ttl_ms * 1000000ULL) : 0ULL;
    if (g_gate.enabled) {
        gate_prog_fd = build_and_load_gate_prog(gate_fd, ctrl_fd, (uint32_t)pid);
        if (gate_prog_fd < 0) load_err = errno;
    }
    for (int i = 0; !load_err && i < bp_cfg_count; i++) {
        int is_ret = (bp_cfgs[i].type == HW_BREAKPOINT_RET);
        int fd = build_and_load_uprobe_prog(ctrl_fd, ev_fd, known_fd,
                                            gate_fd, gate_ttl_ns,
                                            (uint32_t)pid, (uint32_t)expected_tid,
                                            (uint32_t)i, is_ret, maximum, ring_slots,
                                            mem_data_off, stack_data_off, stack_bytes,
                                            use_atomic_fetch, i == 0 && !use_atomic_fetch);
        if (fd < 0 && i == 0 && use_atomic_fetch && (errno == EINVAL || errno == EACCES)) {
            // Fallback for older pre-5.12 kernels lacking BPF_ATOMIC | BPF_FETCH
            use_atomic_fetch = 0;
            fd = build_and_load_uprobe_prog(ctrl_fd, ev_fd, known_fd,
                                            gate_fd, gate_ttl_ns,
                                            (uint32_t)pid, (uint32_t)expected_tid,
                                            (uint32_t)i, is_ret, maximum, ring_slots,
                                            mem_data_off, stack_data_off, stack_bytes,
                                            0, 1);
        } else if (fd < 0) {
            fd = build_and_load_uprobe_prog(ctrl_fd, ev_fd, known_fd,
                                            gate_fd, gate_ttl_ns,
                                            (uint32_t)pid, (uint32_t)expected_tid,
                                            (uint32_t)i, is_ret, maximum, ring_slots,
                                            mem_data_off, stack_data_off, stack_bytes,
                                            use_atomic_fetch, 1);
        }
        if (fd < 0) { load_err = errno; break; }
        prog_fds[i] = fd;
    }
    if (load_err) {
        for (int i = 0; i < bp_cfg_count; i++) if (prog_fds[i] >= 0) close(prog_fds[i]);
        if (gate_prog_fd >= 0) close(gate_prog_fd);
        close(ctrl_fd); close(ev_fd); if (known_fd >= 0) close(known_fd); if (gate_fd >= 0) close(gate_fd);
        if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
        errno = load_err;
        return fail("bpf-prog-load");
    }

    int utype = read_uprobe_pmu_type();
    int ret_bit = read_uprobe_retprobe_bit();
    int attach_err = 0;
    const char *attach_stage = "uprobe-perf-open";
    if (g_gate.enabled) {
        struct perf_event_attr gpea;
        memset(&gpea, 0, sizeof(gpea));
        gpea.type = (uint32_t)utype;
        gpea.size = sizeof(gpea);
        gpea.config1 = (uint64_t)(uintptr_t)gate_path;
        gpea.config2 = gate_off;
        gpea.sample_period = 1;
        gpea.sample_type = PERF_SAMPLE_IP;
        gpea.disabled = 1;
        gpea.exclude_kernel = 1;
        gpea.exclude_hv = 1;
        gate_perf_fd = (int)syscall(__NR_perf_event_open, &gpea, (int)pid, -1, -1, PERF_FLAG_FD_CLOEXEC);
        if (gate_perf_fd < 0) { attach_err = errno; attach_stage = "gate-perf-open"; }
        else {
            gate_perf_ring = mmap(NULL, pring_sz, PROT_READ | PROT_WRITE, MAP_SHARED, gate_perf_fd, 0);
            if (ioctl(gate_perf_fd, PERF_EVENT_IOC_SET_BPF, gate_prog_fd) != 0) { attach_err = errno; attach_stage = "gate-set-bpf"; }
        }
    }
    for (int i = 0; !attach_err && i < bp_cfg_count; i++) {
        int is_ret = (bp_cfgs[i].type == HW_BREAKPOINT_RET);
        struct perf_event_attr pea;
        memset(&pea, 0, sizeof(pea));
        pea.type = (uint32_t)utype;
        pea.size = sizeof(pea);
        pea.config = is_ret ? (UINT64_C(1) << ret_bit) : 0;
        pea.config1 = (uint64_t)(uintptr_t)uprobe_paths[i];
        pea.config2 = uprobe_offs[i];
        pea.sample_period = 1;
        pea.sample_type = PERF_SAMPLE_IP;
        pea.disabled = 1;
        pea.exclude_kernel = 1;
        pea.exclude_hv = 1;
        int pfd = (int)syscall(__NR_perf_event_open, &pea, (int)pid, -1, -1, PERF_FLAG_FD_CLOEXEC);
        if (pfd < 0) { attach_err = errno; attach_stage = "uprobe-perf-open"; break; }
        perf_fds[i] = pfd;
        perf_rings[i] = mmap(NULL, pring_sz, PROT_READ | PROT_WRITE, MAP_SHARED, pfd, 0);
        if (ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fds[i]) != 0) { attach_err = errno; attach_stage = "uprobe-set-bpf"; break; }
    }
    if (attach_err) {
        for (int i = 0; i < bp_cfg_count; i++) {
            if (perf_rings[i] != MAP_FAILED) munmap(perf_rings[i], pring_sz);
            if (perf_fds[i] >= 0) close(perf_fds[i]);
            if (prog_fds[i] >= 0) close(prog_fds[i]);
        }
        if (gate_perf_ring != MAP_FAILED) munmap(gate_perf_ring, pring_sz);
        if (gate_perf_fd >= 0) close(gate_perf_fd);
        if (gate_prog_fd >= 0) close(gate_prog_fd);
        close(ctrl_fd); close(ev_fd); if (known_fd >= 0) close(known_fd); if (gate_fd >= 0) close(gate_fd);
        if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
        errno = attach_err;
        return fail(attach_stage);
    }

    signal(SIGTERM, on_signal); signal(SIGINT, on_signal);
    signal(SIGPIPE, on_signal); signal(SIGHUP, on_signal);
    if (gate_perf_fd >= 0 && ioctl(gate_perf_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        int e = errno;
        for (int j = 0; j < bp_cfg_count; j++) {
            if (perf_rings[j] != MAP_FAILED) munmap(perf_rings[j], pring_sz);
            if (perf_fds[j] >= 0) close(perf_fds[j]);
            if (prog_fds[j] >= 0) close(prog_fds[j]);
        }
        if (gate_perf_ring != MAP_FAILED) munmap(gate_perf_ring, pring_sz);
        close(gate_perf_fd); close(gate_prog_fd);
        close(ctrl_fd); close(ev_fd); if (known_fd >= 0) close(known_fd); if (gate_fd >= 0) close(gate_fd);
        if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
        errno = e;
        return fail("gate-enable");
    }
    for (int i = 0; i < bp_cfg_count; i++) {
        if (ioctl(perf_fds[i], PERF_EVENT_IOC_ENABLE, 0) != 0) {
            int e = errno;
            if (gate_perf_fd >= 0) { (void)ioctl(gate_perf_fd, PERF_EVENT_IOC_DISABLE, 0); }
            for (int j = 0; j < bp_cfg_count; j++) {
                if (perf_fds[j] >= 0) { (void)ioctl(perf_fds[j], PERF_EVENT_IOC_DISABLE, 0); }
                if (perf_rings[j] != MAP_FAILED) munmap(perf_rings[j], pring_sz);
                if (perf_fds[j] >= 0) close(perf_fds[j]);
                if (prog_fds[j] >= 0) close(prog_fds[j]);
            }
            if (gate_perf_ring != MAP_FAILED) munmap(gate_perf_ring, pring_sz);
            if (gate_perf_fd >= 0) close(gate_perf_fd);
            if (gate_prog_fd >= 0) close(gate_prog_fd);
            close(ctrl_fd); close(ev_fd); if (known_fd >= 0) close(known_fd); if (gate_fd >= 0) close(gate_fd);
            if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
            errno = e;
            return fail("uprobe-enable");
        }
    }

    if (g_bin_out_path) {
        g_bin_out_fp = fopen(g_bin_out_path, "wb");
        if (!g_bin_out_fp) {
            int e = errno;
            if (gate_perf_fd >= 0) (void)ioctl(gate_perf_fd, PERF_EVENT_IOC_DISABLE, 0);
            for (int j = 0; j < bp_cfg_count; j++) {
                if (perf_fds[j] >= 0) (void)ioctl(perf_fds[j], PERF_EVENT_IOC_DISABLE, 0);
                if (perf_rings[j] != MAP_FAILED) munmap(perf_rings[j], pring_sz);
                if (perf_fds[j] >= 0) close(perf_fds[j]);
                if (prog_fds[j] >= 0) close(prog_fds[j]);
            }
            if (gate_perf_ring != MAP_FAILED) munmap(gate_perf_ring, pring_sz);
            if (gate_perf_fd >= 0) close(gate_perf_fd);
            if (gate_prog_fd >= 0) close(gate_prog_fd);
            close(ctrl_fd); close(ev_fd); if (known_fd >= 0) close(known_fd); if (gate_fd >= 0) close(gate_fd);
            if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
            errno = e;
            return fail("bin-out-open");
        }
        char spath[300];
        snprintf(spath, sizeof(spath), "%s.schema.json", g_bin_out_path);
        FILE *sf = fopen(spath, "wb");
        int schema_ok = sf != NULL;
        if (sf) {
            int ok = fprintf(sf, "{\"magic\":\"ADHB\",\"frameHeaderBytes\":16,\"evBytes\":%u,\"hdrBytes\":%zu,\"regsOff\":48,\"regCount\":%d,\"stackOff\":%u,\"stackBytes\":%llu,\"mem\":[",
                    ev_vsz, sizeof(struct uprobe_ev_hdr), REGS, stack_data_off, (unsigned long long)stack_bytes) >= 0;
            for (int i = 0; ok && i < mem_count; i++) {
                ok = fprintf(sf, "%s{\"spec\":\"%s\",\"off\":%u,\"len\":%u}", i ? "," : "", mems[i].text, mem_data_off[i], mems[i].len) >= 0;
            }
            if (ok) ok = fprintf(sf, "]}\n") >= 0;
            if (fclose(sf) != 0) ok = 0;
            schema_ok = ok;
        }
        if (!schema_ok) {
            if (g_bin_out_fp) { fclose(g_bin_out_fp); g_bin_out_fp = NULL; }
            unlink(g_bin_out_path); unlink(spath);
            g_bin_out_error = 1;
            stopping = 1;
        }
    }

    const char *pf_name = post_filter_name(g_post_filter);
    printf("{\"ready\":true,\"version\":\"%s\",\"collectorPid\":%d,\"pid\":%d,\"tid\":%d,\"scope\":\"%s\",\"backend\":\"ebpf_uprobe\",\"allThreads\":false,\"perCpu\":false,\"openedCpus\":0,\"possibleCpus\":0,\"excludeMainThread\":%s,\"newThreadsOnly\":%s,\"stopOnHit\":false,\"regFilter\":%s,\"gate\":%s,\"postFilter\":%s%s%s,\"binOut\":%s%s%s,\"attachedThreads\":0,\"mode\":\"uprobe\",\"breakpoints\":%d,\"uprobes\":%d,\"mem\":%d,\"dynamicWatch\":false,\"ringSlots\":%u,\"evBytes\":%u,\"maxEvents\":%llu,\"atomicFetch\":%s}\n",
           VERSION, getpid(), (int)pid, (int)expected_tid,
           expected_tid > 0 ? "uprobe-one-thread" : "uprobe-process",
           g_exclude_main ? "true" : "false",
           g_new_threads_only ? "true" : "false",
           g_reg_filter.enabled ? "true" : "false",
           g_gate.enabled ? "true" : "false",
           pf_name ? "\"" : "null", pf_name ? pf_name : "", pf_name ? "\"" : "",
           g_bin_out_fp ? "\"" : "null", g_bin_out_fp ? g_bin_out_path : "", g_bin_out_fp ? "\"" : "",
           bp_cfg_count, bp_cfg_count, mem_count,
           ring_slots, ev_vsz, (unsigned long long)maximum, use_atomic_fetch ? "true" : "false");
    fflush(stdout);

    if (self_test_mode && gate[1] >= 0) { (void)write(gate[1], "x", 1); close(gate[1]); gate[1] = -1; }

    unsigned char *rec_buf = (unsigned char *)calloc(1, ev_vsz);
    int rec_buf_ok = rec_buf != NULL;
    uint64_t next_seq = 1, samples = 0, post_filtered = 0, self_ok = 0;
    int64_t until = millis() + (int64_t)duration;
    int disabled = 0, stall_passes = 0;
    int64_t next_gate_prune = 0;
    for (;;) {
        if (stop_file && access(stop_file, F_OK) == 0) stopping = 1;
        int64_t now = millis();
        if (!disabled && gate_fd >= 0 && gate_ttl_ns > 0 && now >= next_gate_prune) {
            (void)prune_expired_gate_entries(gate_fd, gate_ttl_ns);
            next_gate_prune = now + 100;
        }
        if (!disabled && (stopping || now >= until || samples >= maximum)) {
            if (gate_perf_fd >= 0) (void)ioctl(gate_perf_fd, PERF_EVENT_IOC_DISABLE, 0);
            for (int i = 0; i < bp_cfg_count; i++) (void)ioctl(perf_fds[i], PERF_EVENT_IOC_DISABLE, 0);
            disabled = 1;
            usleep(2000); // allow in-flight kernel uprobe handlers to finish writing hdr->seq
        }

        uint64_t total_hits = 0;
        (void)bpf_map_lookup(ctrl_fd, 0, &total_hits);
        uint64_t cap_hits = total_hits < maximum ? total_hits : maximum;
        int drained = 0;
        while (rec_buf && next_seq <= cap_hits && samples < maximum && !ferror(stdout) && (disabled || drained < 512)) {
            uint32_t slot = (uint32_t)((next_seq - 1) & (ring_slots - 1));
            if (bpf_map_lookup(ev_fd, slot, rec_buf) != 0) break;
            uint64_t got_seq = 0;
            memcpy(&got_seq, rec_buf, 8);
            if (got_seq == 0 || got_seq < next_seq) break; // handler still writing this slot
            if (got_seq > next_seq) next_seq = got_seq;
            if (emit_uprobe_event(rec_buf, ev_vsz, next_seq, mem_data_off, stack_data_off, stack_bytes, self_test_mode, &self_ok)) {
                samples++;
            } else {
                post_filtered++;
            }
            next_seq++;
            drained++;
        }

        // Advance perf rings to keep kernel uprobe perf buffers clear
        if (gate_perf_ring != MAP_FAILED) {
            struct perf_event_mmap_page *meta = (struct perf_event_mmap_page *)gate_perf_ring;
            uint64_t head = __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE);
            __atomic_store_n(&meta->data_tail, head, __ATOMIC_RELEASE);
        }
        for (int i = 0; i < bp_cfg_count; i++) {
            if (perf_rings[i] != MAP_FAILED) {
                struct perf_event_mmap_page *meta = (struct perf_event_mmap_page *)perf_rings[i];
                uint64_t head = __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE);
                __atomic_store_n(&meta->data_tail, head, __ATOMIC_RELEASE);
            }
        }

        if (((self_test_mode == 1 && self_ok == 3) || (self_test_mode == 2 && self_ok == 1)) && !disabled) {
            if (gate_perf_fd >= 0) (void)ioctl(gate_perf_fd, PERF_EVENT_IOC_DISABLE, 0);
            for (int i = 0; i < bp_cfg_count; i++) (void)ioctl(perf_fds[i], PERF_EVENT_IOC_DISABLE, 0);
            disabled = 1;
            usleep(2000);
            continue;
        }
        if (disabled) {
            // Drain all reserved hits after disable with bounded retries/rechecks of ctrl[0] so a
            // slot still mid-write is never lost from completion accounting.
            if (next_seq > cap_hits || samples >= maximum || !rec_buf) break;
            if (drained == 0) {
                if (++stall_passes >= 16) break;
                usleep(1000);
            } else stall_passes = 0;
            continue;
        }
        if (drained == 0) usleep(1000);
    }

    uint64_t ctrl_vals[7] = {0, 0, 0, 0, 0, 0, 0};
    for (uint32_t k = 0; k < 7; k++) (void)bpf_map_lookup(ctrl_fd, k, &ctrl_vals[k]);
    uint64_t expected_hits = ctrl_vals[0] < maximum ? ctrl_vals[0] : maximum;
    uint64_t processed_hits = samples + post_filtered;
    uint64_t lost = expected_hits > processed_hits ? expected_hits - processed_hits : 0;

    free(rec_buf);
    if (g_bin_out_fp) {
        int bin_bad = fflush(g_bin_out_fp) != 0;
        if (fclose(g_bin_out_fp) != 0) bin_bad = 1;
        g_bin_out_fp = NULL;
        if (bin_bad) g_bin_out_error = 1;
    }
    if (g_bin_out_error && g_bin_out_path) {
        char spath[300];
        unlink(g_bin_out_path);
        snprintf(spath, sizeof(spath), "%s.schema.json", g_bin_out_path);
        unlink(spath);
    }
    if (gate_perf_fd >= 0) (void)ioctl(gate_perf_fd, PERF_EVENT_IOC_DISABLE, 0);
    if (gate_perf_ring != MAP_FAILED) munmap(gate_perf_ring, pring_sz);
    if (gate_perf_fd >= 0) close(gate_perf_fd);
    if (gate_prog_fd >= 0) close(gate_prog_fd);
    for (int i = 0; i < bp_cfg_count; i++) {
        (void)ioctl(perf_fds[i], PERF_EVENT_IOC_DISABLE, 0);
        if (perf_rings[i] != MAP_FAILED) munmap(perf_rings[i], pring_sz);
        close(perf_fds[i]);
        close(prog_fds[i]);
    }
    close(ctrl_fd);
    close(ev_fd);
    if (known_fd >= 0) close(known_fd);
    if (gate_fd >= 0) close(gate_fd);
    if (stop_file) (void)unlink(stop_file);

    int child_status = 0;
    if (test_child > 0) waitpid(test_child, &child_status, 0);
    int capped = samples >= maximum || ctrl_vals[0] > maximum;
    int complete_ok = rec_buf_ok && !g_bin_out_error && !lost && !capped && !stopping &&
                      ctrl_vals[6] == 0 && processed_hits == expected_hits;
    int st_pass = 0;
    if (self_test_mode == 1) {
        st_pass = self_ok == 3 && ctrl_vals[1] >= 1 &&
                  WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0;
    } else if (self_test_mode == 2) {
        st_pass = self_ok == 1 && ctrl_vals[1] >= 1 && ctrl_vals[5] >= 1 &&
                  WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0;
    }
    printf("{\"done\":true,\"backend\":\"ebpf_uprobe\",\"samples\":%llu,\"totalMatchedHits\":%llu,\"lost\":%llu,\"throttles\":0,\"malformed\":0,\"attachedThreads\":0,\"openedCpus\":0,\"possibleCpus\":0,\"otherPidFiltered\":%llu,\"mainThreadFiltered\":%llu,\"knownThreadFiltered\":%llu,\"regFiltered\":%llu,\"gateFiltered\":%llu,\"gateOverflow\":%llu,\"postFiltered\":%llu,\"binBytesTotal\":%llu,\"binError\":%s,\"dynamicArms\":0,\"uprobes\":%d,\"complete\":%s,\"stopReason\":\"%s\",\"selfTest\":%s}\n",
           (unsigned long long)samples, (unsigned long long)ctrl_vals[0], (unsigned long long)lost,
           (unsigned long long)ctrl_vals[4], (unsigned long long)ctrl_vals[2],
           (unsigned long long)ctrl_vals[3], (unsigned long long)ctrl_vals[1],
           (unsigned long long)ctrl_vals[5], (unsigned long long)ctrl_vals[6],
           (unsigned long long)post_filtered,
           (unsigned long long)g_bin_out_offset,
           g_bin_out_error ? "true" : "false",
           bp_cfg_count,
           complete_ok ? "true" : "false",
           stopping ? "stopped" : capped ? "event-limit" : ctrl_vals[6] ? "gate-overflow" : "time-budget",
           self_test_mode ? (st_pass ? "true" : "false") : "null");
    fflush(stdout);
    return self_test_mode && !st_pass ? 1 : 0;
}

int main(int argc, char **argv) {
    atexit(resume_target);
    if (argc == 2 && !strcmp(argv[1], "--version")) { puts(VERSION); return 0; }
    if (geteuid() != 0) { errno = EPERM; return fail("root-required"); }
    uint64_t pid, tid, addr, width, duration, maximum, stack_bytes;
    uint64_t period_us = 500;
    const char *stop_file = NULL;
    uint32_t type = 0;
    int is_profile = 0;
    int all_threads = 0;
    int test_child = -1, gate[2] = {-1, -1};
    int self_test = argc == 2 && !strcmp(argv[1], "--self-test");
    int self_test_percpu = argc == 2 && !strcmp(argv[1], "--self-test-percpu");
    int self_test_uprobe = argc == 2 && !strcmp(argv[1], "--self-test-uprobe");
    int self_test_ebpf_v2 = argc == 2 && !strcmp(argv[1], "--self-test-ebpf-v2");
    int self_test_read = 0;
    int first_extra = argc;
    if (self_test) {
        if (pipe(gate)) return fail("self-test-pipe");
        test_child = fork();
        if (test_child < 0) return fail("self-test-fork");
        if (!test_child) {
            close(gate[1]); char b;
            if (read(gate[0], &b, 1) == 1) { fixture(&fixture_value, UINT64_C(0x1122334455667788)); fixture(&fixture_ptr, (uint64_t)(uintptr_t)&fixture_value); fixture_load(&fixture_value); }
            close(gate[0]); usleep(200000); _exit(0);
        }
        close(gate[0]); gate[0] = -1;
        pid = tid = (uint64_t)test_child; addr = (uintptr_t)&fixture_ptr;
        width = 8; duration = 1000; maximum = 3; stack_bytes = 256; type = HW_BREAKPOINT_W;
        if (!parse_mem("x0:8")) return fail("self-test-mem");
        if (!parse_mem("@@x0:8")) return fail("self-test-mem2");
        if (!parse_mem("@@x0@8:8")) return fail("self-test-mem3");
        if (mems[mem_count - 1].off[1] != 8) return fail("self-test-mem3-off");
        self_test_read = 1;
        first_extra = 2;
    } else if (self_test_percpu) {
        percpu_main_val = UINT64_C(0x1111111111111111);
        percpu_main_ptr = (uint64_t)(uintptr_t)&percpu_main_val;
        percpu_worker_val = UINT64_C(0x2222222222222222);
        percpu_worker_ptr = (uint64_t)(uintptr_t)&percpu_worker_val;
        if (pipe(gate)) return fail("self-test-pipe");
        test_child = fork();
        if (test_child < 0) return fail("self-test-fork");
        if (!test_child) {
            close(gate[1]); char b;
            if (read(gate[0], &b, 1) == 1) {
                // 1) Main thread calls target — MUST be skipped by exclude_main=1.
                percpu_stage1_target(&percpu_main_ptr);
                // 2) Brand-new short-lived worker thread spawned AFTER per-CPU BP is live.
                pthread_t th;
                if (pthread_create(&th, NULL, percpu_worker_fn, NULL) == 0) pthread_join(th, NULL);
            }
            close(gate[0]); usleep(100000); _exit(0);
        }
        close(gate[0]); gate[0] = -1;
        pid = (uint64_t)test_child; tid = 0; addr = (uintptr_t)&percpu_stage1_target;
        width = 4; duration = 2000; maximum = 4; stack_bytes = 256; type = HW_BREAKPOINT_X;
        g_per_cpu = 1; g_exclude_main = 1; g_stop_on_hit = 1;
        if (!parse_mem("@x0:8")) return fail("self-test-percpu-mem");
        if (!parse_dyn("@x0:8:w")) return fail("self-test-percpu-dyn");
        first_extra = 2;
    } else if (self_test_uprobe) {
        uprobe_test_val = UINT64_C(0xfeedfacecafebeef);
        uprobe_test_ptr = (uint64_t)(uintptr_t)&uprobe_test_val;
        if (pipe(gate)) return fail("self-test-pipe");
        test_child = fork();
        if (test_child < 0) return fail("self-test-fork");
        if (!test_child) {
            close(gate[1]); char b;
            if (read(gate[0], &b, 1) == 1) {
                (void)uprobe_fixture_asm(&uprobe_test_ptr, UINT64_C(0x1111));     // filtered by regFilter
                (void)uprobe_fixture_asm(&uprobe_test_ptr, UINT64_C(0x55aa55aa)); // captured entry + ret
            }
            close(gate[0]); usleep(100000); _exit(0);
        }
        close(gate[0]); gate[0] = -1;
        pid = (uint64_t)test_child; tid = 0; addr = (uintptr_t)&uprobe_fixture_asm;
        width = 4; duration = 2000; maximum = 8; stack_bytes = 256; type = HW_BREAKPOINT_X;
        g_use_ebpf_uprobe = 1;
        if (!parse_mem("@x0:8")) return fail("self-test-uprobe-mem");
        if (!parse_reg_filter("x1=0x55aa55aa")) return fail("self-test-uprobe-filter");
        first_extra = 2;
    } else if (self_test_ebpf_v2) {
        static const uint8_t test_key[16] = {
            0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
            0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
        };
        memset(ebpf_v2_bigbuf, 0x3c, sizeof(ebpf_v2_bigbuf));
        build_test_aes128_sched(test_key, ebpf_v2_bigbuf + 2048);
        ebpf_v2_box.data_plus_16 = (uint64_t)(uintptr_t)(ebpf_v2_bigbuf + 16);
        if (pipe(gate)) return fail("self-test-pipe");
        test_child = fork();
        if (test_child < 0) return fail("self-test-fork");
        if (!test_child) {
            close(gate[1]); char b;
            if (read(gate[0], &b, 1) == 1) {
                (void)ebpf_v2_capture_asm(&ebpf_v2_box, UINT64_C(0x55aa1234)); // before gate -> gateFiltered++
                ebpf_v2_gate_arm_asm();                                        // arm temporal TID gate
                (void)ebpf_v2_capture_asm(&ebpf_v2_box, UINT64_C(0x11110000)); // out-of-range -> regFiltered++
                (void)ebpf_v2_capture_asm(&ebpf_v2_box, UINT64_C(0x55aa1234)); // in-range + gated -> captured (4KB + AES key)
            }
            close(gate[0]); usleep(100000); _exit(0);
        }
        close(gate[0]); gate[0] = -1;
        pid = (uint64_t)test_child; tid = 0; addr = (uintptr_t)&ebpf_v2_capture_asm;
        width = 4; duration = 2000; maximum = 8; stack_bytes = 256; type = HW_BREAKPOINT_X;
        g_use_ebpf_uprobe = 1;
        g_post_filter = PF_AES128;
        g_gate.enabled = 1;
        g_gate.arm_addr = (uintptr_t)&ebpf_v2_gate_arm_asm;
        g_gate.ttl_ms = 500;
        if (!parse_mem("@x0+0x10@-0x10:4096")) return fail("self-test-ebpf-v2-mem");
        if (!parse_reg_filter("x1=0x55aa0000..0x55aaffff")) return fail("self-test-ebpf-v2-filter");
        first_extra = 2;
    } else {
        if (argc < 9 || !number(argv[1], &pid) || !number(argv[2], &tid) ||
            !number(argv[3], &addr) || !number(argv[4], &width) ||
            !number(argv[6], &duration) || !number(argv[7], &maximum) || !number(argv[8], &stack_bytes)) {
            fprintf(stderr, "usage: adh-root-watch PID TID ADDRESS WIDTH w|r|rw|x|ret|profile DURATION_MS MAX_EVENTS STACK_BYTES [STOP_FILE] [bp=ADDR:WIDTH:MODE] [mem=SPEC] [period=US] [dyn=[@]REG[+/-OFF][@POST_OFF]:WIDTH:MODE] [filter=REG=HEX1[,HEX2,...]] [backend=perf|ebpf_uprobe] [scope=per-cpu] [exclude_main=1] [new_threads_only=1] [stop_on_hit=1]\n");
            return 2;
        }
        for (int i = 9; i < argc; i++) {
            if (!strcmp(argv[i], "backend=ebpf_uprobe")) g_use_ebpf_uprobe = 1;
        }
        is_profile = !strcmp(argv[5], "profile");
        if (!is_profile) {
            type = !strcmp(argv[5], "w") ? HW_BREAKPOINT_W : !strcmp(argv[5], "r") ? HW_BREAKPOINT_R :
                   !strcmp(argv[5], "rw") ? HW_BREAKPOINT_RW : !strcmp(argv[5], "x") ? HW_BREAKPOINT_X :
                   (!strcmp(argv[5], "ret") && g_use_ebpf_uprobe) ? HW_BREAKPOINT_RET : 0;
        }
        uint64_t max_ev_cap = is_profile ? MAX_EVENTS_PROFILE : (g_use_ebpf_uprobe ? MAX_EVENTS_UPROBE : MAX_EVENTS_BP);
        if (!pid || pid > INT32_MAX || tid > INT32_MAX ||
            duration < 1 || duration > 30000 ||
            maximum < 1 || maximum > max_ev_cap || stack_bytes > 16384 || stack_bytes % 8) {
            fprintf(stderr, "bad numeric bounds: pid=%llu tid=%llu duration=%llu maxEvents=%llu stackBytes=%llu\n",
                    (unsigned long long)pid, (unsigned long long)tid, (unsigned long long)duration,
                    (unsigned long long)maximum, (unsigned long long)stack_bytes);
            return 2;
        }
        if (is_profile) {
            if (g_use_ebpf_uprobe) { fprintf(stderr, "backend=ebpf_uprobe cannot be used in profile mode\n"); return 2; }
            if (addr != 0 || width != 0) { fprintf(stderr, "profile mode requires addr=0x0 and width=0\n"); return 2; }
        } else {
            if (g_use_ebpf_uprobe && type != HW_BREAKPOINT_X && type != HW_BREAKPOINT_RET) {
                fprintf(stderr, "backend=ebpf_uprobe requires mode=x or mode=ret (got %s)\n", argv[5]);
                return 2;
            }
            if (!addr || !type || !(width == 1 || width == 2 || width == 4 || width == 8) || addr % width ||
                ((type == HW_BREAKPOINT_X || type == HW_BREAKPOINT_RET) && width != 4)) {
                fprintf(stderr, "bad breakpoint spec: addr=0x%llx width=%llu mode=%s\n",
                        (unsigned long long)addr, (unsigned long long)width, argv[5]);
                return 2;
            }
        }
        int at = 9;
        if (argc > at && strncmp(argv[at], "bp=", 3) && strncmp(argv[at], "mem=", 4) &&
            strncmp(argv[at], "period=", 7) && strncmp(argv[at], "dyn=", 4) &&
            strncmp(argv[at], "filter=", 7) && strncmp(argv[at], "gate=", 5) &&
            strncmp(argv[at], "post_filter=", 12) && strncmp(argv[at], "bin_out=", 8) &&
            strncmp(argv[at], "fallback_perf=", 14) && strncmp(argv[at], "backend=", 8) &&
            strncmp(argv[at], "scope=", 6) && strncmp(argv[at], "exclude_main=", 13) &&
            strncmp(argv[at], "new_threads_only=", 17) && strncmp(argv[at], "stop_on_hit=", 12)) {
            if (!valid_stop_file(argv[at])) {
                fprintf(stderr, "bad stop_file (must be /.../<uuid>.stop or /data/local/tmp/adh-root-watch-stop-<uuid>): %s\n", argv[at]);
                return 2;
            }
            stop_file = argv[at];
            at++;
        }
        first_extra = at;
        if (tid > 0) {
            char path[80], line[256]; snprintf(path, sizeof(path), "/proc/%llu/status", (unsigned long long)tid);
            FILE *f = fopen(path, "r"); if (!f) return fail("thread-status");
            unsigned long owner = 0;
            while (fgets(line, sizeof(line), f)) if (sscanf(line, "Tgid: %lu", &owner) == 1) break;
            fclose(f);
            if (owner != pid) { errno = EINVAL; return fail("tid-does-not-belong-to-pid"); }
        }
    }
    if (!is_profile) {
        bp_cfgs[0].addr = addr; bp_cfgs[0].width = (uint32_t)width; bp_cfgs[0].type = type;
        bp_cfg_count = 1;
        if (self_test_read) {
            bp_cfgs[1].addr = (uintptr_t)&fixture_value; bp_cfgs[1].width = 8; bp_cfgs[1].type = HW_BREAKPOINT_R;
            bp_cfg_count = 2;
        } else if (self_test_uprobe) {
            bp_cfgs[1].addr = (uintptr_t)&uprobe_fixture_asm; bp_cfgs[1].width = 4; bp_cfgs[1].type = HW_BREAKPOINT_RET;
            bp_cfg_count = 2;
        }
    }
    int max_bp_limit = g_use_ebpf_uprobe ? MAX_BP_SPECS : MAX_BP_SPECS_PERF;
    for (int i = first_extra; i < argc; i++) {
        const char *arg = argv[i];
        if (!strncmp(arg, "mem=", 4)) {
            if (!parse_mem(arg + 4)) { fprintf(stderr, "bad mem spec: %s\n", arg + 4); return 2; }
        } else if (!strncmp(arg, "period=", 7)) {
            if (!is_profile || !number(arg + 7, &period_us) || period_us < 100 || period_us > 100000) {
                fprintf(stderr, "bad period spec: %s\n", arg); return 2;
            }
        } else if (!strncmp(arg, "dyn=", 4)) {
            if (is_profile || g_use_ebpf_uprobe || type != HW_BREAKPOINT_X || !parse_dyn(arg + 4)) {
                fprintf(stderr, "bad dyn spec (requires perf backend with mode=x): %s\n", arg); return 2;
            }
        } else if (!strncmp(arg, "filter=", 7)) {
            if (!parse_reg_filter(arg + 7)) {
                fprintf(stderr, "bad filter spec (expected filter=REG=0xHEX[,0xHEX,...] or filter=REG=0xLO..0xHI): %s\n", arg); return 2;
            }
        } else if (!strncmp(arg, "gate=", 5)) {
            if (!g_use_ebpf_uprobe || !parse_gate(arg + 5)) {
                fprintf(stderr, "bad gate spec (requires backend=ebpf_uprobe and gate=0xADDR:TTL_MS): %s\n", arg); return 2;
            }
        } else if (!strncmp(arg, "post_filter=", 12)) {
            if (!g_use_ebpf_uprobe) { fprintf(stderr, "post_filter requires backend=ebpf_uprobe\n"); return 2; }
            const char *v = arg + 12;
            if (!strcmp(v, "aes128_sched")) g_post_filter = PF_AES128;
            else if (!strcmp(v, "aes256_sched")) g_post_filter = PF_AES256;
            else if (!strcmp(v, "aes_sched")) g_post_filter = PF_AES_ANY;
            else if (!strcmp(v, "zlib_magic")) g_post_filter = PF_ZLIB;
            else if (!strcmp(v, "min_entropy")) g_post_filter = PF_MIN_ENTROPY;
            else if (!strcmp(v, "ascii_prefix")) g_post_filter = PF_ASCII_PREFIX;
            else { fprintf(stderr, "unknown post_filter: %s\n", v); return 2; }
        } else if (!strncmp(arg, "bin_out=", 8)) {
            if (!g_use_ebpf_uprobe || !valid_bin_out_file(arg + 8)) {
                fprintf(stderr, "invalid bin_out path (requires backend=ebpf_uprobe and safe .bin path): %s\n", arg); return 2;
            }
            g_bin_out_path = arg + 8;
        } else if (!strcmp(arg, "fallback_perf=1")) {
            if (!g_use_ebpf_uprobe) { fprintf(stderr, "fallback_perf=1 requires backend=ebpf_uprobe\n"); return 2; }
            g_fallback_perf = 1;
        } else if (!strcmp(arg, "backend=ebpf_uprobe")) {
            g_use_ebpf_uprobe = 1;
        } else if (!strcmp(arg, "backend=perf")) {
            if (g_use_ebpf_uprobe) { fprintf(stderr, "conflicting backend specs\n"); return 2; }
        } else if (!strcmp(arg, "scope=per-cpu")) {
            if (is_profile || g_use_ebpf_uprobe || tid != 0) { fprintf(stderr, "scope=per-cpu requires tid=0 and perf breakpoint mode\n"); return 2; }
            g_per_cpu = 1;
        } else if (!strcmp(arg, "exclude_main=1")) {
            g_exclude_main = 1;
        } else if (!strcmp(arg, "new_threads_only=1")) {
            if (tid != 0) { fprintf(stderr, "new_threads_only=1 requires tid=0\n"); return 2; }
            g_new_threads_only = 1;
        } else if (!strcmp(arg, "stop_on_hit=1")) {
            if (is_profile || g_use_ebpf_uprobe) { fprintf(stderr, "stop_on_hit=1 is only allowed in perf breakpoint mode\n"); return 2; }
            g_stop_on_hit = 1;
        } else if (!strncmp(arg, "bp=", 3)) {
            if (is_profile || bp_cfg_count >= max_bp_limit) { fprintf(stderr, "at most %d breakpoints (not allowed in profile mode)\n", max_bp_limit); return 2; }
            char *p = (char *)arg + 3, *c1 = strchr(p, ':');
            if (!c1) { fprintf(stderr, "bad bp spec: %s\n", arg); return 2; }
            *c1 = 0; char *c2 = strchr(c1 + 1, ':');
            if (!c2) { fprintf(stderr, "bad bp spec: %s\n", arg); return 2; }
            *c2 = 0;
            uint64_t a2, w2;
            if (!number(p, &a2) || !number(c1 + 1, &w2)) return 2;
            uint32_t t2 = !strcmp(c2 + 1, "w") ? HW_BREAKPOINT_W : !strcmp(c2 + 1, "r") ? HW_BREAKPOINT_R :
                          !strcmp(c2 + 1, "rw") ? HW_BREAKPOINT_RW : !strcmp(c2 + 1, "x") ? HW_BREAKPOINT_X :
                          (!strcmp(c2 + 1, "ret") && g_use_ebpf_uprobe) ? HW_BREAKPOINT_RET : 0;
            if (g_use_ebpf_uprobe && t2 != HW_BREAKPOINT_X && t2 != HW_BREAKPOINT_RET) {
                fprintf(stderr, "ebpf_uprobe breakpoints only support mode x or ret\n"); return 2;
            }
            if (!a2 || !t2 || !(w2 == 1 || w2 == 2 || w2 == 4 || w2 == 8) || a2 % w2 ||
                ((t2 == HW_BREAKPOINT_X || t2 == HW_BREAKPOINT_RET) && w2 != 4)) { fprintf(stderr, "bad bp spec\n"); return 2; }
            bp_cfgs[bp_cfg_count].addr = a2; bp_cfgs[bp_cfg_count].width = (uint32_t)w2; bp_cfgs[bp_cfg_count].type = t2;
            bp_cfg_count++;
        } else { fprintf(stderr, "unknown extra arg: %s\n", arg); return 2; }
    }
    if (g_post_filter != PF_NONE) {
        uint32_t need = (g_post_filter == PF_AES256) ? 240u
                      : (g_post_filter == PF_MIN_ENTROPY) ? 64u
                      : (g_post_filter == PF_ASCII_PREFIX) ? 8u
                      : (g_post_filter == PF_ZLIB) ? 2u : 176u;
        int adequate = 0;
        for (int i = 0; i < mem_count; i++) if (mems[i].len >= need) adequate = 1;
        if (!adequate) {
            fprintf(stderr, "post_filter requires at least one mem window >= %u bytes\n", need);
            return 2;
        }
    }
    if (g_fallback_perf) {
        int fallback_bad = 0;
        if (tid > 0 || maximum > MAX_EVENTS_BP || g_post_filter != PF_NONE || g_gate.enabled || mem_total_bytes > MAX_MEM_TOTAL)
            fallback_bad = 1;
        for (int i = 0; i < bp_cfg_count; i++) if (bp_cfgs[i].type == HW_BREAKPOINT_RET) fallback_bad = 1;
        for (int i = 0; i < mem_count; i++) if (mems[i].len > MAX_MEM_BYTES) fallback_bad = 1;
        if (fallback_bad) {
            fprintf(stderr, "fallback_perf=1 requires tid=0, entry/x breakpoints, maxEvents<=%d, mem<=%d each/%d total, no gate or post_filter\n",
                    MAX_EVENTS_BP, MAX_MEM_BYTES, MAX_MEM_TOTAL);
            return 2;
        }
    }
    if (g_use_ebpf_uprobe) {
        int st_mode = self_test_ebpf_v2 ? 2 : (self_test_uprobe ? 1 : 0);
        int rc = run_ebpf_uprobe((pid_t)pid, (pid_t)tid, duration, maximum, stack_bytes,
                                 stop_file, st_mode, test_child, gate);
        if (rc != -42) return rc;
        // Seamless anonymous-heap fallback: switch to perf per-CPU ARM64 hardware breakpoints.
        // Unsupported fallback combinations were rejected above; every mem window keeps its
        // exact declared length and the perf ready record reports backend=perf scope=per-cpu.
        g_use_ebpf_uprobe = 0;
        g_did_fallback_perf = 1;
        g_per_cpu = 1;
    }
    if (g_new_threads_only) snapshot_known_tids((pid_t)pid);
    all_threads = (!g_per_cpu && tid == 0);
    // Open perf FDs: per-CPU system-wide, allThreads (/proc/task), or single TID.
    if (g_per_cpu) {
        int open_err = 0;
        if (attach_per_cpu(stack_bytes, &open_err) <= 0) {
            if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
            errno = open_err ? open_err : EIO;
            return fail("perf_event_open");
        }
    } else if (all_threads) {
        int attached = scan_process_threads((pid_t)pid, is_profile, period_us, stack_bytes, 0);
        if (attached <= 0) {
            if (!errno) errno = ESRCH;
            return fail("perf_event_open");
        }
    } else {
        int open_err = 0;
        if (attach_tid((pid_t)tid, is_profile, period_us, stack_bytes, PAGES_SINGLE, 0, &open_err) < 0) {
            if (test_child > 0) { close(gate[1]); waitpid(test_child, 0, 0); }
            errno = open_err ? open_err : EIO;
            return fail("perf_event_open");
        }
    }
    signal(SIGTERM, on_signal); signal(SIGINT, on_signal);
    signal(SIGPIPE, on_signal); signal(SIGHUP, on_signal);
    for (int i = 0; i < slot_count; i++)
        if (ioctl(slots[i].fd, PERF_EVENT_IOC_ENABLE, 0)) {
            int saved_err = errno;
            for (int j = 0; j < slot_count; j++) close_perf_slot(&slots[j]);
            errno = saved_err;
            return fail("enable");
        }
    printf("{\"ready\":true,\"version\":\"%s\",\"collectorPid\":%d,\"pid\":%llu,\"tid\":%llu,\"scope\":\"%s\",\"backend\":\"perf\",%s\"allThreads\":%s,\"perCpu\":%s,\"openedCpus\":%d,\"possibleCpus\":%d,\"excludeMainThread\":%s,\"newThreadsOnly\":%s,\"stopOnHit\":%s,\"regFilter\":%s,\"attachedThreads\":%d,\"mode\":\"%s\",\"breakpoints\":%d,\"mem\":%d,\"dynamicWatch\":%s}\n",
           VERSION, getpid(), (unsigned long long)pid, (unsigned long long)tid,
           g_per_cpu ? "per-cpu" : (all_threads ? "process-all-threads" : "one-existing-thread"),
           g_did_fallback_perf ? "\"fallbackFrom\":\"ebpf_uprobe\"," : "",
           all_threads ? "true" : "false", g_per_cpu ? "true" : "false",
           g_opened_cpus, g_possible_cpus,
           g_exclude_main ? "true" : "false", g_new_threads_only ? "true" : "false",
           g_stop_on_hit ? "true" : "false",
           g_reg_filter.enabled ? "true" : "false",
           tracked_tid_count,
           is_profile ? "profile" : "breakpoint",
           is_profile ? 0 : bp_cfg_count, mem_count, g_dyn.enabled ? "true" : "false");
    fflush(stdout);
    if (self_test || self_test_percpu) { (void)write(gate[1], "x", 1); close(gate[1]); gate[1] = -1; }
    uint64_t samples = 0, lost = 0, throttles = 0, malformed = 0;
    uint64_t self_ok = 0; int64_t until = millis() + (int64_t)duration;
    int64_t next_scan = millis() + 25;
    int disabled = 0, thread_exited = 0;
    for (;;) {
        if (stop_file && access(stop_file, F_OK) == 0) stopping = 1;
        int64_t now = millis();
        if (!disabled && all_threads && now >= next_scan) {
            (void)scan_process_threads((pid_t)pid, is_profile, period_us, stack_bytes, 1);
            next_scan = now + 25;
        }
        if (!disabled && (stopping || now >= until || samples >= maximum)) {
            for (int i = 0; i < slot_count; i++) if (ioctl(slots[i].fd, PERF_EVENT_IOC_DISABLE, 0)) malformed++;
            disabled = 1;
        }
        int rc = 0;
        if (!disabled && slot_count == 0) {
            char task_dir[64];
            snprintf(task_dir, sizeof(task_dir), "/proc/%llu/task", (unsigned long long)pid);
            if (access(task_dir, F_OK) != 0) {
                thread_exited = 1;
                disabled = 1;
            } else {
                usleep(10000);
            }
        } else if (!disabled && slot_count > 0) {
            rc = poll(slot_pfds, (nfds_t)slot_count, g_per_cpu ? 2 : (all_threads ? 10 : 50));
            if (rc < 0 && errno != EINTR) { malformed++; break; }
            for (int i = slot_count - 1; i >= 0; i--) {
                if (slot_pfds[i].revents & (POLLHUP | POLLERR)) {
                    if (slot_pfds[i].revents & POLLERR) malformed++;
                    if (all_threads || g_per_cpu || slots[i].is_dynamic) {
                        // In process-wide / per-CPU mode (or for a dynamic Stage-2 TID slot),
                        // one worker exiting does not stop the run. Drain remaining bytes first.
                        struct perf_slot *b = &slots[i];
                        uint64_t head = __atomic_load_n(&b->meta->data_head, __ATOMIC_ACQUIRE), tail = b->meta->data_tail;
                        if (head - tail <= b->data_size) {
                            while (tail < head && samples < maximum) {
                                struct perf_event_header h; ring_copy(&h, b->data, b->data_size, tail, sizeof(h));
                                if (h.size < sizeof(h) || h.size > b->data_size || h.size > head - tail) break;
                                unsigned char body[32768]; size_t n = h.size - sizeof(h);
                                if (n <= sizeof(body)) {
                                    ring_copy(body, b->data, b->data_size, tail + sizeof(h), n);
                                    if (h.type == PERF_RECORD_SAMPLE)
                                        (void)handle_sample(b, body, n, (pid_t)pid, 0, stack_bytes, &samples, self_test, self_test_percpu, &self_ok, addr);
                                }
                                tail += h.size;
                            }
                            __atomic_store_n(&b->meta->data_tail, tail, __ATOMIC_RELEASE);
                        }
                        remove_perf_slot(i);
                    } else {
                        thread_exited |= (slot_pfds[i].revents & POLLHUP) != 0;
                        for (int j = 0; j < slot_count; j++) (void)ioctl(slots[j].fd, PERF_EVENT_IOC_DISABLE, 0);
                        disabled = 1;
                        break;
                    }
                }
            }
        }
        // Snapshot current slot_count because handle_sample may dynamically append Stage-2 slots.
        int scan_slots = slot_count;
        for (int i = 0; i < scan_slots && i < slot_count; i++) {
            struct perf_slot *b = &slots[i];
            uint64_t head = __atomic_load_n(&b->meta->data_head, __ATOMIC_ACQUIRE), tail = b->meta->data_tail;
            if (head - tail > b->data_size) { malformed++; tail = head; }
            while (tail < head && samples < maximum) {
                struct perf_event_header h; ring_copy(&h, b->data, b->data_size, tail, sizeof(h));
                if (h.size < sizeof(h) || h.size > b->data_size || h.size > head - tail) { malformed++; tail = head; break; }
                unsigned char body[32768]; size_t n = h.size - sizeof(h);
                if (n > sizeof(body)) { malformed++; tail += h.size; continue; }
                ring_copy(body, b->data, b->data_size, tail + sizeof(h), n);
                if (h.type == PERF_RECORD_LOST && n >= 16) lost += u64(body + 8);
                else if (h.type == PERF_RECORD_THROTTLE) throttles++;
                else if (h.type == PERF_RECORD_SAMPLE) {
                    if (!handle_sample(b, body, n, (pid_t)pid, (all_threads || g_per_cpu) ? 0 : (pid_t)tid, stack_bytes,
                                       &samples, self_test, self_test_percpu, &self_ok, addr)) { /* skipped */ }
                }
                tail += h.size;
            }
            __atomic_store_n(&b->meta->data_tail, tail, __ATOMIC_RELEASE);
        }
        if (self_test_percpu && self_ok == 3 && g_main_thread_filtered >= 1 && !disabled) {
            for (int i = 0; i < slot_count; i++) (void)ioctl(slots[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            disabled = 1;
        }
        if (disabled) break;
    }
    resume_target();
    for (int i = 0; i < slot_count; i++) close_perf_slot(&slots[i]);
    if (stop_file) (void)unlink(stop_file);
    int child_status = 0;
    if (test_child > 0) waitpid(test_child, &child_status, 0);
    int capped = samples >= maximum;
    int percpu_pass = self_test_percpu && self_ok == 3 && g_main_thread_filtered >= 1 && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0;
    int st_any = self_test || self_test_percpu;
    int st_pass = self_test ? (self_ok == 3) : percpu_pass;
    printf("{\"done\":true,\"backend\":\"perf\",\"samples\":%llu,\"lost\":%llu,\"throttles\":%llu,\"malformed\":%llu,\"attachedThreads\":%d,\"openedCpus\":%d,\"possibleCpus\":%d,\"otherPidFiltered\":%llu,\"mainThreadFiltered\":%llu,\"knownThreadFiltered\":%llu,\"regFiltered\":%llu,\"dynamicArms\":%d,\"complete\":%s,\"stopReason\":\"%s\",\"selfTest\":%s}\n",
           (unsigned long long)samples, (unsigned long long)lost, (unsigned long long)throttles, (unsigned long long)malformed,
           tracked_tid_count, g_opened_cpus, g_possible_cpus,
           (unsigned long long)g_other_pid_filtered, (unsigned long long)g_main_thread_filtered,
           (unsigned long long)g_known_thread_filtered,
           (unsigned long long)g_reg_filtered,
           dyn_arm_count,
           !lost && !throttles && !malformed && !capped && !stopping ? "true" : "false",
           stopping ? "stopped" : capped ? "event-limit" : thread_exited ? "thread-exited" : "time-budget",
           st_any ? (st_pass ? "true" : "false") : "null");
    return st_any && !st_pass ? 1 : 0;
}
