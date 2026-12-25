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
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VERSION "ADH_ROOT_WATCH_V1"
// https://github.com/torvalds/linux/blob/v5.10/arch/arm64/include/uapi/asm/perf_regs.h
#define REGS 33 // Linux arm64 perf ABI: x0..x29, lr, sp, pc (not pstate).
#define PAGES_SINGLE 256
#define PAGES_MULTI 32
#define MAX_BP_SPECS 4
#define MAX_WATCH_SLOTS 256
#define MAX_TRACKED_TIDS 256
#define MAX_DYN_ARMS 16
#define MAX_MEM 4
#define MAX_MEM_BYTES 256
#define MAX_EVENTS_BP 2048
#define MAX_EVENTS_PROFILE 8192

static volatile sig_atomic_t stopping;
static void on_signal(int sig) { (void)sig; stopping = 1; }
static int64_t millis(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
static int fail(const char *stage) {
    printf("{\"ready\":false,\"stage\":\"%s\",\"errno\":%d,\"error\":\"%s\"}\n", stage, errno, strerror(errno));
    return 1;
}
static int number(const char *s, uint64_t *out) {
    if (!s || !*s || *s == '-' || *s == '+') return 0;
    char *end; errno = 0; *out = strtoull(s, &end, 0);
    return !errno && end != s && !*end;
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
    snprintf(m.text, sizeof(m.text), "%s", text);
    const char *p = text;
    while (*p == '@' && m.depth < 3) { m.depth++; p++; }
    const char *colon = strchr(p, ':');
    size_t head_len = colon ? (size_t)(colon - p) : strlen(p);
    // Grammar with per-hop offsets: @@x12@8:64  ->  addr=x12; addr=*(addr+0); addr=*(addr+8)
    // The first segment carries the register and its own offset (REG[+/-OFF]); every later
    // '@'-separated segment is the offset added before that hop's dereference.
    size_t seg_start = 0;
    for (int hop = 0; hop <= m.depth; hop++) {
        size_t seg_end = seg_start;
        while (seg_end < head_len && p[seg_end] != '@') seg_end++;
        size_t seg_len = seg_end - seg_start;
        if (hop == 0) {
            const char *sign = NULL;
            for (size_t i = 0; i < seg_len; i++) if (p[i] == '+' || p[i] == '-') { sign = p + i; break; }
            size_t reg_len = sign ? (size_t)(sign - p) : seg_len;
            m.reg = reg_of(p + seg_start, reg_len);
            if (m.reg < 0) return 0;
            if (sign) {
                char *end = NULL; errno = 0;
                m.off[0] = strtoll(sign, &end, 0);
                if (errno || !end || end != p + seg_end) return 0;
            }
        } else {
            if (seg_len == 0) { m.off[hop] = 0; }
            else {
                char *end = NULL; errno = 0;
                m.off[hop] = strtoll(p + seg_start, &end, 0);
                if (errno || !end || end != p + seg_end) return 0;
            }
        }
        seg_start = seg_end + 1;
    }
    m.len = 16;
    if (colon) {
        char *end = NULL; errno = 0;
        unsigned long v = strtoul(colon + 1, &end, 0);
        if (errno || !end || *end || v == 0 || v > MAX_MEM_BYTES) return 0;
        m.len = (unsigned)v;
    }
    mems[mem_count++] = m;
    return 1;
}

// ---- two-stage dynamic watchpoint spec: dyn=REG[+/-OFF]:WIDTH:w|r|rw ------
struct dyn_spec {
    int enabled;
    int reg;
    int64_t offset;
    uint32_t width;
    uint32_t type;
    char mode_str[4];
};
static struct dyn_spec g_dyn;

static int parse_dyn(const char *text) {
    if (!text || !*text || g_dyn.enabled) return 0;
    const char *c1 = strchr(text, ':');
    if (!c1) return 0;
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2) return 0;
    size_t head_len = (size_t)(c1 - text);
    const char *sign = NULL;
    for (size_t i = 0; i < head_len; i++) if (text[i] == '+' || text[i] == '-') { sign = text + i; break; }
    size_t reg_len = sign ? (size_t)(sign - text) : head_len;
    int reg = reg_of(text, reg_len);
    if (reg < 0 || reg > 31) return 0;
    int64_t off = 0;
    if (sign) {
        char *end = NULL; errno = 0;
        off = strtoll(sign, &end, 0);
        if (errno || !end || end != c1) return 0;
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
    g_dyn.reg = reg;
    g_dyn.offset = off;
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

static int open_perf_slot(struct perf_slot *s, pid_t tid, int bp_index, int is_profile, int is_dynamic,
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
    // Multi-thread coverage explicitly attaches per-TID via /proc/<pid>/task when tid=0.
    attr.inherit = 0; attr.disabled = 1; attr.exclude_kernel = 1; attr.exclude_hv = 1; attr.wakeup_events = 1;
    int fd = syscall(__NR_perf_event_open, &attr, (int)tid, -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t data_size = page * pages, map_size = data_size + page;
    struct perf_event_mmap_page *meta = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (meta == MAP_FAILED) { int err = errno; close(fd); errno = err; return -1; }
    s->bp_index = bp_index;
    s->is_dynamic = is_dynamic;
    s->is_profile = is_profile;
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
    close_perf_slot(&slots[idx]);
    if (idx < slot_count - 1) {
        slots[idx] = slots[slot_count - 1];
        slot_pfds[idx] = slot_pfds[slot_count - 1];
    }
    slot_count--;
}
static int tid_is_tracked(pid_t tid) {
    for (int i = 0; i < tracked_tid_count; i++) if (tracked_tids[i] == tid) return 1;
    return 0;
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
        if (open_perf_slot(&s, tid, i, is_profile, 0, a, w, t, period_us, stack_bytes, pages)) {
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
    size_t pages = tracked_tid_count > 1 ? PAGES_MULTI : PAGES_SINGLE;
    if (open_perf_slot(&s, tid, 10 + dyn_arm_count, 0, 1, addr, g_dyn.width, g_dyn.type, 0, stack_bytes, pages)) {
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

static void emit_mem(pid_t pid, const uint64_t *regs) {
    if (!mem_count) return;
    printf(",\"mem\":[");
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
        unsigned char buf[MAX_MEM_BYTES];
        if (!err && read_target(pid, addr, buf, m->len)) err = "unreadable";
        printf("%s{\"spec\":\"%s\",\"addr\":\"0x%llx\",\"source\":\"process-memory-after-sample\",\"snapshotConsistent\":false", i ? "," : "", m->text, (unsigned long long)addr);
        if (err) printf(",\"error\":\"%s\"}", err);
        else { printf(",\"hex\":\""); print_hex(buf, m->len); printf("\"}"); }
    }
    printf("]");
}

static volatile uint64_t fixture_value;
static volatile uint64_t fixture_ptr;
static int handle_sample(const struct perf_slot *slot, unsigned char *body, size_t n,
                         pid_t pid, pid_t expected_tid, uint64_t stack_bytes, uint64_t *samples,
                         int self_test, uint64_t *self_ok, uint64_t addr) {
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
    if (count > (n - hdr_size) / 8 || (pid_t)sample_pid != pid) return 0;
    if (expected_tid > 0 && (pid_t)sample_tid != expected_tid) return 0;
    size_t regoff = hdr_size + (size_t)count * 8;
    if (regoff + 8 + REGS * 8 > n || u64(body + regoff) != PERF_SAMPLE_REGS_ABI_64) return 0;
    uint64_t regs[REGS]; memcpy(regs, body + regoff + 8, sizeof(regs));
    size_t stackoff = regoff + 8 + sizeof(regs); uint64_t captured = 0, reserved = 0;
    if (stack_bytes) {
        if (stackoff + 8 > n) return 0;
        reserved = u64(body + stackoff);
        if (reserved > stack_bytes || reserved > n - stackoff - 8 ||
            (reserved && stackoff + 8 + reserved + 8 > n)) return 0;
        if (reserved) captured = u64(body + stackoff + 8 + reserved);
        if (captured > reserved) return 0;
    }
    // Two-stage dynamic hardware watchpoint: when Stage-1 bp[0] hits on a thread,
    // immediately arm HW_BREAKPOINT_{W|R|RW} on (regs[dyn.reg] + dyn.offset) for THAT TID.
    int dyn_rc = 0;
    uint64_t dyn_target = 0;
    char dyn_err[64] = "";
    if (g_dyn.enabled && !slot->is_dynamic && !slot->is_profile && slot->bp_index == 0) {
        dyn_target = (uint64_t)((int64_t)regs[g_dyn.reg] + g_dyn.offset);
        dyn_rc = arm_dynamic_watch((pid_t)sample_tid, dyn_target, stack_bytes, dyn_err, sizeof(dyn_err));
    }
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
    if (dyn_rc > 0) {
        printf(",\"dynamicWatchArmed\":{\"tid\":%u,\"addr\":\"0x%llx\",\"width\":%u,\"mode\":\"%s\"}",
               sample_tid, (unsigned long long)dyn_target, g_dyn.width, g_dyn.mode_str);
    } else if (dyn_rc < 0 && dyn_err[0]) {
        printf(",\"dynamicWatchError\":\"%s\"", dyn_err);
    }
    emit_mem(pid, regs);
    printf(",\"stack\":{\"addr\":\"0x%llx\",\"requested\":%llu,\"got\":%llu,\"hex\":\"",
           (unsigned long long)regs[31], (unsigned long long)stack_bytes, (unsigned long long)captured);
    for (size_t j = 0; j < captured; j++) printf("%02x", body[stackoff + 8 + j]);
    puts("\"}}"); fflush(stdout);
    if (self_test && regs[0] == addr && regs[1] == (uint64_t)(uintptr_t)&fixture_value) *self_ok |= 1;
    if (self_test && slot->bp_index == 1) *self_ok |= 2;
    return 1;
}

__attribute__((naked, noinline)) static void fixture(volatile uint64_t *p, uint64_t value) {
    __asm__ volatile("str x1, [x0]\nret");
}
__attribute__((naked, noinline)) static void fixture_load(volatile uint64_t *p) {
    __asm__ volatile("ldr x0, [x0]\nret");
}

int main(int argc, char **argv) {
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
    } else {
        if (argc < 9 || !number(argv[1], &pid) || !number(argv[2], &tid) ||
            !number(argv[3], &addr) || !number(argv[4], &width) ||
            !number(argv[6], &duration) || !number(argv[7], &maximum) || !number(argv[8], &stack_bytes)) {
            fprintf(stderr, "usage: adh-root-watch PID TID ADDRESS WIDTH w|r|rw|x|profile DURATION_MS MAX_EVENTS STACK_BYTES [STOP_FILE] [bp=ADDR:WIDTH:MODE] [mem=SPEC] [period=US] [dyn=REG[+/-OFF]:WIDTH:MODE]\n");
            return 2;
        }
        is_profile = !strcmp(argv[5], "profile");
        all_threads = (tid == 0);
        if (!is_profile) {
            type = !strcmp(argv[5], "w") ? HW_BREAKPOINT_W : !strcmp(argv[5], "r") ? HW_BREAKPOINT_R :
                   !strcmp(argv[5], "rw") ? HW_BREAKPOINT_RW : !strcmp(argv[5], "x") ? HW_BREAKPOINT_X : 0;
        }
        uint64_t max_ev_cap = is_profile ? MAX_EVENTS_PROFILE : MAX_EVENTS_BP;
        if (!pid || pid > INT32_MAX || tid > INT32_MAX ||
            duration < 1 || duration > 30000 ||
            maximum < 1 || maximum > max_ev_cap || stack_bytes > 16384 || stack_bytes % 8) return 2;
        if (is_profile) {
            if (addr != 0 || width != 0) return 2;
        } else {
            if (!addr || !type || !(width == 1 || width == 2 || width == 4 || width == 8) || addr % width ||
                (type == HW_BREAKPOINT_X && width != 4)) return 2;
        }
        int at = 9;
        if (argc > at && strncmp(argv[at], "bp=", 3) && strncmp(argv[at], "mem=", 4) &&
            strncmp(argv[at], "period=", 7) && strncmp(argv[at], "dyn=", 4)) {
            if (!valid_stop_file(argv[at])) return 2;
            stop_file = argv[at];
            at++;
        }
        first_extra = at;
        if (!all_threads) {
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
        }
    }
    for (int i = first_extra; i < argc; i++) {
        const char *arg = argv[i];
        if (!strncmp(arg, "mem=", 4)) {
            if (!parse_mem(arg + 4)) { fprintf(stderr, "bad mem spec: %s\n", arg + 4); return 2; }
        } else if (!strncmp(arg, "period=", 7)) {
            if (!is_profile || !number(arg + 7, &period_us) || period_us < 100 || period_us > 100000) {
                fprintf(stderr, "bad period spec: %s\n", arg); return 2;
            }
        } else if (!strncmp(arg, "dyn=", 4)) {
            if (is_profile || type != HW_BREAKPOINT_X || !parse_dyn(arg + 4)) {
                fprintf(stderr, "bad dyn spec (requires mode=x): %s\n", arg); return 2;
            }
        } else if (!strncmp(arg, "bp=", 3)) {
            if (is_profile || bp_cfg_count >= MAX_BP_SPECS) { fprintf(stderr, "at most %d breakpoints (not allowed in profile mode)\n", MAX_BP_SPECS); return 2; }
            char *p = (char *)arg + 3, *c1 = strchr(p, ':');
            if (!c1) { fprintf(stderr, "bad bp spec: %s\n", arg); return 2; }
            *c1 = 0; char *c2 = strchr(c1 + 1, ':');
            if (!c2) { fprintf(stderr, "bad bp spec: %s\n", arg); return 2; }
            *c2 = 0;
            uint64_t a2, w2;
            if (!number(p, &a2) || !number(c1 + 1, &w2)) return 2;
            uint32_t t2 = !strcmp(c2 + 1, "w") ? HW_BREAKPOINT_W : !strcmp(c2 + 1, "r") ? HW_BREAKPOINT_R :
                          !strcmp(c2 + 1, "rw") ? HW_BREAKPOINT_RW : !strcmp(c2 + 1, "x") ? HW_BREAKPOINT_X : 0;
            if (!a2 || !t2 || !(w2 == 1 || w2 == 2 || w2 == 4 || w2 == 8) || a2 % w2 ||
                (t2 == HW_BREAKPOINT_X && w2 != 4)) { fprintf(stderr, "bad bp spec\n"); return 2; }
            bp_cfgs[bp_cfg_count].addr = a2; bp_cfgs[bp_cfg_count].width = (uint32_t)w2; bp_cfgs[bp_cfg_count].type = t2;
            bp_cfg_count++;
        } else { fprintf(stderr, "unknown extra arg: %s\n", arg); return 2; }
    }
    // Open perf FDs for single TID or all current threads of PID.
    if (all_threads) {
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
    for (int i = 0; i < slot_count; i++)
        if (ioctl(slots[i].fd, PERF_EVENT_IOC_ENABLE, 0)) {
            for (int j = 0; j < slot_count; j++) close_perf_slot(&slots[j]);
            return fail("enable");
        }
    printf("{\"ready\":true,\"version\":\"%s\",\"collectorPid\":%d,\"pid\":%llu,\"tid\":%llu,\"allThreads\":%s,\"attachedThreads\":%d,\"mode\":\"%s\",\"breakpoints\":%d,\"mem\":%d,\"dynamicWatch\":%s}\n",
           VERSION, getpid(), (unsigned long long)pid, (unsigned long long)tid,
           all_threads ? "true" : "false", tracked_tid_count,
           is_profile ? "profile" : "breakpoint",
           is_profile ? 0 : bp_cfg_count, mem_count, g_dyn.enabled ? "true" : "false");
    fflush(stdout);
    if (self_test) { (void)write(gate[1], "x", 1); close(gate[1]); gate[1] = -1; }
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
        if (!disabled && slot_count > 0) {
            rc = poll(slot_pfds, (nfds_t)slot_count, all_threads ? 20 : 50);
            if (rc < 0 && errno != EINTR) { malformed++; break; }
            for (int i = slot_count - 1; i >= 0; i--) {
                if (slot_pfds[i].revents & (POLLHUP | POLLERR)) {
                    if (slot_pfds[i].revents & POLLERR) malformed++;
                    if (all_threads) {
                        // In process-wide mode, one worker exiting does not stop other threads.
                        // Drain remaining bytes from its ring before removing the slot.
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
                                        (void)handle_sample(b, body, n, (pid_t)pid, 0, stack_bytes, &samples, self_test, &self_ok, addr);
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
                    if (!handle_sample(b, body, n, (pid_t)pid, all_threads ? 0 : (pid_t)tid, stack_bytes,
                                       &samples, self_test, &self_ok, addr)) { /* skipped */ }
                }
                tail += h.size;
            }
            __atomic_store_n(&b->meta->data_tail, tail, __ATOMIC_RELEASE);
        }
        if (disabled) break;
    }
    for (int i = 0; i < slot_count; i++) close_perf_slot(&slots[i]);
    if (stop_file) (void)unlink(stop_file);
    if (test_child > 0) waitpid(test_child, NULL, 0);
    int capped = samples >= maximum;
    printf("{\"done\":true,\"samples\":%llu,\"lost\":%llu,\"throttles\":%llu,\"malformed\":%llu,\"attachedThreads\":%d,\"dynamicArms\":%d,\"complete\":%s,\"stopReason\":\"%s\",\"selfTest\":%s}\n",
           (unsigned long long)samples, (unsigned long long)lost, (unsigned long long)throttles, (unsigned long long)malformed,
           tracked_tid_count, dyn_arm_count,
           !lost && !throttles && !malformed && !capped && !stopping ? "true" : "false",
           stopping ? "stopped" : capped ? "event-limit" : thread_exited ? "thread-exited" : "time-budget", self_test ? (self_ok ? "true" : "false") : "null");
    return self_test && self_ok != 3 ? 1 : 0;
}
