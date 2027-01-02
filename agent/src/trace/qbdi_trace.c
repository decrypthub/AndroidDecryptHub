// QBDI instruction-level dynamic trace (module I.3). QBDI is loaded at RUNTIME via dlopen (keeps the
// base agent independent of the 6.5MB libQBDI.so — trace works if it's bundled, degrades gracefully if
// not). Headers used for types only.
//
// Two entry points share one run engine and one set of guards:
//   adh_qbdi_trace()      standalone call of a function from the command thread (trace_digest), VM
//                         created per call and the library unloaded again afterwards;
//   adh_qbdi_run_from()   in-hook run from an arbitrary pc on the TARGET thread, with a per-thread
//                         resident VM (see qbdi_trace.h for why, and what it costs).
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "qbdi_trace.h"
#include "paged_store.h"
#include "../hook/native_hooks.h"
#include "../bootstrap/agent_internal.h"
#include "../runtime/jni.h"

#include <alloca.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "QBDI/Options.h"
#include "QBDI/State.h"
#include "QBDI/Callback.h"
#include "QBDI/InstAnalysis.h"
#include "QBDI/VM_C.h"

typedef void (*p_initVM_t)(VMInstanceRef *, const char *, const char **, Options);
typedef void (*p_terminateVM_t)(VMInstanceRef);
typedef GPRState *(*p_getGPRState_t)(VMInstanceRef);
typedef bool (*p_allocStack_t)(GPRState *, uint32_t, uint8_t **);
typedef bool (*p_addMod_t)(VMInstanceRef, rword);
typedef void (*p_addRange_t)(VMInstanceRef, rword, rword);
typedef uint32_t (*p_addCodeCB_t)(VMInstanceRef, InstPosition, InstCallback, void *, int);
typedef uint32_t (*p_addCodeAddrCB_t)(VMInstanceRef, rword, InstPosition, InstCallback, void *, int);
typedef uint32_t (*p_addVMEventCB_t)(VMInstanceRef, VMEvent, VMCallback, void *);
typedef bool (*p_run_t)(VMInstanceRef, rword, rword);
typedef bool (*p_call_t)(VMInstanceRef, rword *, rword, uint32_t, ...);
typedef const InstAnalysis *(*p_getInstAnalysis_t)(VMInstanceRef, AnalysisType);
typedef void (*p_alignedFree_t)(void *);
// Memory-write watch: the software stand-in for a hardware watchpoint (perf is denied to app domains).
typedef uint32_t (*p_addMemRangeCB_t)(VMInstanceRef, rword, rword, MemoryAccessType, InstCallback, void *);
typedef bool (*p_delInstr_t)(VMInstanceRef, uint32_t);
typedef bool (*p_recordMemAccess_t)(VMInstanceRef, MemoryAccessType);
typedef MemoryAccess *(*p_getInstMemAccess_t)(VMInstanceRef, size_t *);

// One resolved library. Both paths resolve the same symbol set; only the lifetime of the handle
// differs (the standalone path unloads, the in-hook path keeps it because a per-thread VM must stay
// valid between hits).
struct QbdiApi {
    void *handle;
    p_initVM_t initVM;
    p_terminateVM_t terminateVM;
    p_getGPRState_t getGPRState;
    p_allocStack_t allocateVirtualStack;
    p_addMod_t addInstrumentedModuleFromAddr;
    p_addRange_t addInstrumentedRange;
    p_addCodeCB_t addCodeCB;
    p_addCodeAddrCB_t addCodeAddrCB;
    p_addVMEventCB_t addVMEventCB;
    p_run_t run;
    p_call_t call;
    p_getInstAnalysis_t getInstAnalysis;
    p_alignedFree_t alignedFree;
    p_addMemRangeCB_t addMemRangeCB;
    p_delInstr_t deleteInstrumentation;
    p_recordMemAccess_t recordMemoryAccess;
    p_getInstMemAccess_t getInstMemoryAccess;
};

// Delivery fd handed over by the Zygisk companion through adh_agent_set_qbdi_fd(): it is opened from
// the module directory BEFORE the uid/domain switch, because /data/adb is not readable from the app
// domain. -1 means "QBDI is off for this target" - nothing is loaded, nothing is mapped.
static int g_qbdi_source_fd = -1;

void adh_qbdi_set_source_fd(int fd) {
    __atomic_store_n(&g_qbdi_source_fd,fd,__ATOMIC_RELEASE);
}

// Copy the delivered fd into a memfd created HERE (after specialization, so the app-domain linker can
// stat it) and load from /proc/self/fd. The memfd is closed right after dlopen: the mapping is what
// matters, and the source fd stays open so a second trace does not need a new delivery.
static void *qbdi_dlopen_from_source(char *err, size_t errsz) {
    if (errsz) err[0] = 0;
    int source_fd=__atomic_load_n(&g_qbdi_source_fd,__ATOMIC_ACQUIRE);
    if (source_fd < 0) return NULL;
    int mfd = (int)syscall(__NR_memfd_create, "jit-cache", 1 /* MFD_CLOEXEC */);
    if (mfd < 0) {
        snprintf(err, errsz, "memfd_create failed: %s", strerror(errno));
        return NULL;
    }
    char buf[65536];
    off_t source_offset=0;
    for (;;) {
        ssize_t n = pread(source_fd, buf, sizeof(buf),source_offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            snprintf(err, errsz, "read(qbdi fd) failed: %s", strerror(errno));
            close(mfd);
            return NULL;
        }
        if (n == 0) break;
        source_offset+=n;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(mfd, buf + off, (size_t)(n - off));
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                snprintf(err, errsz, "write(qbdi memfd) failed: %s", strerror(errno));
                close(mfd);
                return NULL;
            }
            off += w;
        }
    }
    if (lseek(mfd, 0, SEEK_SET) != 0) {
        snprintf(err, errsz, "lseek(qbdi memfd) failed: %s", strerror(errno));
        close(mfd);
        return NULL;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", mfd);
    void *handle = dlopen(path, RTLD_NOW);
    if (!handle) snprintf(err, errsz, "dlopen(qbdi memfd) failed: %s", dlerror());
    close(mfd);
    return handle;
}

static int api_load(struct QbdiApi *api, const char *libname, char *err, size_t errsz) {
    memset(api, 0, sizeof(*api));
    api->handle = dlopen(libname, RTLD_NOW);
    if (!api->handle) {
        // Second route: the injector delivered a source fd. This is how a REAL target gets QBDI -
        // the app domain cannot read /data/adb, so an inherited fd is the only way in, and copying
        // it here (after specialization) is what makes the memfd loadable by the app linker.
        api->handle = qbdi_dlopen_from_source(err, errsz);
        if (!api->handle) {
            size_t used = strlen(err);
            snprintf(err + used, errsz > used ? errsz - used : 0,
                     "%s not available (dlopen); enable Zygisk QBDI delivery (/data/adb/adh/qbdi.enabled via tools/qbdi_toggle.sh on) and cold-restart target, or stage an app-readable copy via trace_session(action=\"prepare\")", libname);
            return 0;
        }
    }
    api->initVM = (p_initVM_t)dlsym(api->handle, "qbdi_initVM");
    api->terminateVM = (p_terminateVM_t)dlsym(api->handle, "qbdi_terminateVM");
    api->getGPRState = (p_getGPRState_t)dlsym(api->handle, "qbdi_getGPRState");
    api->allocateVirtualStack = (p_allocStack_t)dlsym(api->handle, "qbdi_allocateVirtualStack");
    api->addInstrumentedModuleFromAddr = (p_addMod_t)dlsym(api->handle, "qbdi_addInstrumentedModuleFromAddr");
    api->addInstrumentedRange = (p_addRange_t)dlsym(api->handle, "qbdi_addInstrumentedRange");
    api->addCodeCB = (p_addCodeCB_t)dlsym(api->handle, "qbdi_addCodeCB");
    api->addCodeAddrCB = (p_addCodeAddrCB_t)dlsym(api->handle, "qbdi_addCodeAddrCB");
    api->addVMEventCB = (p_addVMEventCB_t)dlsym(api->handle, "qbdi_addVMEventCB");
    api->run = (p_run_t)dlsym(api->handle, "qbdi_run");
    api->call = (p_call_t)dlsym(api->handle, "qbdi_call");
    api->getInstAnalysis = (p_getInstAnalysis_t)dlsym(api->handle, "qbdi_getInstAnalysis");
    api->alignedFree = (p_alignedFree_t)dlsym(api->handle, "qbdi_alignedFree");
    // Optional: a watch needs these, plain tracing does not. A build without them keeps tracing and
    // refuses the watch loudly instead of pretending to watch.
    api->addMemRangeCB = (p_addMemRangeCB_t)dlsym(api->handle, "qbdi_addMemRangeCB");
    api->deleteInstrumentation = (p_delInstr_t)dlsym(api->handle, "qbdi_deleteInstrumentation");
    api->recordMemoryAccess = (p_recordMemAccess_t)dlsym(api->handle, "qbdi_recordMemoryAccess");
    api->getInstMemoryAccess = (p_getInstMemAccess_t)dlsym(api->handle, "qbdi_getInstMemoryAccess");
    if (!api->initVM || !api->terminateVM || !api->getGPRState || !api->allocateVirtualStack ||
        !api->addInstrumentedModuleFromAddr || !api->addInstrumentedRange || !api->addCodeCB ||
        !api->run || !api->call || !api->getInstAnalysis || !api->alignedFree) {
        snprintf(err, errsz, "qbdi symbols missing");
        (void)dlclose(api->handle);
        api->handle = NULL;
        return 0;
    }
    return 1;
}

// --- executable-range snapshot -------------------------------------------------------------------
//
// A traced function can hand control to an address that is not code. Measured on a flattened,
// obfuscated module (com.jingdong.app.mall / libjdg.so): the run ended at pc=0x2a and the PROCESS
// died with SIGBUS BUS_ADRALN - QBDI executes whatever address it is handed, faithfully. Nothing in
// the trace machinery noticed, so the first symptom was a tombstone.
//
// The guard is ours to implement: the process's executable mappings are snapshotted once, and every
// instrumented instruction's address is checked against them before it runs. An address outside them
// stops the VM and is reported (stopReason:"ran-away" + stopPc), which turns "trace killed the
// target" into "trace refused; here is where it tried to jump". The second bound is a hard
// instruction budget: the collection cap alone never stopped EXECUTION, so a long function ran to
// the end and the host timed out with nothing to show.
//
// The snapshot is now IMMUTABLE once published (a single pointer swap) because in-hook runs read it
// concurrently on target threads: the old free-and-rebuild in place would have pulled the array out
// from under a run on another thread. A rebuild happens only when the requested address is not
// covered (a module loaded after the snapshot). A publication reference plus one
// reference per run retires old maps after their last reader, including error exits.
struct ExecRange { unsigned long long lo, hi; };
struct ExecMap { unsigned refs; int n; struct ExecRange r[1]; };

static struct ExecMap *g_exec_map = NULL;      // published with release/acquire
static pthread_mutex_t g_exec_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_exec_error = 0;                   // 1 = /proc/self/maps could not be read

static struct ExecMap *build_exec_map(void) {
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return NULL;
    int cap = 256, n = 0;
    struct ExecMap *map = (struct ExecMap *)malloc(sizeof(struct ExecMap) + (size_t)(cap - 1) * sizeof(struct ExecRange));
    if (!map) { (void)fclose(m); return NULL; }
    char line[512];
    while (fgets(line, sizeof(line), m)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) != 3) continue;
        if (hi <= lo || perms[2] != 'x') continue;
        if (n == cap) {
            int ncap = cap * 2;
            struct ExecMap *p = (struct ExecMap *)realloc(map, sizeof(struct ExecMap) + (size_t)(ncap - 1) * sizeof(struct ExecRange));
            if (!p) break;
            map = p;
            cap = ncap;
        }
        map->r[n].lo = lo;
        map->r[n].hi = hi;
        n++;
    }
    (void)fclose(m);
    map->n = n;   // /proc/self/maps is ascending by address, so this array is already sorted
    map->refs=1;  // publication owns one reference
    return map;
}

static int exec_contains(const struct ExecMap *map, unsigned long long pc) {
    if (!map) return 0;
    int lo = 0, hi = map->n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (pc < map->r[mid].lo) hi = mid - 1;
        else if (pc >= map->r[mid].hi) lo = mid + 1;
        else return 1;
    }
    return 0;
}

static struct ExecMap *exec_map_current(void) {
    return __atomic_load_n(&g_exec_map, __ATOMIC_ACQUIRE);
}
static void exec_map_put(struct ExecMap *map) {
    if(map && __atomic_sub_fetch(&map->refs,1,__ATOMIC_ACQ_REL)==0) free(map);
}
static void exec_map_release(struct ExecMap **map) {exec_map_put(*map);}

// The snapshot covering `pc`, rebuilt only when it does not cover it.
static struct ExecMap *exec_map_for(unsigned long long pc) {
    pthread_mutex_lock(&g_exec_lock);
    struct ExecMap *map = exec_map_current();
    if (!map || map->n == 0 || !exec_contains(map, pc)) {
        struct ExecMap *built = build_exec_map();
        if (built && built->n > 0) {
            __atomic_store_n(&g_exec_map, built, __ATOMIC_RELEASE);
            exec_map_put(map); // retired: reclaimed only after its last run finishes
            map = built;
        } else if (built) {
            free(built);
            __atomic_store_n(&g_exec_error,1,__ATOMIC_RELEASE);
        } else {
            __atomic_store_n(&g_exec_error,1,__ATOMIC_RELEASE);
        }
    }
    if(map) __atomic_add_fetch(&map->refs,1,__ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_exec_lock);
    return map;
}

// --- run engine ----------------------------------------------------------------------------------

#define QTRACE_MAX 8192
// Standalone collection buffer. Kept for the command-thread path only: an in-hook run fills a small
// summary instead, because 512 KB of static array is not something to hand to every target thread.
static struct QInsn g_qtrace[QTRACE_MAX];
// Allocated only by an explicit paged command (<=4 MiB), never on a target hook thread.
// No instruction analysis/index lives here: the Host drains and persists the record.
#define g_paged adh_trace_paged_records
#define g_paged_count adh_trace_paged_count
#define g_paged_id adh_trace_paged_id

// Hard bound for the standalone path. The collector cap alone never stopped execution.
#define ADH_QTRACE_BUDGET 200000
// Wall-clock bound. The instruction budget bounds the WORK, not the TIME: a synchronous interpreter
// under QBDI was measured holding the command channel for the full 60 s client timeout with the budget
// never reached, which the caller can only read as "timed out" - it cannot tell "still running" from
// "hung". A time bound turns that into a reported verdict instead of a mystery.
#define ADH_QTRACE_TIME_MS 4000

static unsigned long long monotonic_ms(void) {
    struct timespec ts;
    if (adh_raw_clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000ull + (unsigned long long)(ts.tv_nsec / 1000000);
}

// Strip ARM64 Pointer Authentication Code (PAC) bits from return addresses via HINT #7 (XPACLRI):
// guaranteed architectural NOP on pre-ARMv8.3 CPUs and strips active PAC bits on ARMv8.3+ / Android 15.
static inline uint64_t strip_pac_addr(uint64_t addr) {
#if defined(__aarch64__)
    if (!addr) return 0;
    uint64_t out;
    __asm__ volatile(
        "mov x30, %1\n"
        "hint #7\n"
        "mov %0, x30\n"
        : "=&r"(out)
        : "r"(addr)
        : "x30"
    );
    return out;
#else
    return addr;
#endif
}

// Real pthread stack slice parameters: on Android ARM64 ART, running guest code on a heap
// allocateVirtualStack places guest SP below art::Thread::tlsPtr_.stack_end, causing any
// JNI->Java callback to throw StackOverflowError (and abort ART in AssertNoPendingException).
// Carving a bounded slice via alloca() in the outer wrapper + a noinline inner runner keeps
// stack_end < Host QBDI < real_guest_area < guest_sp < cur_sp < hook stub / ART ManagedStack.
#define ADH_QTRACE_REAL_HOST_RESERVE (320u * 1024u)
#define ADH_QTRACE_REAL_GUEST_MIN    (256u * 1024u)
#define ADH_QTRACE_REAL_GUEST_MAX    (512u * 1024u)
#define ADH_QTRACE_REAL_COPY_CAP     (64u * 1024u)
#define ADH_QTRACE_STACK_REDZONE     4096u

static inline uint64_t seed_live_x18(uint64_t fallback_x18) {
    (void)fallback_x18;
#if defined(__aarch64__)
    uint64_t live_x18 = 0;
    __asm__ volatile("mov %0, x18" : "=r"(live_x18));
    if (live_x18 >= 0x10000ULL && (live_x18 & 7ULL) == 0ULL) {
        // Reserve a 256B cushion above live_x18 when >= 2 KiB of mapped SCS headroom remains
        // so Host QBDI/libc SCS pushes never collide with guest SCS entries, while keeping guest
        // SCS strictly above our outer hook/dispatch frames.
        unsigned long long scs_end = 0;
        if (adh_mem_region_end(live_x18, &scs_end) && scs_end > live_x18 && (scs_end - live_x18) >= 2048ULL) {
            return live_x18 + 256ULL;
        }
    }
    return live_x18;
#else
    return fallback_x18;
#endif
}

static size_t compute_real_guest_stack_size(uintptr_t cur_sp) {
    pthread_attr_t attr;
    if (pthread_getattr_np(pthread_self(), &attr) != 0) return 0;
    void *stack_base = NULL;
    size_t stack_size = 0;
    int ok = (pthread_attr_getstack(&attr, &stack_base, &stack_size) == 0);
    pthread_attr_destroy(&attr);
    if (!ok || !stack_base || stack_size < (ADH_QTRACE_REAL_HOST_RESERVE + ADH_QTRACE_REAL_GUEST_MIN)) {
        return 0;
    }
    uintptr_t stack_lo = (uintptr_t)stack_base;
    uintptr_t stack_hi = stack_lo + stack_size;
    if (stack_hi <= stack_lo || cur_sp <= stack_lo || cur_sp >= stack_hi) return 0;
    size_t free_below = (size_t)(cur_sp - stack_lo);
    if (free_below < ADH_QTRACE_REAL_HOST_RESERVE + ADH_QTRACE_REAL_GUEST_MIN) return 0;
    size_t avail = free_below - ADH_QTRACE_REAL_HOST_RESERVE;
    if (avail > ADH_QTRACE_REAL_GUEST_MAX) avail = ADH_QTRACE_REAL_GUEST_MAX;
    avail &= ~(size_t)15u;
    return avail >= ADH_QTRACE_REAL_GUEST_MIN ? avail : 0;
}

// How many distinct mnemonics the histogram tracks before it starts counting "clipped". 32 slots for
// at most 16 reported names: the ones that do not make the top 16 still have to be counted, otherwise
// a clipped histogram would silently attribute the remainder to nobody.
#define QTRACE_MNEM_SLOTS 32

// Atomic generation token for the active armed next_hit trace. Clearing it (0) or advancing it
// lets disarm/cancel interrupt QBDI callbacks immediately without touching a wedged worker's memory.
static unsigned long long g_armed_live_gen = 0;

struct RunCtx {
    const struct QbdiApi *api;
    struct ExecMap *map;
    int budget;
    unsigned long long deadline_ms;      // 0 = no wall-clock bound
    unsigned long long stop_pc;          // PAC-stripped "the function returned here" (0 = none)
    unsigned long long raw_stop_pc;      // raw caller x30 before PAC strip (0 = none)
    uintptr_t guest_stack_lo;            // lowest valid byte of guest stack slice (0 = unchecked)
    unsigned long long cancel_gen;       // non-zero for armed next_hit runs: stop if g_armed_live_gen != cancel_gen
    unsigned long long seen;
    unsigned long long last_pc;
    unsigned long long runaway_pc;
    unsigned long long left_pc;
    int budget_hit, time_hit, runaway, returned, left_range, cancelled, capped, cap_hit, text_clipped;
    // Standalone sink.
    int trace_mode;
    struct QInsn *insns;
    struct QRegs *regs_out;
    uint64_t *compact_out;
    struct QEdge *edges_out;
    struct QHeatmapEntry *heatmap_out;
    unsigned long long prev_pc;
    unsigned long long prev_bb_end;
    unsigned long long bb_hits;
    int have_prev_pc;
    int max_insns;
    int n_insns;
    int record_mem;
    int record_regs;
    int last_rec_idx;
    unsigned long long skip_insns;
    unsigned long long skipped;
    unsigned long long filtered;
    unsigned long long only_pcs[ADH_QTRACE_MAX_ONLY_PCS];
    int only_pc_count;
    struct { unsigned long long lo, hi; } pc_ranges[ADH_QTRACE_MAX_PC_RANGES];
    int pc_range_count;
    // In-hook sink.
    qbdi_summary_t *sum;
    // Optional write watch for this run only.
    qbdi_watch_t *watch;
    uint64_t stack_source_lo, stack_shadow_lo, stack_span;
    struct { char name[ADH_QTRACE_MNEM_MAX]; int count; } mnem[QTRACE_MNEM_SLOTS];
    int nmnem;
};

// Copy instruction text into a bounded, JSON-safe field: quotes, backslashes and every non-printable
// byte become spaces, so a disassembly that contains a string literal cannot break the record.
static void sanitize_text(char *dst, size_t cap, const char *src) {
    size_t o = 0;
    if (!dst || cap == 0) return;
    if (src) {
        for (; src[o] && o + 1 < cap; o++) {
            unsigned char ch = (unsigned char)src[o];
            dst[o] = (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\') ? ' ' : (char)ch;
        }
    }
    dst[o] = 0;
}

static void mnemonic_count(struct RunCtx *c, const char *mnemonic) {
    if (!c->sum) return;
    const char *name = mnemonic ? mnemonic : "?";
    for (int i = 0; i < c->nmnem; i++) {
        if (strncmp(c->mnem[i].name, name, sizeof(c->mnem[i].name) - 1) == 0) {
            c->mnem[i].count++;
            return;
        }
    }
    if (c->nmnem < QTRACE_MNEM_SLOTS) {
        sanitize_text(c->mnem[c->nmnem].name, sizeof(c->mnem[c->nmnem].name), name);
        c->mnem[c->nmnem].count = 1;
        c->nmnem++;
    } else {
        c->sum->capped = 1;
    }
}

static void heatmap_record_edge(struct RunCtx *c, uint64_t from_pc, uint64_t to_pc, uint64_t seq) {
    if (!c || !c->heatmap_out) return;
    uint64_t h = (from_pc * 0x9E3779B97F4A7C15ULL) ^ ((to_pc * 0xBF58476D1CE4E5B9ULL) >> 7);
    h ^= (h >> 30);
    const uint32_t mask = (uint32_t)(ADH_QTRACE_HEATMAP_SLOTS - 1u);
    uint32_t base = (uint32_t)(h & mask);
    for (uint32_t probe = 0; probe < 64u; probe++) {
        struct QHeatmapEntry *slot = &c->heatmap_out[(base + probe) & mask];
        if (slot->hits == 0) {
            slot->from_pc = from_pc;
            slot->to_pc = to_pc;
            slot->hits = 1;
            slot->first_seq = seq;
            slot->last_seq = seq;
            c->n_insns++;
            return;
        }
        if (slot->from_pc == from_pc && slot->to_pc == to_pc) {
            slot->hits++;
            slot->last_seq = seq;
            return;
        }
    }
    c->capped = 1;
}

static int heatmap_cmp_desc(const void *a, const void *b) {
    const struct QHeatmapEntry *ha = (const struct QHeatmapEntry *)a;
    const struct QHeatmapEntry *hb = (const struct QHeatmapEntry *)b;
    if (ha->hits != hb->hits) return (ha->hits < hb->hits) ? 1 : -1;
    if (ha->first_seq != hb->first_seq) return (ha->first_seq > hb->first_seq) ? 1 : -1;
    return 0;
}

static int heatmap_compact_and_sort(struct QHeatmapEntry *tbl, int capacity) {
    if (!tbl || capacity <= 0) return 0;
    int out = 0;
    for (int i = 0; i < ADH_QTRACE_HEATMAP_SLOTS; i++) {
        if (tbl[i].hits > 0) {
            if (out != i) tbl[out] = tbl[i];
            out++;
        }
    }
    if (out > 1) {
        qsort(tbl, (size_t)out, sizeof(struct QHeatmapEntry), heatmap_cmp_desc);
    }
    return out < capacity ? out : capacity;
}

// Fast-path BASIC_BLOCK_ENTRY callback for mode=edge and mode=heatmap (fires ONCE per basic block
// instead of once per instruction, delivering 5x-15x lower instrumentation overhead on ARM64 loops).
static VMAction qbdi_bb_edge_or_heatmap_cb(VMInstanceRef vm, const VMState *vmState,
                                           GPRState *gpr, FPRState *fpr, void *data) {
    (void)vm; (void)fpr;
    struct RunCtx *c = (struct RunCtx *)data;
    if (!c || !vmState) return QBDI_STOP;
    if (c->cancel_gen && __atomic_load_n(&g_armed_live_gen, __ATOMIC_ACQUIRE) != c->cancel_gen) {
        c->cancelled = 1;
        return QBDI_STOP;
    }
    if (c->seen >= (unsigned long long)c->budget) {
        c->budget_hit = 1;
        return QBDI_STOP;
    }
    c->bb_hits++;
    if (c->deadline_ms && (c->bb_hits & 31ULL) == 0ULL && monotonic_ms() >= c->deadline_ms) {
        c->time_hit = 1;
        return QBDI_STOP;
    }
    unsigned long long bb_start = (unsigned long long)vmState->basicBlockStart;
    unsigned long long bb_end = (unsigned long long)vmState->basicBlockEnd;
    if (c->guest_stack_lo && gpr && (uintptr_t)gpr->sp < c->guest_stack_lo + ADH_QTRACE_STACK_REDZONE) {
        c->runaway = 1;
        c->runaway_pc = bb_start ? (unsigned long long)strip_pac_addr(bb_start) : c->last_pc;
        return QBDI_STOP;
    }
    if (bb_start) {
        unsigned long long bb_clean = (unsigned long long)strip_pac_addr(bb_start);
        if (c->stop_pc && (bb_clean == c->stop_pc || (c->raw_stop_pc && bb_start == c->raw_stop_pc))) {
            c->returned = 1;
            return QBDI_STOP;
        }
        if (c->map && c->map->n > 0 && !exec_contains(c->map, bb_clean)) {
            c->runaway = 1;
            c->runaway_pc = bb_clean;
            return QBDI_STOP;
        }
        c->last_pc = bb_clean;
    }
    unsigned long long cur_seq = c->seen;
    unsigned long long bb_insns = (bb_end > bb_start) ? ((bb_end - bb_start) / 4ULL) : 1ULL;
    if (bb_insns == 0ULL) bb_insns = 1ULL;
    c->seen += bb_insns;
    const int had_prev = c->have_prev_pc;
    const unsigned long long prev_end = c->prev_bb_end;
    const unsigned long long prev_pc_saved = c->prev_pc;
    c->prev_bb_end = bb_end;
    c->prev_pc = (bb_end >= 4ULL) ? (bb_end - 4ULL) : bb_start;
    c->have_prev_pc = 1;
    if (cur_seq < c->skip_insns) {
        c->skipped = cur_seq + bb_insns;
        return QBDI_CONTINUE;
    }
    if (had_prev && bb_start != prev_end) {
        uint64_t from_pc = (uint64_t)(prev_end >= 4ULL ? (prev_end - 4ULL) : prev_pc_saved);
        if (c->heatmap_out) {
            heatmap_record_edge(c, from_pc, (uint64_t)bb_start, (uint64_t)cur_seq);
        } else if (c->edges_out) {
            if (c->n_insns >= c->max_insns) {
                c->capped = 1;
                c->cap_hit = 1;
                return QBDI_STOP;
            }
            struct QEdge *e = &c->edges_out[c->n_insns++];
            e->seq = (uint64_t)cur_seq;
            e->from_pc = from_pc;
            e->to_pc = (uint64_t)bb_start;
        }
    }
    return QBDI_CONTINUE;
}

// Fast-path BASIC_BLOCK_ENTRY guard paired with qbdi_addCodeAddrCB for only_pcs filtering:
// enforces budget/deadline/stop_pc/runaway once per basic block without per-insn callback overhead.
static VMAction qbdi_bb_guard_cb(VMInstanceRef vm, const VMState *vmState,
                                 GPRState *gpr, FPRState *fpr, void *data) {
    (void)vm; (void)fpr;
    struct RunCtx *c = (struct RunCtx *)data;
    if (!c || !vmState) return QBDI_STOP;
    if (c->cancel_gen && __atomic_load_n(&g_armed_live_gen, __ATOMIC_ACQUIRE) != c->cancel_gen) {
        c->cancelled = 1;
        return QBDI_STOP;
    }
    if (c->seen >= (unsigned long long)c->budget) {
        c->budget_hit = 1;
        return QBDI_STOP;
    }
    c->bb_hits++;
    if (c->deadline_ms && (c->bb_hits & 31ULL) == 0ULL && monotonic_ms() >= c->deadline_ms) {
        c->time_hit = 1;
        return QBDI_STOP;
    }
    unsigned long long bb_start = (unsigned long long)vmState->basicBlockStart;
    unsigned long long bb_end = (unsigned long long)vmState->basicBlockEnd;
    if (c->guest_stack_lo && gpr && (uintptr_t)gpr->sp < c->guest_stack_lo + ADH_QTRACE_STACK_REDZONE) {
        c->runaway = 1;
        c->runaway_pc = bb_start ? (unsigned long long)strip_pac_addr(bb_start) : c->last_pc;
        return QBDI_STOP;
    }
    if (bb_start) {
        unsigned long long bb_clean = (unsigned long long)strip_pac_addr(bb_start);
        if (c->stop_pc && (bb_clean == c->stop_pc || (c->raw_stop_pc && bb_start == c->raw_stop_pc))) {
            c->returned = 1;
            return QBDI_STOP;
        }
        if (c->map && c->map->n > 0 && !exec_contains(c->map, bb_clean)) {
            c->runaway = 1;
            c->runaway_pc = bb_clean;
            return QBDI_STOP;
        }
        c->last_pc = bb_clean;
    }
    unsigned long long bb_insns = (bb_end > bb_start) ? ((bb_end - bb_start) / 4ULL) : 1ULL;
    if (bb_insns == 0ULL) bb_insns = 1ULL;
    c->seen += bb_insns;
    c->prev_bb_end = bb_end;
    c->prev_pc = (bb_end >= 4ULL) ? (bb_end - 4ULL) : bb_start;
    c->have_prev_pc = 1;
    return QBDI_CONTINUE;
}

// Fast-path exact-PC callback registered ONLY on only_pcs[] via qbdi_addCodeAddrCB.
static VMAction qbdi_only_pc_cb(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)fpr;
    struct RunCtx *c = (struct RunCtx *)data;
    if (!c) return QBDI_STOP;
    if (c->cancel_gen && __atomic_load_n(&g_armed_live_gen, __ATOMIC_ACQUIRE) != c->cancel_gen) {
        c->cancelled = 1;
        return QBDI_STOP;
    }
    unsigned long long pc = gpr ? (unsigned long long)gpr->pc : 0ULL;
    if (c->seen < c->skip_insns) {
        c->skipped++;
        return QBDI_CONTINUE;
    }
    if (c->compact_out) {
        if (c->n_insns >= c->max_insns) { c->capped = 1; c->cap_hit = 1; return QBDI_STOP; }
        c->compact_out[c->n_insns++] = (uint64_t)pc;
        return QBDI_CONTINUE;
    }
    if (c->heatmap_out) {
        heatmap_record_edge(c, (uint64_t)pc, (uint64_t)pc, (uint64_t)c->seen);
        return QBDI_CONTINUE;
    }
    if (c->edges_out) {
        if (c->n_insns >= c->max_insns) { c->capped = 1; c->cap_hit = 1; return QBDI_STOP; }
        struct QEdge *e = &c->edges_out[c->n_insns++];
        e->seq = (uint64_t)c->seen;
        e->from_pc = (uint64_t)pc;
        e->to_pc = (uint64_t)pc;
        return QBDI_CONTINUE;
    }
    if (c->insns) {
        if (c->n_insns >= c->max_insns) { c->capped = 1; c->cap_hit = 1; return QBDI_STOP; }
        const InstAnalysis *a = (c->api && c->api->getInstAnalysis)
            ? c->api->getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION | QBDI_ANALYSIS_DISASSEMBLY)
            : NULL;
        if (a && !pc) pc = (unsigned long long)a->address;
        int idx = c->n_insns++;
        struct QInsn *r = &c->insns[idx];
        r->addr = pc;
        r->mem_n = 0;
        r->has_regs = 0;
        const char *s = a && a->disassembly ? a->disassembly : (a && a->mnemonic ? a->mnemonic : "");
        if (!pc || !s[0] || strlen(s) >= sizeof(r->text)) c->text_clipped++;
        sanitize_text(r->text, sizeof(r->text), s);
        if (c->record_regs && c->regs_out && gpr) {
            struct QRegs *rg = &c->regs_out[idx];
            memcpy(rg->x, &gpr->x0, sizeof(rg->x));
            rg->sp = (uint64_t)gpr->sp;
            rg->nzcv = (uint64_t)gpr->nzcv;
            r->has_regs = 1;
        }
    }
    return QBDI_CONTINUE;
}

// One instrumented instruction. Every guard lives here so both paths get the same three bounds.
static VMAction run_step(struct RunCtx *c, VMInstanceRef vm, GPRState *gpr) {
    if (!c) return QBDI_STOP;
    c->last_rec_idx = -1;
    if (c->cancel_gen && __atomic_load_n(&g_armed_live_gen, __ATOMIC_ACQUIRE) != c->cancel_gen) {
        c->cancelled = 1;
        return QBDI_STOP;
    }
    // Instruction budget. `seen` counts instructions actually EXECUTED, so a stop at the budget
    // reports exactly the budget instead of "budget + 1".
    if (c->seen >= (unsigned long long)c->budget) {
        c->budget_hit = 1;
        return QBDI_STOP;
    }
    // Wall clock, checked every 256 instructions: clock_gettime per instruction would dominate the
    // trace itself. A run shorter than that cannot be slow enough to matter.
    if (c->deadline_ms && (c->seen & 0xff) == 0 && monotonic_ms() >= c->deadline_ms) {
        c->time_hit = 1;
        return QBDI_STOP;
    }
    const InstAnalysis *a = NULL;
    unsigned long long pc = gpr ? (unsigned long long)gpr->pc : 0ULL;
    if (!pc && c->api && c->api->getInstAnalysis) {
        a = c->api->getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION | QBDI_ANALYSIS_DISASSEMBLY);
        if (a) pc = (unsigned long long)a->address;
    }
    if (c->guest_stack_lo && gpr && (uintptr_t)gpr->sp < c->guest_stack_lo + ADH_QTRACE_STACK_REDZONE) {
        c->runaway = 1;
        c->runaway_pc = pc ? (unsigned long long)strip_pac_addr(pc) : c->last_pc;
        return QBDI_STOP;
    }
    if (pc) {
        unsigned long long pc_clean = (unsigned long long)strip_pac_addr(pc);
        // The function returned: stop BEFORE executing the caller's next instruction. QBDI itself may
        // also stop at the return, but relying on that alone made "did it complete" a guess.
        if (c->stop_pc && (pc_clean == c->stop_pc || (c->raw_stop_pc && pc == c->raw_stop_pc))) {
            c->returned = 1;
            return QBDI_STOP;
        }
        // The guard is skipped only when the snapshot could not be read at all (the standalone path
        // still runs then, and the reply reports execRanges:0 so the missing guard is visible).
        if (c->map && c->map->n > 0 && !exec_contains(c->map, pc_clean)) {
            c->runaway = 1;
            c->runaway_pc = pc_clean;
            return QBDI_STOP;
        }
        c->last_pc = pc_clean;
    }
    c->seen++;
    const int has_sink = (c->insns != NULL || c->compact_out != NULL || c->edges_out != NULL || c->heatmap_out != NULL);
    if (has_sink && !c->sum) {
        const unsigned long long prev_exec_pc = c->prev_pc;
        const int had_prev_exec_pc = c->have_prev_pc;
        // Always advance prev_pc on every executed instruction BEFORE filtering/skipping so
        // pcRanges / skipInsns never fabricate phantom edges from a stale in-range PC!
        c->prev_pc = pc;
        c->have_prev_pc = 1;

        // Fast VMP checkpoint / PC-range filter BEFORE requesting disassembly.
        if (c->only_pc_count > 0) {
            int hit = 0;
            for (int i = 0; i < c->only_pc_count; i++) {
                if (c->only_pcs[i] == pc) { hit = 1; break; }
            }
            if (!hit) { c->filtered++; return QBDI_CONTINUE; }
        }
        if (c->pc_range_count > 0) {
            int in_range = 0;
            for (int i = 0; i < c->pc_range_count; i++) {
                if (pc >= c->pc_ranges[i].lo && pc < c->pc_ranges[i].hi) { in_range = 1; break; }
            }
            if (!in_range) { c->filtered++; return QBDI_CONTINUE; }
        }
        if (c->skipped < c->skip_insns) {
            c->skipped++;
            return QBDI_CONTINUE;
        }
        // Ultra-fast zero-disassembly modes for multi-million-step commercial VMP functions:
        // skip LLVM MCInst disassembly completely inside the hot loop (10x-30x faster, 8-24B/record).
        if (c->compact_out) {
            if (c->n_insns >= c->max_insns) {
                c->capped = 1;
                c->cap_hit = 1;
                return QBDI_STOP;
            }
            c->compact_out[c->n_insns++] = (uint64_t)pc;
            return QBDI_CONTINUE;
        }
        if (c->heatmap_out) {
            if (had_prev_exec_pc && pc != prev_exec_pc + 4ULL) {
                heatmap_record_edge(c, (uint64_t)prev_exec_pc, (uint64_t)pc, (uint64_t)(c->seen - 1ULL));
            }
            return QBDI_CONTINUE;
        }
        if (c->edges_out) {
            // Emit real non-sequential control-flow transitions only (never a synthetic 0x0 -> entry edge).
            if (had_prev_exec_pc && pc != prev_exec_pc + 4ULL) {
                if (c->n_insns >= c->max_insns) {
                    c->capped = 1;
                    c->cap_hit = 1;
                    return QBDI_STOP;
                }
                struct QEdge *e = &c->edges_out[c->n_insns++];
                e->seq = (uint64_t)(c->seen - 1ULL);
                e->from_pc = (uint64_t)prev_exec_pc;
                e->to_pc = (uint64_t)pc;
            }
            return QBDI_CONTINUE;
        }
        // ADH-08: stop immediately once mode=full buffer is full BEFORE calling LLVM disassembly!
        if (c->insns && c->n_insns >= c->max_insns) {
            c->capped = 1;
            c->cap_hit = 1;
            return QBDI_STOP;
        }
    }
    if (!a && c->api && c->api->getInstAnalysis) {
        a = c->api->getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION | QBDI_ANALYSIS_DISASSEMBLY);
        if (a && !pc) pc = (unsigned long long)a->address;
    }
    if (c->sum) {
        // QBDI's disassembly text starts with a space ("  ldr x0, [x1, #8]"), so every consumer here
        // trims before using it: taking the first token of the raw string yields an EMPTY mnemonic,
        // which showed up as a correctly-sized trace with an empty histogram.
        const char *text = a ? ((a->disassembly && a->disassembly[0]) ? a->disassembly : a->mnemonic) : NULL;
        while (text && (*text == ' ' || *text == '\t')) text++;
        if (c->sum->first_n < ADH_QTRACE_SUM_FIRST) {
            int i = c->sum->first_n++;
            c->sum->first[i].addr = pc;
            sanitize_text(c->sum->first[i].text, sizeof(c->sum->first[i].text), text);
        } else {
            c->sum->capped = 1;
        }
        // a->mnemonic is the LLVM MC opcode name (LDRWui, ADDWrs), which is not what a person reads
        // in the listing; the first token of the disassembly is. Falls back to the opcode name when
        // the disassembly was not requested/failed.
        char mnem[ADH_QTRACE_MNEM_MAX];
        int k = 0;
        while (text && text[k] && text[k] != ' ' && text[k] != '\t' && k < (int)sizeof(mnem) - 1) {
            mnem[k] = text[k];
            k++;
        }
        mnem[k] = 0;
        if (k > 0) mnemonic_count(c, mnem);
    } else if (c->insns) {
        if (c->n_insns >= c->max_insns) {
            c->capped = 1;
        } else {
            int idx = c->n_insns++;
            struct QInsn *r = &c->insns[idx];
            r->addr = pc;
            r->mem_n = 0;
            r->has_regs = 0;
            const char *s = a && a->disassembly ? a->disassembly : (a && a->mnemonic ? a->mnemonic : "");
            if (!pc || !s[0] || strlen(s) >= sizeof(r->text)) c->text_clipped++;
            sanitize_text(r->text, sizeof(r->text), s);
            if (c->record_regs && c->regs_out && gpr) {
                struct QRegs *rg = &c->regs_out[idx];
                memcpy(rg->x, &gpr->x0, sizeof(rg->x));
                rg->sp = (uint64_t)gpr->sp;
                rg->nzcv = (uint64_t)gpr->nzcv;
                r->has_regs = 1;
            }
            c->last_rec_idx = idx;
        }
    }
    return QBDI_CONTINUE;
}

static VMAction qbdi_post_mem_cb(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)gpr; (void)fpr;
    struct RunCtx *c = (struct RunCtx *)data;
    if (!c || c->last_rec_idx < 0 || !c->insns || !c->api || !c->api->getInstMemoryAccess) return QBDI_CONTINUE;
    if (c->cancel_gen && __atomic_load_n(&g_armed_live_gen, __ATOMIC_ACQUIRE) != c->cancel_gen) {
        c->cancelled = 1;
        return QBDI_STOP;
    }
    int idx = c->last_rec_idx;
    c->last_rec_idx = -1;
    struct QInsn *r = &c->insns[idx];
    size_t n = 0;
    MemoryAccess *ma = c->api->getInstMemoryAccess(vm, &n);
    if (!ma || !n) {
        if (ma) free(ma);
        return QBDI_CONTINUE;
    }
    uint8_t out_n = 0;
    for (size_t i = 0; i < n && out_n < ADH_QINSN_MAX_MEM; i++) {
        if ((unsigned long long)ma[i].instAddress != r->addr) continue;
        uint8_t op = 0;
        if (ma[i].type & QBDI_MEMORY_READ) op |= 1;
        if (ma[i].type & QBDI_MEMORY_WRITE) op |= 2;
        r->mem[out_n].addr = (uint64_t)ma[i].accessAddress;
        r->mem[out_n].val = (uint64_t)ma[i].value;
        r->mem[out_n].val_hi = 0;
        r->mem[out_n].op = op ? op : 1;
        r->mem[out_n].size = ma[i].size > 255 ? 255 : (uint8_t)ma[i].size;
        if (ma[i].size > 8 && ma[i].accessAddress >= 0x10000ULL) {
            uint64_t hi_v = 0;
            if (adh_mem_read_direct(&hi_v, 8, (unsigned long long)ma[i].accessAddress + 8ULL) == 8) {
                r->mem[out_n].val_hi = hi_v;
            }
        }
        out_n++;
    }
    r->mem_n = out_n;
    free(ma);
    return QBDI_CONTINUE;
}

// Guard uninstrumented execution transfers (QBDI_EXEC_TRANSFER_CALL):
// When an in-hook / armed trace starts on a function called from uninstrumented code (e.g. ART's
// JNI trampoline in libart.so/boot.oat/JIT via java_call) or with a PAC-signed caller x30, RET
// lands outside the instrumented range so PREINST callbacks never fire. Passing run_stop to
// api->run() stops QBDI at stop_pc, and this callback acts as a belt-and-suspenders fence BEFORE
// ExecBroker::transferExecution can jump out onto the real CPU on guest_sp (which never returns
// to QBDI and wedges the calling/command thread in inflight=1 permanently).
static VMAction qbdi_exec_transfer_step(struct RunCtx *c, const VMState *vmState, GPRState *gpr) {
    if (!c) return QBDI_STOP;
    if (c->cancel_gen && __atomic_load_n(&g_armed_live_gen, __ATOMIC_ACQUIRE) != c->cancel_gen) {
        c->cancelled = 1;
        return QBDI_STOP;
    }
    uint64_t dst = vmState ? (uint64_t)vmState->basicBlockStart : 0ULL;
    uint64_t gpc = gpr ? (uint64_t)gpr->pc : 0ULL;
    uint64_t dst_clean = strip_pac_addr(dst ? dst : gpc);
    uint64_t gpc_clean = strip_pac_addr(gpc);
    if (c->stop_pc && (dst_clean == c->stop_pc || gpc_clean == c->stop_pc ||
                       (c->raw_stop_pc && (dst == c->raw_stop_pc || gpc == c->raw_stop_pc)))) {
        c->returned = 1;
        return QBDI_STOP;
    }
    // On ARM64, BL/BLR sets LR inside the instrumented range (disjoint from an uninstrumented dst),
    // whereas RET/RETAA/BR x30 to an uninstrumented caller leaves strip_pac(LR) == dst_clean.
    // Refuse to let ExecBroker transfer a RET into uninstrumented caller code (e.g. mid-function
    // hooks whose real return address was popped off the stack).
    if (gpr && dst_clean && strip_pac_addr((uint64_t)gpr->lr) == dst_clean) {
        c->left_range = 1;
        c->left_pc = dst_clean;
        return QBDI_STOP;
    }
    if (dst_clean && dst_clean < 0x10000ULL) {
        c->runaway = 1;
        c->runaway_pc = dst_clean;
        return QBDI_STOP;
    }
    if (c->guest_stack_lo && gpr && (uintptr_t)gpr->sp < c->guest_stack_lo + ADH_QTRACE_STACK_REDZONE) {
        c->runaway = 1;
        c->runaway_pc = dst_clean ? dst_clean : c->last_pc;
        return QBDI_STOP;
    }
    if (c->seen >= (unsigned long long)c->budget) {
        c->budget_hit = 1;
        return QBDI_STOP;
    }
    if (c->deadline_ms && monotonic_ms() >= c->deadline_ms) {
        c->time_hit = 1;
        return QBDI_STOP;
    }
    return QBDI_CONTINUE;
}

static VMAction qbdi_exec_transfer_cb(VMInstanceRef vm, const VMState *vmState,
                                      GPRState *gpr, FPRState *fpr, void *data) {
    (void)vm; (void)fpr;
    return qbdi_exec_transfer_step((struct RunCtx *)data, vmState, gpr);
}

// Two wrappers because QBDI hands the registration's data pointer back: the standalone path stores
// its RunCtx there, the in-hook path stores the thread VM (whose `run` points at the current ctx).
static VMAction qbdi_insn_cb(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)fpr;
    return run_step((struct RunCtx *)data, vm, gpr);
}

struct ThreadVM {
    const struct QbdiApi *api;
    VMInstanceRef vm;
    GPRState *gpr;
    uint8_t *stack;
    struct RunCtx *run;   // current run, NULL when idle
};

static VMAction qbdi_insn_cb_tv(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)fpr;
    struct ThreadVM *tv = (struct ThreadVM *)data;
    return tv ? run_step(tv->run, vm, gpr) : QBDI_STOP;
}

static VMAction qbdi_exec_transfer_cb_tv(VMInstanceRef vm, const VMState *vmState,
                                         GPRState *gpr, FPRState *fpr, void *data) {
    (void)vm; (void)fpr;
    struct ThreadVM *tv = (struct ThreadVM *)data;
    return tv ? qbdi_exec_transfer_step(tv->run, vmState, gpr) : QBDI_STOP;
}

// Re-entrancy: one VM cannot run twice, and a traced function may itself call a hooked function.
// Thread-local, not a lock - the recorder must never serialise two target threads.
static __thread int t_qbdi_depth = 0;

// Virtual stack for an in-hook run. The traced function must NOT execute on the target thread's real
// stack: our own C frame (and the hook stub's saved registers) live below the current sp, so a
// function writing its prologue at the hit-time sp would overwrite them. 256 KB is far more than a
// formatter/hasher needs, and it is virtual memory until touched.
#define ADH_QTRACE_VSTACK 0x40000u

// --- per-thread VM (in-hook path) ----------------------------------------------------------------
//
// The VM has to survive between hits (building one per hit would cost more than the trace), and it
// must be per THREAD: a global VM plus a global lock would put every hitting thread behind one mutex
// inside the target's own call path.
static pthread_key_t g_tv_key;
static pthread_once_t g_tv_key_once = PTHREAD_ONCE_INIT;
static int g_tv_key_ok = 0;
static pthread_mutex_t g_shared_tv_lock = PTHREAD_MUTEX_INITIALIZER;
static struct QbdiApi g_shared_tv_api;
static int g_shared_tv_api_ready = 0;
static int g_tv_active_count = 0;

// Load libQBDI.so ONCE for all per-thread VMs instead of copying a fresh 6.5 MB memfd per worker thread.
// The shared handle stays resident for process lifetime so terminating one worker thread never unmaps
// code still executed by sibling ThreadVMs.
static const struct QbdiApi *shared_tv_api(char *err, size_t errsz) {
    pthread_mutex_lock(&g_shared_tv_lock);
    if (!g_shared_tv_api_ready) {
        if (!api_load(&g_shared_tv_api, "libQBDI.so", err, errsz)) {
            memset(&g_shared_tv_api, 0, sizeof(g_shared_tv_api));
            pthread_mutex_unlock(&g_shared_tv_lock);
            return NULL;
        }
        g_shared_tv_api_ready = 1;
    }
    pthread_mutex_unlock(&g_shared_tv_lock);
    return &g_shared_tv_api;
}

static int reserve_tv_slot(void) {
    int cur = __atomic_load_n(&g_tv_active_count, __ATOMIC_RELAXED);
    while (cur < ADH_QTRACE_MAX_THREAD_VMS) {
        if (__atomic_compare_exchange_n(&g_tv_active_count, &cur, cur + 1, 1,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return 1;
        }
    }
    return 0;
}

static void release_tv_slot(void) {
    __atomic_sub_fetch(&g_tv_active_count, 1, __ATOMIC_RELEASE);
}

static void tv_destroy(void *p) {
    struct ThreadVM *tv = (struct ThreadVM *)p;
    if (!tv) return;
    if (tv->stack && tv->api && tv->api->alignedFree) tv->api->alignedFree(tv->stack);
    if (tv->vm && tv->api && tv->api->terminateVM) tv->api->terminateVM(tv->vm);
    free(tv);
    release_tv_slot();
}

static void tv_key_init(void) {
    g_tv_key_ok = pthread_key_create(&g_tv_key, tv_destroy) == 0;
}

static struct ThreadVM *thread_vm(char *err, size_t errsz) {
    pthread_once(&g_tv_key_once, tv_key_init);
    if (!g_tv_key_ok) {
        snprintf(err, errsz, "pthread_key_create failed for the per-thread QBDI VM");
        return NULL;
    }
    struct ThreadVM *tv = (struct ThreadVM *)pthread_getspecific(g_tv_key);
    if (tv) return tv;

    const struct QbdiApi *api = shared_tv_api(err, errsz);
    if (!api) return NULL;
    if (!reserve_tv_slot()) {
        snprintf(err, errsz,
                 "vm-pool-limit: per-thread QBDI VM cap (%d) reached; scope hook with threadName/tid/excludeMainThread",
                 ADH_QTRACE_MAX_THREAD_VMS);
        return NULL;
    }
    tv = (struct ThreadVM *)calloc(1, sizeof(*tv));
    if (!tv) {
        release_tv_slot();
        snprintf(err, errsz, "out of memory allocating the per-thread QBDI VM");
        return NULL;
    }
    tv->api = api;
    api->initVM(&tv->vm, NULL, NULL, (Options)0);
    if (!tv->vm) {
        snprintf(err, errsz, "qbdi_initVM failed");
        goto fail;
    }
    tv->gpr = api->getGPRState(tv->vm);
    if (!tv->gpr) {
        snprintf(err, errsz, "qbdi_getGPRState failed");
        goto fail;
    }
    if (!api->allocateVirtualStack(tv->gpr, ADH_QTRACE_VSTACK, &tv->stack) || !tv->stack) {
        snprintf(err, errsz, "qbdi_allocateVirtualStack failed");
        goto fail;
    }
    if (api->addCodeCB(tv->vm, QBDI_PREINST, qbdi_insn_cb_tv, tv, 0) == QBDI_INVALID_EVENTID) {
        snprintf(err, errsz, "qbdi_addCodeCB failed");
        goto fail;
    }
    if (api->addVMEventCB &&
        api->addVMEventCB(tv->vm, QBDI_EXEC_TRANSFER_CALL, qbdi_exec_transfer_cb_tv, tv) == QBDI_INVALID_EVENTID) {
        snprintf(err, errsz, "qbdi_addVMEventCB(EXEC_TRANSFER_CALL) failed");
        goto fail;
    }
    if (pthread_setspecific(g_tv_key, tv) != 0) {
        snprintf(err, errsz, "pthread_setspecific failed for the per-thread QBDI VM");
        goto fail;
    }
    return tv;
fail:
    // The destructor owns nothing yet, so free the pieces here; a half-initialised VM must never be
    // reached by a later hit (it would be reported as "ok, 0 instructions").
    if (tv->stack && api->alignedFree) api->alignedFree(tv->stack);
    if (tv->vm) api->terminateVM(tv->vm);
    free(tv);
    release_tv_slot();
    return NULL;
}

// --- in-hook run ---------------------------------------------------------------------------------

void adh_qbdi_summary_reset(qbdi_summary_t *s) {
    if (!s) return;
    memset(s, 0, sizeof(*s));
    s->stop_reason = "";
}

// Top-16-by-count view of the histogram. Insertion sort over at most 32 entries: the callback path
// must not allocate, and there is nothing asymptotic to win here.
static void summary_from_ctx(const struct RunCtx *c, qbdi_summary_t *out) {
    int order[QTRACE_MNEM_SLOTS];
    int n = c->nmnem;
    if (n > QTRACE_MNEM_SLOTS) n = QTRACE_MNEM_SLOTS;
    for (int i = 0; i < n; i++) order[i] = i;
    for (int i = 1; i < n; i++) {
        int v = order[i];
        int j = i - 1;
        while (j >= 0 && (c->mnem[order[j]].count < c->mnem[v].count ||
                          (c->mnem[order[j]].count == c->mnem[v].count && strcmp(c->mnem[order[j]].name, c->mnem[v].name) > 0))) {
            order[j + 1] = order[j];
            j--;
        }
        order[j + 1] = v;
    }
    int emit = n < ADH_QTRACE_SUM_MNEM ? n : ADH_QTRACE_SUM_MNEM;
    out->mnem_n = emit;
    for (int i = 0; i < emit; i++) {
        snprintf(out->mnemonics[i].mnemonic, sizeof(out->mnemonics[i].mnemonic), "%s", c->mnem[order[i]].name);
        out->mnemonics[i].count = c->mnem[order[i]].count;
    }
    out->capped = c->capped || out->mnem_n < n;
}

void adh_qbdi_watch_reset(qbdi_watch_t *w) {
    if (!w) return;
    memset(w, 0, sizeof(*w));
}

// One callback per executed instruction that touches the watched range (QBDI gates on the range, so this
// fires only for accesses there). Reads are ignored: the question is who WROTE the buffer.
static VMAction qbdi_watch_cb(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)vm; (void)gpr; (void)fpr;
    struct RunCtx *c = (struct RunCtx *)data;
    if (!c || !c->watch || !c->api || !c->api->getInstMemoryAccess) return QBDI_CONTINUE;
    size_t n = 0;
    MemoryAccess *ma = c->api->getInstMemoryAccess(vm, &n);
    if (!ma || !n) {
        if (ma) free(ma);
        return QBDI_CONTINUE;
    }
    for (size_t i = 0; i < n; i++) {
        if (!(ma[i].type & QBDI_MEMORY_WRITE)) continue;
        uint64_t address = (uint64_t)ma[i].accessAddress;
        if (c->stack_span && address >= c->stack_shadow_lo && address - c->stack_shadow_lo < c->stack_span)
            address = c->stack_source_lo + (address - c->stack_shadow_lo);
        if (address < c->watch->lo || address >= c->watch->hi) continue;
        if (c->watch->count >= ADH_QTRACE_WATCH_MAX) {
            c->watch->truncated = 1;
            continue;
        }
        int k = c->watch->count++;
        c->watch->hits[k].pc = (uint64_t)ma[i].instAddress;
        c->watch->hits[k].addr = address;
        c->watch->hits[k].value = (uint64_t)ma[i].value;
        c->watch->hits[k].size = (int)ma[i].size;
        const char *text = "";
        if (c->api->getInstAnalysis) {
            const InstAnalysis *a = c->api->getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION | QBDI_ANALYSIS_DISASSEMBLY);
            const char *p = a && a->disassembly && a->disassembly[0] ? a->disassembly : (a ? a->mnemonic : "");
            while (p && (*p == ' ' || *p == '\t')) p++;
            text = p ? p : "";
        }
        sanitize_text(c->watch->hits[k].insn, sizeof(c->watch->hits[k].insn), text);
    }
    free(ma);
    return QBDI_CONTINUE;
}

int adh_qbdi_watch_json(const qbdi_watch_t *w, char *out, size_t cap) {
    if (!w || !out || cap < 64) return -1;
    char error[sizeof(w->error)]; sanitize_text(error, sizeof(error), w->error);
    int n = snprintf(out, cap, "{\"lo\":\"0x%llx\",\"hi\":\"0x%llx\",\"count\":%d,\"truncated\":%s,\"addressSpace\":\"%s\"%s%s%s",
                     (unsigned long long)w->lo, (unsigned long long)w->hi, w->count,
                     w->truncated ? "true" : "false", w->stack_shadow ? "replay-stack" : "target",
                     error[0] ? ",\"error\":\"" : "", error, error[0] ? "\"" : "");
    if (n < 0 || (size_t)n >= cap) return -1;
    size_t off = (size_t)n;
    if (w->count > 0) {
        n = snprintf(out + off, cap - off, ",\"hits\":[");
        if (n < 0 || (size_t)n >= cap - off) return -1;
        off += (size_t)n;
        for (int i = 0; i < w->count; i++) {
            n = snprintf(out + off, cap - off,
                         "%s{\"pc\":\"0x%llx\",\"insn\":\"%s\",\"addr\":\"0x%llx\",\"size\":%d,\"value\":\"0x%llx\"}",
                         i ? "," : "", (unsigned long long)w->hits[i].pc, w->hits[i].insn,
                         (unsigned long long)w->hits[i].addr, w->hits[i].size,
                         (unsigned long long)w->hits[i].value);
            if (n < 0 || (size_t)n >= cap - off) return -1;
            off += (size_t)n;
        }
        n = snprintf(out + off, cap - off, "]");
        if (n < 0 || (size_t)n >= cap - off) return -1;
        off += (size_t)n;
    }
    n = snprintf(out + off, cap - off, "}");
    if (n < 0 || (size_t)n >= cap - off) return -1;
    return (int)(off + (size_t)n);
}

int adh_qbdi_run_from(uint64_t pc, const uint64_t *gpr, int budget, int time_ms, qbdi_summary_t *out) {
    return adh_qbdi_run_from_ex(pc, gpr, budget, time_ms, pc, out);
}

int adh_qbdi_run_from_ex(uint64_t pc, const uint64_t *gpr, int budget, int time_ms,
                         uint64_t instrument_hint, qbdi_summary_t *out) {
    return adh_qbdi_run_from_watch(pc, gpr, budget, time_ms, instrument_hint, 0, 0, out, NULL);
}

// Shared helper (ADH-07): instrument by module when file-backed, else fall back to the full
// executable VMA range in `map` so anonymous/memfd/unpacked VMP code pages are always covered.
static int instrument_addr_or_range(const struct QbdiApi *api, VMInstanceRef vm,
                                    const struct ExecMap *map, uint64_t addr) {
    if (!api || !vm || !addr) return 0;
    if (api->addInstrumentedModuleFromAddr(vm, (rword)addr)) return 1;
    uint64_t lo = addr & ~(uint64_t)0xfff, hi = lo + 0x1000;
    if (map && map->n > 0) {
        for (int i = 0; i < map->n; i++) {
            if (addr < map->r[i].lo || addr >= map->r[i].hi) continue;
            lo = map->r[i].lo & ~(uint64_t)0xfff;
            hi = (map->r[i].hi + 0xfff) & ~(uint64_t)0xfff;
            break;
        }
    }
    api->addInstrumentedRange(vm, (rword)lo, (rword)hi);
    return 1;
}

static int gpr_contains_current_jni_env(const GPRState *st) {
    // On Android 13+ ART, JNI reference arguments (jclass/jobject/jstring/jbyteArray) passed in
    // x1..x7 are kJniTransitionFrame pointers into the caller's real ManagedStack frame.
    // Relocating them onto QBDI's virtual shadow stack makes ART CheckJNI / Thread::DecodeJObject
    // abort the target with "invalid JNI transition frame reference". Detect active JNI calls by
    // checking whether any argument register x0..x7 matches this thread's live JNIEnv*.
    JavaVM *vm = adh_jni_get_vm();
    if (!vm || !st) return 0;
    void *env = NULL;
    if ((*vm)->GetEnv(vm, &env, JNI_VERSION_1_6) != JNI_OK || !env) return 0;
    uint64_t env_u = (uint64_t)(uintptr_t)env & 0x00FFFFFFFFFFFFFFULL;
    if (env_u < 0x10000ULL) return 0;
    const rword *regs = &st->x0;
    for (int i = 0; i <= 7; i++) {
        uint64_t v = (uint64_t)regs[i] & 0x00FFFFFFFFFFFFFFULL;
        if (v == env_u) return 1;
    }
    return 0;
}

static void relocate_stack_gprs(GPRState *st, uint64_t source_sp, size_t copied, uintptr_t guest_sp) {
    // ADH-04: relocate ALL x0..x28 pointers landing in the copied stack frame onto the shadow stack
    // so stack-allocated buffers are caught by traceWatch and replay never clobbers the live stack.
    rword *regs = &st->x0;
    const uint64_t hi = source_sp + (uint64_t)copied;
    for (int i = 0; i <= 28; i++) {
        uint64_t v = (uint64_t)regs[i];
        if (v >= source_sp && v < hi) {
            regs[i] = (rword)(guest_sp + (uintptr_t)(v - source_sp));
        }
    }
}

__attribute__((noinline))
static int run_from_watch_impl(uint64_t pc, const uint64_t *gpr, int budget, int time_ms,
                               uint64_t instrument_hint, qbdi_summary_t *out, qbdi_watch_t *watch,
                               uint8_t *real_guest_area, size_t guest_area_sz) {
    struct ExecMap *map __attribute__((cleanup(exec_map_release))) = exec_map_for(pc);
    if (!map || map->n == 0) {
        snprintf(out->error, sizeof(out->error), "no executable mapping snapshot (%s)", __atomic_load_n(&g_exec_error,__ATOMIC_ACQUIRE) ? "/proc/self/maps unreadable" : "empty");
        out->stop_reason = "did-not-run";
        return -1;
    }
    if (!exec_contains(map, pc)) {
        snprintf(out->error, sizeof(out->error), "start address 0x%llx is not in an executable mapping", (unsigned long long)pc);
        out->stop_reason = "did-not-run";
        return -1;
    }
    struct ThreadVM *tv = thread_vm(out->error, sizeof(out->error));
    if (!tv) {
        if (!out->error[0]) snprintf(out->error, sizeof(out->error), "QBDI thread VM initialization failed");
        out->stop_reason = "did-not-run";
        return -1;
    }
    const struct QbdiApi *api = tv->api;
    instrument_addr_or_range(api, tv->vm, map, pc);
    if (instrument_hint && instrument_hint != pc) {
        instrument_addr_or_range(api, tv->vm, map, instrument_hint);
    }

    GPRState *st = tv->gpr;
    const rword saved_sp = st->sp;
    const rword saved_fp = st->x29;
    const rword saved_x18 = st->x18;
    const int used_real_stack = (real_guest_area != NULL && guest_area_sz >= ADH_QTRACE_REAL_GUEST_MIN) ? 1 : 0;
    uint8_t *active_stack = used_real_stack ? real_guest_area : tv->stack;
    const size_t active_stack_sz = used_real_stack ? guest_area_sz : ADH_QTRACE_VSTACK;

    st->x0 = (rword)gpr[0]; st->x1 = (rword)gpr[1]; st->x2 = (rword)gpr[2]; st->x3 = (rword)gpr[3];
    st->x4 = (rword)gpr[4]; st->x5 = (rword)gpr[5]; st->x6 = (rword)gpr[6]; st->x7 = (rword)gpr[7];
    st->x8 = (rword)gpr[8];
    st->x18 = (rword)seed_live_x18(gpr[11]);
    st->x19 = (rword)gpr[12]; st->x20 = (rword)gpr[13]; st->x21 = (rword)gpr[14]; st->x22 = (rword)gpr[15];
    st->x23 = (rword)gpr[16]; st->x24 = (rword)gpr[17]; st->x25 = (rword)gpr[18]; st->x26 = (rword)gpr[19];
    st->x27 = (rword)gpr[20]; st->x28 = (rword)gpr[21];
    st->x9 = (rword)gpr[22];
    st->x10 = st->x11 = st->x12 = st->x13 = st->x14 = st->x15 = 0;
    st->x16 = st->x17 = 0;
    st->x29 = (rword)gpr[9];
    st->lr = (rword)gpr[10];
    if (!used_real_stack) memset(tv->stack, 0, ADH_QTRACE_VSTACK);
    uint64_t stack_source_lo = 0, stack_shadow_lo = 0, stack_span = 0;
    if (gpr[23] != ADH_QTRACE_GPR_UNKNOWN) {
        const uint64_t source_sp = gpr[23];
        unsigned long long source_end = 0;
        const size_t capacity = used_real_stack ? ADH_QTRACE_REAL_COPY_CAP : (ADH_QTRACE_VSTACK / 2 - 64);
        out->stack_shadow = 1;
        if ((source_sp & 15) || !adh_mem_region_end(source_sp, &source_end) || source_end <= source_sp) {
            snprintf(out->error, sizeof(out->error), "live SP is not an aligned readable stack range");
            out->stop_reason = "did-not-run";
            st->sp = saved_sp; st->x29 = saved_fp; st->x18 = saved_x18;
            return -1;
        }
        const size_t available = (size_t)(source_end - source_sp);
        const size_t copied = available < capacity ? available : capacity;
        const size_t top_slot = ((copied + 15u) & ~(size_t)15u) < 64u ? 64u : ((copied + 15u) & ~(size_t)15u);
        const uintptr_t guest_sp = used_real_stack
            ? (((uintptr_t)real_guest_area + guest_area_sz - top_slot) & ~(uintptr_t)15u)
            : (((uintptr_t)tv->stack + ADH_QTRACE_VSTACK / 2) & ~(uintptr_t)15u);
        if (adh_mem_pread((void *)guest_sp, copied, source_sp) != (ssize_t)copied) {
            snprintf(out->error, sizeof(out->error), "live stack snapshot was not completely readable");
            out->stop_reason = "did-not-run";
            st->sp = saved_sp; st->x29 = saved_fp; st->x18 = saved_x18;
            return -1;
        }
        out->stack_bytes = (unsigned int)copied;
        out->stack_truncated = available > copied;
        st->sp = (rword)guest_sp;
        const size_t headroom = (size_t)(guest_sp - (uintptr_t)active_stack);
        const uint64_t below = source_sp < headroom ? 0 : headroom;
        stack_source_lo = source_sp - below;
        stack_shadow_lo = guest_sp - below;
        stack_span = below + copied;
        if (!gpr_contains_current_jni_env(st)) {
            if (gpr[9] >= source_sp && gpr[9] < source_end) {
                if (gpr[9] - source_sp >= copied) {
                    snprintf(out->error, sizeof(out->error), "live FP leaves the bounded stack snapshot");
                    out->stop_reason = "did-not-run";
                    st->sp = saved_sp; st->x29 = saved_fp; st->x18 = saved_x18;
                    return -1;
                }
                st->x29 = (rword)(guest_sp + (uintptr_t)(gpr[9] - source_sp));
            }
            relocate_stack_gprs(st, source_sp, copied, guest_sp);
        }
    } else {
        st->sp = (rword)(((uintptr_t)active_stack + active_stack_sz - 64u) & ~(uintptr_t)15u);
        st->x29 = st->sp;
    }
    st->nzcv = 0;
    st->pc = (rword)pc;

    struct RunCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.api = api;
    ctx.map = map;
    ctx.budget = budget;
    ctx.raw_stop_pc = (unsigned long long)gpr[10];
    ctx.stop_pc = (unsigned long long)strip_pac_addr(gpr[10]);
    ctx.guest_stack_lo = (uintptr_t)active_stack;
    ctx.deadline_ms = monotonic_ms() + (unsigned long long)(time_ms > 0 ? time_ms : ADH_QTRACE_INHOOK_TIME_MS);
    ctx.sum = out;
    ctx.watch = watch;
    ctx.stack_source_lo = stack_source_lo;
    ctx.stack_shadow_lo = stack_shadow_lo;
    ctx.stack_span = stack_span;
    uint32_t watch_cb = QBDI_INVALID_EVENTID;
    if (watch && watch->hi > watch->lo) {
        if (!api->addMemRangeCB || !api->getInstMemoryAccess || !api->deleteInstrumentation) {
            snprintf(watch->error, sizeof(watch->error), "this libQBDI build has no memory-access API");
        } else {
            uint64_t mapped_lo = watch->lo, mapped_hi = watch->hi;
            if (stack_span && watch->lo >= stack_source_lo &&
                watch->hi > watch->lo && watch->hi - stack_source_lo <= stack_span) {
                mapped_lo = stack_shadow_lo + (watch->lo - stack_source_lo);
                mapped_hi = stack_shadow_lo + (watch->hi - stack_source_lo);
                watch->stack_shadow = 1;
            } else if (stack_span && watch->lo < stack_source_lo + stack_span && watch->hi > stack_source_lo) {
                snprintf(out->error, sizeof(out->error), "watch leaves the bounded stack snapshot");
                out->stop_reason = "did-not-run";
                snprintf(watch->error, sizeof(watch->error), "watch crosses stack snapshot boundary");
                st->sp = saved_sp; st->x29 = saved_fp; st->x18 = saved_x18;
                return -1;
            }
            watch_cb = api->addMemRangeCB(tv->vm, (rword)mapped_lo, (rword)mapped_hi,
                                          QBDI_MEMORY_WRITE, qbdi_watch_cb, &ctx);
            if (watch_cb == QBDI_INVALID_EVENTID)
                snprintf(watch->error, sizeof(watch->error), "qbdi_addMemRangeCB failed (range not instrumentable?)");
        }
    }
    out->first_n = 0;
    out->mnem_n = 0;
    out->capped = 0;
    const rword run_stop = (ctx.stop_pc && ctx.stop_pc != pc) ? (rword)ctx.stop_pc : (rword)0;
    tv->run = &ctx;
    t_qbdi_depth++;
    bool ran = api->run(tv->vm, (rword)pc, run_stop);
    t_qbdi_depth--;
    tv->run = NULL;
    if (watch_cb != QBDI_INVALID_EVENTID && api->deleteInstrumentation) {
        (void)api->deleteInstrumentation(tv->vm, watch_cb);
        watch_cb = QBDI_INVALID_EVENTID;
    }

    unsigned long long endpc = (unsigned long long)strip_pac_addr((uint64_t)tv->gpr->pc);
    // Restore ThreadVM GPR stack pointers before the caller's alloca slice unwinds.
    st->sp = saved_sp;
    st->x29 = saved_fp;
    st->x18 = saved_x18;
    // The VM may not write the state back after a stop; a "pc" that is still the start address is
    // silence, not evidence, so it must not become the reported stopPc.
    if (endpc == pc) endpc = 0;
    out->seen = (int)ctx.seen;
    out->ok = (ctx.seen > 0 || ran) ? 1 : 0;
    if (ctx.runaway) {
        out->stop_reason = "ran-away";
        out->stop_pc = ctx.runaway_pc;
    } else if (ctx.time_hit) {
        out->stop_reason = "time-budget";
        out->stop_pc = ctx.last_pc;
    } else if (ctx.budget_hit) {
        out->stop_reason = "instruction-budget";
        out->stop_pc = ctx.last_pc;
    } else if (ctx.left_range) {
        out->stop_reason = "left-range";
        out->stop_pc = ctx.left_pc;
    } else if (ctx.returned || (ctx.stop_pc && endpc == ctx.stop_pc)) {
        out->stop_reason = "completed";
        out->stop_pc = ctx.stop_pc;
        out->ok = 1;
    } else if (!ran && ctx.seen == 0) {
        out->stop_reason = "did-not-run";
        snprintf(out->error, sizeof(out->error),
                 "QBDI executed nothing at 0x%llx (the start address is not instrumentable)",
                 (unsigned long long)pc);
    } else if (endpc && !exec_contains(map, endpc)) {
        out->stop_reason = "left-range";
        out->stop_pc = endpc;
    } else {
        out->stop_reason = "completed";
        out->stop_pc = endpc ? endpc : ctx.last_pc;
    }
    summary_from_ctx(&ctx, out);
    return (int)ctx.seen;
}

int adh_qbdi_run_from_watch(uint64_t pc, const uint64_t *gpr, int budget, int time_ms,
                            uint64_t instrument_hint, uint64_t watch_lo, uint64_t watch_hi,
                            qbdi_summary_t *out, qbdi_watch_t *watch) {
    if (watch) {
        adh_qbdi_watch_reset(watch);
        watch->lo = watch_lo;
        watch->hi = watch_hi;
    }
    if (!out) return -1;
    adh_qbdi_summary_reset(out);
    out->insns = budget;
    out->start_pc = pc;
    if (!gpr) {
        snprintf(out->error, sizeof(out->error), "no register set supplied");
        out->stop_reason = "did-not-run";
        return -1;
    }
    if (budget <= 0 || budget > ADH_QTRACE_INHOOK_MAX) {
        snprintf(out->error, sizeof(out->error), "traceInsns must be 1..%d (got %d)", ADH_QTRACE_INHOOK_MAX, budget);
        out->stop_reason = "did-not-run";
        return -1;
    }
    if (pc == 0) {
        snprintf(out->error, sizeof(out->error), "start address is null");
        out->stop_reason = "did-not-run";
        return -1;
    }
    if (t_qbdi_depth) {
        snprintf(out->error, sizeof(out->error), "already tracing on this thread (a traced function called a hooked one)");
        out->stop_reason = "reentrant";
        return -1;
    }
    volatile uintptr_t anchor = 0;
    size_t guest_area_sz = compute_real_guest_stack_size((uintptr_t)&anchor);
    if (guest_area_sz > 0) {
        uint8_t *real_guest_area = (uint8_t *)alloca(guest_area_sz);
        __asm__ volatile("" : "+r"(real_guest_area) :: "memory");
        int rv = run_from_watch_impl(pc, gpr, budget, time_ms, instrument_hint, out, watch, real_guest_area, guest_area_sz);
        __asm__ volatile("" : "+r"(rv) :: "memory");
        return rv;
    }
    return run_from_watch_impl(pc, gpr, budget, time_ms, instrument_hint, out, watch, NULL, 0);
}

// --- summary JSON --------------------------------------------------------------------------------

// JSON-safe snippet: sanitize_text already removed quotes/backslashes/control bytes.
int adh_qbdi_summary_json(const qbdi_summary_t *s, char *out, size_t cap) {
    if (!s || !out || cap < 96) return -1;
    const char *reason = (s->stop_reason && s->stop_reason[0]) ? s->stop_reason : "did-not-run";
    char errbuf[sizeof(s->error)];
    sanitize_text(errbuf, sizeof(errbuf), s->error);
    size_t off = 0;
    int n;
    if (errbuf[0]) {
        // Why there is no run is part of the answer: "did-not-run" without a reason is a dead end.
        n = snprintf(out, cap,
                     "{\"execution\":\"replay\",\"coverage\":\"instrumented-module\",\"contextComplete\":false,\"insns\":%d,\"seen\":%d,\"stopReason\":\"%s\",\"start\":\"0x%llx\",\"stopPc\":\"0x%llx\","
                     "\"capped\":%s,\"stack\":{\"mode\":\"%s\",\"copied\":%u,\"truncated\":%s},\"error\":\"%s\",\"mnemonics\":[",
                     s->insns, s->seen, reason, (unsigned long long)s->start_pc,
                     (unsigned long long)s->stop_pc, s->capped ? "true" : "false",
                     s->stack_shadow ? "shadow-copy" : "virtual", s->stack_bytes, s->stack_truncated ? "true" : "false", errbuf);
    } else {
        n = snprintf(out, cap,
                     "{\"execution\":\"replay\",\"coverage\":\"instrumented-module\",\"contextComplete\":false,\"insns\":%d,\"seen\":%d,\"stopReason\":\"%s\",\"start\":\"0x%llx\",\"stopPc\":\"0x%llx\","
                     "\"capped\":%s,\"stack\":{\"mode\":\"%s\",\"copied\":%u,\"truncated\":%s},\"mnemonics\":[",
                     s->insns, s->seen, reason, (unsigned long long)s->start_pc,
                     (unsigned long long)s->stop_pc, s->capped ? "true" : "false",
                     s->stack_shadow ? "shadow-copy" : "virtual", s->stack_bytes, s->stack_truncated ? "true" : "false");
    }
    if (n < 0) return -1;
    if ((size_t)n >= cap) goto compact;
    off = (size_t)n;
    for (int i = 0; i < s->mnem_n && off + 1 < cap; i++) {
        n = snprintf(out + off, cap - off, "%s{\"mnemonic\":\"%s\",\"count\":%d}",
                     i ? "," : "", s->mnemonics[i].mnemonic, s->mnemonics[i].count);
        if (n < 0 || (size_t)n >= cap - off) goto compact;
        off += (size_t)n;
    }
    n = snprintf(out + off, cap - off, "],\"first\":[");
    if (n < 0 || (size_t)n >= cap - off) goto compact;
    off += (size_t)n;
    for (int i = 0; i < s->first_n && off + 1 < cap; i++) {
        n = snprintf(out + off, cap - off, "%s\"0x%llx: %s\"",
                     i ? "," : "", (unsigned long long)s->first[i].addr, s->first[i].text);
        if (n < 0 || (size_t)n >= cap - off) goto compact;
        off += (size_t)n;
    }
    n = snprintf(out + off, cap - off, "]}");
    if (n < 0 || (size_t)n >= cap - off) goto compact;
    off += (size_t)n;
    return (int)off;
compact:
    // The instruction list is the part worth showing even when the whole object does not fit: a
    // clipped trace must arrive with the counts it kept and any diagnostic error, not a bare stopReason.
    if (errbuf[0]) {
        n = snprintf(out, cap, "{\"execution\":\"replay\",\"coverage\":\"instrumented-module\",\"contextComplete\":false,\"insns\":%d,\"seen\":%d,\"stopReason\":\"%s\",\"start\":\"0x%llx\","
                               "\"stopPc\":\"0x%llx\",\"capped\":true,\"clipped\":true,\"error\":\"%s\"}",
                     s->insns, s->seen, reason, (unsigned long long)s->start_pc, (unsigned long long)s->stop_pc, errbuf);
    } else {
        n = snprintf(out, cap, "{\"execution\":\"replay\",\"coverage\":\"instrumented-module\",\"contextComplete\":false,\"insns\":%d,\"seen\":%d,\"stopReason\":\"%s\",\"start\":\"0x%llx\","
                               "\"stopPc\":\"0x%llx\",\"capped\":true,\"clipped\":true}",
                     s->insns, s->seen, reason, (unsigned long long)s->start_pc, (unsigned long long)s->stop_pc);
    }
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

// --- standalone trace (command thread) -----------------------------------------------------------

// Trace `func` (invoked with no args) via QBDI. Writes JSON FIELDS (no outer braces)
// into out — the caller wraps them in the cmdResult object. Returns insn count / -1.
__attribute__((noinline))
static int trace_collect_impl(void *func, const unsigned long long *args, int argc, char *out, int outsz,
                              int paged, int budget, int time_ms, int capacity, const adh_trace_filter_t *filter,
                              uint8_t *real_guest_area, size_t guest_area_sz) {
    struct ExecMap *map __attribute__((cleanup(exec_map_release))) = exec_map_for((unsigned long long)(uintptr_t)func);
    if (paged && (!map || map->n == 0 || !exec_contains(map, (unsigned long long)(uintptr_t)func))) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"paged trace needs an executable mapping snapshot covering the entry\"");
        return -1;
    }
    char apierr[128] = "";
    const struct QbdiApi *api = shared_tv_api(apierr, sizeof(apierr));
    if (!api) {
        char safe_err[128];
        sanitize_text(safe_err, sizeof(safe_err), apierr);
        snprintf(out, outsz, "\"ok\":false,\"error\":\"%s\"", safe_err);
        return -1;
    }
    struct RunCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.api = api;
    ctx.map = map;
    ctx.budget = budget;
    ctx.deadline_ms = monotonic_ms() + (unsigned long long)time_ms;
    ctx.trace_mode = (paged && filter) ? filter->trace_mode : ADH_QTRACE_MODE_FULL;
    ctx.insns = paged ? g_paged : g_qtrace;
    ctx.regs_out = (paged && ctx.trace_mode == ADH_QTRACE_MODE_FULL && filter && filter->record_regs) ? adh_trace_paged_regs : NULL;
    ctx.compact_out = (paged && ctx.trace_mode == ADH_QTRACE_MODE_COMPACT) ? adh_trace_paged_compact : NULL;
    ctx.edges_out = (paged && ctx.trace_mode == ADH_QTRACE_MODE_EDGE) ? adh_trace_paged_edges : NULL;
    ctx.heatmap_out = (paged && ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP) ? adh_trace_paged_heatmap : NULL;
    ctx.max_insns = capacity;
    ctx.last_rec_idx = -1;
    if (filter) {
        ctx.record_mem = (ctx.trace_mode == ADH_QTRACE_MODE_FULL && filter->record_mem) ? 1 : 0;
        ctx.record_regs = (paged && ctx.trace_mode == ADH_QTRACE_MODE_FULL && filter->record_regs && adh_trace_paged_regs) ? 1 : 0;
        ctx.skip_insns = filter->skip_insns;
        ctx.only_pc_count = filter->only_pc_count > ADH_QTRACE_MAX_ONLY_PCS ? ADH_QTRACE_MAX_ONLY_PCS : filter->only_pc_count;
        if (ctx.only_pc_count > 0) memcpy(ctx.only_pcs, filter->only_pcs, (size_t)ctx.only_pc_count * sizeof(ctx.only_pcs[0]));
        ctx.pc_range_count = filter->pc_range_count > ADH_QTRACE_MAX_PC_RANGES ? ADH_QTRACE_MAX_PC_RANGES : filter->pc_range_count;
        if (ctx.pc_range_count > 0) memcpy(ctx.pc_ranges, filter->pc_ranges, (size_t)ctx.pc_range_count * sizeof(ctx.pc_ranges[0]));
    }
    if (ctx.record_mem && (!api->recordMemoryAccess || !api->getInstMemoryAccess)) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"libQBDI build lacks qbdi_recordMemoryAccess/qbdi_getInstMemoryAccess\"");
        return -1;
    }

    VMInstanceRef vm = NULL;
    api->initVM(&vm, NULL, NULL, (Options)0);
    if (!vm) { snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_initVM failed\""); return -1; }
    GPRState *st = api->getGPRState(vm);
    if (!st) { snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_getGPRState failed\""); api->terminateVM(vm); return -1; }
    const int used_real_stack = (real_guest_area != NULL && guest_area_sz >= ADH_QTRACE_REAL_GUEST_MIN) ? 1 : 0;
    uint8_t *stack = NULL;
    if (used_real_stack) {
        st->sp = (rword)(((uintptr_t)real_guest_area + guest_area_sz - 64u) & ~(uintptr_t)15u);
        st->x29 = st->sp;
        ctx.guest_stack_lo = (uintptr_t)real_guest_area;
    } else {
        if (!api->allocateVirtualStack(st, 0x100000, &stack) || !stack) {
            snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_allocateVirtualStack failed\"");
            api->terminateVM(vm); return -1;
        }
        ctx.guest_stack_lo = (uintptr_t)stack;
    }
    st->x18 = (rword)seed_live_x18(0);
    if (!instrument_addr_or_range(api, vm, map, (uint64_t)(uintptr_t)func)) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi instrument setup failed\"");
        if (stack) api->alignedFree(stack);
        api->terminateVM(vm); return -1;
    }
    if (filter && filter->instrument_range_count > 0) {
        int rc_n = filter->instrument_range_count > ADH_QTRACE_MAX_PC_RANGES ? ADH_QTRACE_MAX_PC_RANGES : filter->instrument_range_count;
        for (int i = 0; i < rc_n; i++) {
            if (filter->instrument_ranges[i].hi > filter->instrument_ranges[i].lo) {
                api->addInstrumentedRange(vm, (rword)filter->instrument_ranges[i].lo, (rword)filter->instrument_ranges[i].hi);
            }
        }
    }
    int used_fast_cb = 0;
    if (paged && (ctx.trace_mode == ADH_QTRACE_MODE_EDGE || ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP) &&
        ctx.only_pc_count == 0 && ctx.pc_range_count == 0 && api->addVMEventCB) {
        if (api->addVMEventCB(vm, QBDI_BASIC_BLOCK_ENTRY, qbdi_bb_edge_or_heatmap_cb, &ctx) == QBDI_INVALID_EVENTID) {
            snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_addVMEventCB failed\"");
            if (stack) api->alignedFree(stack);
            api->terminateVM(vm); return -1;
        }
        used_fast_cb = 1;
    } else if (paged && ctx.only_pc_count > 0 && ctx.pc_range_count == 0 && !ctx.record_mem &&
               api->addCodeAddrCB && api->addVMEventCB) {
        if (api->addVMEventCB(vm, QBDI_BASIC_BLOCK_ENTRY, qbdi_bb_guard_cb, &ctx) == QBDI_INVALID_EVENTID) {
            snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_addVMEventCB(guard) failed\"");
            if (stack) api->alignedFree(stack);
            api->terminateVM(vm); return -1;
        }
        for (int i = 0; i < ctx.only_pc_count; i++) {
            if (api->addCodeAddrCB(vm, (rword)ctx.only_pcs[i], QBDI_PREINST, qbdi_only_pc_cb, &ctx, 0) == QBDI_INVALID_EVENTID) {
                snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_addCodeAddrCB failed\"");
                if (stack) api->alignedFree(stack);
                api->terminateVM(vm); return -1;
            }
        }
        used_fast_cb = 1;
    }
    if (!used_fast_cb) {
        if (api->addCodeCB(vm, QBDI_PREINST, qbdi_insn_cb, &ctx, 0) == QBDI_INVALID_EVENTID) {
            snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_addCodeCB failed\"");
            if (stack) api->alignedFree(stack);
            api->terminateVM(vm); return -1;
        }
        if (ctx.record_mem) {
            if (!api->recordMemoryAccess(vm, QBDI_MEMORY_READ_WRITE) ||
                api->addCodeCB(vm, QBDI_POSTINST, qbdi_post_mem_cb, &ctx, 0) == QBDI_INVALID_EVENTID) {
                snprintf(out, outsz, "\"ok\":false,\"error\":\"qbdi_recordMemoryAccess/POSTINST setup failed\"");
                if (stack) api->alignedFree(stack);
                api->terminateVM(vm); return -1;
            }
        }
    }
    rword ret = 0;
    bool called = false;
    if (argc < 0) argc = 0;
    if (argc > 8) argc = 8;
    t_qbdi_depth++;
    switch (argc) {
        case 0: called = api->call(vm, &ret, (rword)(uintptr_t)func, 0); break;
        case 1: called = api->call(vm, &ret, (rword)(uintptr_t)func, 1, (rword)args[0]); break;
        case 2: called = api->call(vm, &ret, (rword)(uintptr_t)func, 2, (rword)args[0], (rword)args[1]); break;
        case 3: called = api->call(vm, &ret, (rword)(uintptr_t)func, 3, (rword)args[0], (rword)args[1], (rword)args[2]); break;
        case 4: called = api->call(vm, &ret, (rword)(uintptr_t)func, 4, (rword)args[0], (rword)args[1], (rword)args[2], (rword)args[3]); break;
        case 5: called = api->call(vm, &ret, (rword)(uintptr_t)func, 5, (rword)args[0], (rword)args[1], (rword)args[2], (rword)args[3], (rword)args[4]); break;
        case 6: called = api->call(vm, &ret, (rword)(uintptr_t)func, 6, (rword)args[0], (rword)args[1], (rword)args[2], (rword)args[3], (rword)args[4], (rword)args[5]); break;
        case 7: called = api->call(vm, &ret, (rword)(uintptr_t)func, 7, (rword)args[0], (rword)args[1], (rword)args[2], (rword)args[3], (rword)args[4], (rword)args[5], (rword)args[6]); break;
        default: called = api->call(vm, &ret, (rword)(uintptr_t)func, 8, (rword)args[0], (rword)args[1], (rword)args[2], (rword)args[3], (rword)args[4], (rword)args[5], (rword)args[6], (rword)args[7]); break;
    }
    t_qbdi_depth--;
    int n = (paged && ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP && ctx.heatmap_out)
          ? heatmap_compact_and_sort(ctx.heatmap_out, capacity)
          : ctx.n_insns;
    if (stack) api->alignedFree(stack);
    api->terminateVM(vm);

    const int PER_RECORD = 120;
    int fits = n;
    const int headroom = 96;
    if (outsz > headroom && fits > (outsz - headroom) / PER_RECORD) fits = (outsz - headroom) / PER_RECORD;
    if (fits < 0) fits = 0;
    int truncated = ctx.capped || fits < n ? 1 : 0;
    int was_truncated = paged ? ctx.capped : truncated;
    const char *stop_reason = ctx.runaway ? "ran-away"
                             : ctx.time_hit ? "time-budget"
                             : ctx.budget_hit ? "instruction-budget"
                             : ctx.cap_hit ? "record-cap"
                             : !called || ctx.seen == 0 ? "did-not-run"
                             : was_truncated ? "completed-truncated"
                             : "completed";
    int retval_valid = called && ctx.seen > 0 && !ctx.runaway && !ctx.budget_hit && !ctx.time_hit && !ctx.cap_hit;
    if (paged) {
        g_paged_count = n;
        const char *mode_str = ctx.trace_mode == ADH_QTRACE_MODE_COMPACT ? "compact"
                             : ctx.trace_mode == ADH_QTRACE_MODE_EDGE ? "edge"
                             : ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP ? "heatmap" : "full";
        snprintf(out, outsz,
            "\"ok\":%s,\"traceId\":%llu,\"mode\":\"%s\",\"binaryRead\":true,\"execution\":\"active-call\",\"virtualStack\":%s,\"realStack\":%s,"
            "\"coverage\":\"instrumented-module\",\"complete\":%s,\"retval\":%llu,\"retvalHex\":\"0x%llx\",\"retvalValid\":%s,"
            "\"stopReason\":\"%s\",\"stopPc\":\"0x%llx\",\"budget\":%d,\"timeBudgetMs\":%d,"
            "\"count\":%d,\"seen\":%llu,\"skipped\":%llu,\"filtered\":%llu,\"recordMem\":%s,\"recordRegs\":%s,"
            "\"cap\":%d,\"truncated\":%s,\"textTruncatedCount\":%d",
            ctx.seen ? "true" : "false", g_paged_id, mode_str,
            used_real_stack ? "false" : "true", used_real_stack ? "true" : "false",
            retval_valid && !ctx.capped && !ctx.text_clipped ? "true" : "false",
            (unsigned long long)ret, (unsigned long long)ret, retval_valid ? "true" : "false", stop_reason,
            ctx.runaway ? ctx.runaway_pc : ctx.last_pc, budget, time_ms, n, ctx.seen,
            ctx.skipped, ctx.filtered, ctx.record_mem ? "true" : "false", ctx.record_regs ? "true" : "false",
            capacity, ctx.capped ? "true" : "false", ctx.text_clipped);
        return ctx.seen > 0 ? n : -1;
    }
    int o = snprintf(out, outsz,
                     "\"ok\":true,\"virtualStack\":%s,\"realStack\":%s,\"retval\":%llu,\"retvalValid\":%s,\"stopReason\":\"%s\","
                     "\"stopPc\":\"0x%llx\",\"budget\":%d,\"timeBudgetMs\":%d,\"execRanges\":%d,"
                     "\"count\":%d,\"seen\":%llu,\"cap\":%d,\"truncated\":%s,\"insns\":[",
                     used_real_stack ? "false" : "true", used_real_stack ? "true" : "false",
                     (unsigned long long)ret, retval_valid ? "true" : "false", stop_reason,
                     (unsigned long long)(ctx.runaway ? ctx.runaway_pc : ctx.last_pc),
                     ADH_QTRACE_BUDGET, ADH_QTRACE_TIME_MS, map ? map->n : 0,
                     fits, (unsigned long long)ctx.seen, QTRACE_MAX, truncated ? "true" : "false");
    if (o < 0 || o >= outsz) {
        snprintf(out, (size_t)(outsz > 0 ? outsz : 0), "\"ok\":false,\"error\":\"trace reply buffer too small for the header\"");
        return -1;
    }
    int emitted = 0;
    for (int i = 0; i < fits && o > 0 && o < outsz - 100; i++, emitted++)
        o += snprintf(out + o, outsz - o, "%s{\"addr\":\"%llx\",\"text\":\"%s\"}", i ? "," : "", g_qtrace[i].addr, g_qtrace[i].text);
    if (emitted < fits) truncated = 1;
    if (emitted < fits) {
        char fix[160];
        const char *at = strstr(out, "\"count\":");
        if (at) {
            char *list = strstr((char *)at, "\"insns\":[");
            if (list) {
                int flen = snprintf(fix, sizeof(fix), "\"count\":%d,\"seen\":%llu,\"cap\":%d,\"truncated\":true,\"insns\":[",
                                    emitted, (unsigned long long)ctx.seen, QTRACE_MAX);
                size_t after = (size_t)(list - out) + strlen("\"insns\":[");
                memmove(out + (size_t)(at - out) + (size_t)flen, out + after, strlen(out + after) + 1);
                memcpy(out + (size_t)(at - out), fix, (size_t)flen);
                o = (int)strlen(out);
            }
        }
    }
    snprintf(out + o, outsz - o, "]");
    return emitted;
}

static int trace_collect(void *func, const unsigned long long *args, int argc, char *out, int outsz,
                         int paged, int budget, int time_ms, int capacity, const adh_trace_filter_t *filter) {
    int hooked_id = 0, hooked_active = 0;
    if (adh_native_hook_at((uint64_t)(uintptr_t)func, &hooked_id, &hooked_active)) {
        snprintf(out, outsz,
                 "\"ok\":false,\"error\":\"refusing to trace: this address carries an ADH inline hook "
                 "(id %d, %s). A soft unhook leaves the inline-hook branch in the prologue, so the tracer "
                 "follows it into the trampoline and the run never returns (measured: SIGBUS at "
                 "pc=0x2a, target killed). Hard-unhook it, or restart the target, then trace.\","
                 "\"hookedId\":%d,\"hookedActive\":%s",
                 hooked_id, hooked_active ? "active" : "soft-unhooked",
                 hooked_id, hooked_active ? "true" : "false");
        return -1;
    }
    if (t_qbdi_depth) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"a trace is already running on this thread\"");
        return -1;
    }
    volatile uintptr_t anchor = 0;
    size_t guest_area_sz = compute_real_guest_stack_size((uintptr_t)&anchor);
    if (guest_area_sz > 0) {
        uint8_t *real_guest_area = (uint8_t *)alloca(guest_area_sz);
        __asm__ volatile("" : "+r"(real_guest_area) :: "memory");
        int rv = trace_collect_impl(func, args, argc, out, outsz, paged, budget, time_ms, capacity, filter, real_guest_area, guest_area_sz);
        __asm__ volatile("" : "+r"(rv) :: "memory");
        return rv;
    }
    return trace_collect_impl(func, args, argc, out, outsz, paged, budget, time_ms, capacity, filter, NULL, 0);
}

int adh_qbdi_trace(void *func, const unsigned long long *args, int argc, char *out, int outsz) {
    return trace_collect(func, args, argc, out, outsz, 0, ADH_QTRACE_BUDGET, ADH_QTRACE_TIME_MS, QTRACE_MAX, NULL);
}

int adh_qbdi_trace_paged_ex(void *func, const unsigned long long *args, int argc,
                            int budget, int time_ms, int capacity,
                            const adh_trace_filter_t *filter, char *out, int outsz) {
    if (!budget) budget = ADH_QTRACE_BUDGET;
    if (!time_ms) time_ms = ADH_QTRACE_TIME_MS;
    int mode = filter ? filter->trace_mode : ADH_QTRACE_MODE_FULL;
    int rec_regs = filter && filter->record_regs ? 1 : 0;
    int rec_mem = filter && filter->record_mem ? 1 : 0;
    if (mode != ADH_QTRACE_MODE_FULL && (rec_regs || rec_mem)) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"recordMem/recordRegs require mode=full\"");
        return -1;
    }
    int max_cap = mode == ADH_QTRACE_MODE_COMPACT ? ADH_QTRACE_COMPACT_MAX
                : mode == ADH_QTRACE_MODE_EDGE ? ADH_QTRACE_EDGE_MAX
                : mode == ADH_QTRACE_MODE_HEATMAP ? ADH_QTRACE_HEATMAP_MAX
                : (rec_regs ? ADH_QTRACE_FULL_REGS_MAX : ADH_QTRACE_FULL_MAX);
    if (!capacity) capacity = max_cap;
    if (budget < 1 || budget > ADH_QTRACE_BUDGET_MAX || time_ms < 1 || time_ms > ADH_QTRACE_TIME_MAX_MS ||
        capacity < 1 || capacity > max_cap) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"budget 1..%d, timeMs 1..%d, capacity 1..%d required\"",
                 ADH_QTRACE_BUDGET_MAX, ADH_QTRACE_TIME_MAX_MS, max_cap);
        return -1;
    }
    if (filter && filter->skip_insns > (unsigned long long)ADH_QTRACE_BUDGET_MAX) {
        snprintf(out, outsz, "\"ok\":false,\"error\":\"skipInsns must be 0..%d\"", ADH_QTRACE_BUDGET_MAX);
        return -1;
    }
    if(adh_trace_paged_begin_mode(mode,capacity,rec_regs,out,outsz))return -1;
    int result = trace_collect(func, args, argc, out, outsz, 1, budget, time_ms, capacity, filter);
    adh_trace_paged_end(result>=0);
    return result;
}

int adh_qbdi_trace_paged(void *func, const unsigned long long *args, int argc,
                         int budget, int time_ms, int capacity, char *out, int outsz) {
    return adh_qbdi_trace_paged_ex(func, args, argc, budget, time_ms, capacity, NULL, out, outsz);
}

// ---- ADH-03: One-shot armed hook-triggered paged trace -----------------------------------
// Captures real JNI/TLS/callee-saved live thread state directly into paged_store on the next
// hit of `target_addr` so million-scale VMP traces work on stateful functions without synthetic calls.
//
// Wedge-resilience (Wave-7C): if a traced target blocks inside an uninstrumented syscall/mutex or
// crash handler past `recordTimeMs`, QBDI callbacks stop firing. Tracking `started_ms`, `worker_tid`,
// and a per-run `generation` under `g_armed_meta_lock` lets `disarm(force=true)` (or automatic stale
// recovery after `recordTimeMs + ADH_QTRACE_STALE_GRACE_MS` / dead worker thread) cancel callbacks
// via `g_armed_live_gen` and detach abandoned buffers via `adh_trace_paged_abandon_if_id` with ZERO
// use-after-free and ZERO permanent bricking of the process's QBDI subsystem.
#define ADH_QTRACE_STALE_GRACE_MS 30000ULL

struct ArmedPagedTrace {
    int state; // 0=idle, 1=armed, 2=running, 3=done
    uint64_t target_addr;
    unsigned long long trace_id;
    unsigned long long generation;
    unsigned long long started_ms;
    int worker_tid;
    int budget;
    int time_ms;
    int capacity;
    adh_trace_filter_t filter;
    int ok;
    int count;
    char receipt[1024];
};
struct ArmedRunSnap {
    unsigned long long trace_id;
    unsigned long long generation;
    int budget;
    int time_ms;
    int capacity;
    adh_trace_filter_t filter;
    struct QInsn *insns;
    struct QRegs *regs_out;
    uint64_t *compact_out;
    struct QEdge *edges_out;
    struct QHeatmapEntry *heatmap_out;
};
static struct ArmedPagedTrace g_armed_paged;
static pthread_mutex_t g_armed_meta_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long g_armed_gen_seq = 0;
static unsigned int g_armed_abandoned_count = 0;

static int armed_worker_alive(int tid) {
    if (tid <= 0) return 0;
    if (syscall(__NR_tgkill, getpid(), tid, 0) == 0) return 1;
    return errno != ESRCH;
}

int adh_qbdi_armed_busy(void) {
    int st = __atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE);
    return (st == 1 || st == 2) ? 1 : 0;
}

int adh_qbdi_status(char *out, int outsz) {
    int has_fd = (__atomic_load_n(&g_qbdi_source_fd, __ATOMIC_ACQUIRE) >= 0) ? 1 : 0;
    void *h = dlopen("libQBDI.so", RTLD_LAZY | RTLD_NOLOAD);
    int loaded = (h != NULL) ? 1 : 0;
    if (h) (void)dlclose(h);
    int ready = (has_fd || loaded) ? 1 : 0;
    pthread_mutex_lock(&g_armed_meta_lock);
    int st = g_armed_paged.state;
    unsigned long long tid = st ? g_armed_paged.trace_id : 0ULL;
    uint64_t target = st ? g_armed_paged.target_addr : 0ULL;
    unsigned long long started_ms = (st == 2) ? g_armed_paged.started_ms : 0ULL;
    int tbudget = (st == 2) ? g_armed_paged.time_ms : 0;
    int wtid = (st == 2) ? g_armed_paged.worker_tid : 0;
    unsigned int abandoned = g_armed_abandoned_count;
    pthread_mutex_unlock(&g_armed_meta_lock);
    const char *st_name = st == 1 ? "armed" : st == 2 ? "running" : st == 3 ? "ready" : "idle";
    const char *src = loaded ? "already-loaded" : has_fd ? "zygisk-memfd" : "unavailable";
    unsigned long long now = monotonic_ms();
    unsigned long long elapsed = (st == 2 && started_ms > 0 && now >= started_ms) ? (now - started_ms) : 0ULL;
    snprintf(out, (size_t)outsz,
             "\"ok\":true,\"qbdiReady\":%s,\"hasSourceFd\":%s,\"alreadyLoaded\":%s,\"source\":\"%s\","
             "\"armedState\":\"%s\",\"armedTraceId\":%llu,\"armedTarget\":\"0x%llx\","
             "\"armedElapsedMs\":%llu,\"armedTimeBudgetMs\":%d,\"armedWorkerTid\":%d,\"abandonedCount\":%u",
             ready ? "true" : "false", has_fd ? "true" : "false", loaded ? "true" : "false", src,
             st_name, tid, (unsigned long long)target, elapsed, tbudget, wtid, abandoned);
    return ready;
}

static void publish_armed_result(unsigned long long gen, int ok, int count, const char *receipt_text) {
    pthread_mutex_lock(&g_armed_meta_lock);
    if (g_armed_paged.state == 2 && g_armed_paged.generation == gen) {
        g_paged_count = count;
        snprintf(g_armed_paged.receipt, sizeof(g_armed_paged.receipt), "%s", receipt_text ? receipt_text : "");
        g_armed_paged.count = count;
        g_armed_paged.ok = ok;
        __atomic_store_n(&g_armed_paged.state, 3, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_armed_meta_lock);
}

__attribute__((noinline))
static int run_armed_paged_impl(uint64_t pc, uint64_t instrument_hint, const uint64_t gpr[24],
                                const struct ArmedRunSnap *snap,
                                uint8_t *real_guest_area, size_t guest_area_sz) {
    char apierr[128] = "";
    char receipt_buf[1024] = "";
    const struct QbdiApi *api = shared_tv_api(apierr, sizeof(apierr));
    struct ExecMap *map __attribute__((cleanup(exec_map_release))) = exec_map_for((unsigned long long)pc);
    if (!api || !map || map->n == 0) {
        snprintf(receipt_buf, sizeof(receipt_buf),
                 "\"ok\":false,\"error\":\"%s\"", apierr[0] ? apierr : "exec map unavailable");
        publish_armed_result(snap->generation, 0, 0, receipt_buf);
        return 1;
    }
    VMInstanceRef vm = NULL;
    api->initVM(&vm, NULL, NULL, (Options)0);
    GPRState *st = vm ? api->getGPRState(vm) : NULL;
    const int used_real_stack = (real_guest_area != NULL && guest_area_sz >= ADH_QTRACE_REAL_GUEST_MIN) ? 1 : 0;
    uint8_t *stack = NULL;
    if (!vm || !st || (!used_real_stack && (!api->allocateVirtualStack(st, 0x100000, &stack) || !stack))) {
        if (stack) api->alignedFree(stack);
        if (vm) api->terminateVM(vm);
        snprintf(receipt_buf, sizeof(receipt_buf),
                 "\"ok\":false,\"error\":\"armed paged trace VM init failed\"");
        publish_armed_result(snap->generation, 0, 0, receipt_buf);
        return 1;
    }
    if (used_real_stack) {
        st->sp = (rword)(((uintptr_t)real_guest_area + guest_area_sz - 64u) & ~(uintptr_t)15u);
    }
    instrument_addr_or_range(api, vm, map, pc);
    if (instrument_hint && instrument_hint != pc) instrument_addr_or_range(api, vm, map, instrument_hint);
    for (int i = 0; i < snap->filter.instrument_range_count && i < ADH_QTRACE_MAX_PC_RANGES; i++) {
        if (snap->filter.instrument_ranges[i].hi > snap->filter.instrument_ranges[i].lo) {
            api->addInstrumentedRange(vm, (rword)snap->filter.instrument_ranges[i].lo,
                                      (rword)snap->filter.instrument_ranges[i].hi);
        }
    }
    // Seed live GPRs and copy bounded stack frame with full x0..x28 stack-pointer relocation (ADH-04)
    st->x0 = (rword)gpr[0]; st->x1 = (rword)gpr[1]; st->x2 = (rword)gpr[2]; st->x3 = (rword)gpr[3];
    st->x4 = (rword)gpr[4]; st->x5 = (rword)gpr[5]; st->x6 = (rword)gpr[6]; st->x7 = (rword)gpr[7];
    st->x8 = (rword)gpr[8]; st->x18 = (rword)seed_live_x18(gpr[11]);
    st->x19 = (rword)gpr[12]; st->x20 = (rword)gpr[13]; st->x21 = (rword)gpr[14]; st->x22 = (rword)gpr[15];
    st->x23 = (rword)gpr[16]; st->x24 = (rword)gpr[17]; st->x25 = (rword)gpr[18]; st->x26 = (rword)gpr[19];
    st->x27 = (rword)gpr[20]; st->x28 = (rword)gpr[21]; st->x9 = (rword)gpr[22];
    st->x29 = (rword)gpr[9]; st->lr = (rword)gpr[10]; st->nzcv = 0; st->pc = (rword)pc;
    if (gpr[23] != ADH_QTRACE_GPR_UNKNOWN) {
        const uint64_t source_sp = gpr[23];
        unsigned long long source_end = 0;
        const size_t cap_s = used_real_stack ? ADH_QTRACE_REAL_COPY_CAP : 0x40000u;
        if (!(source_sp & 15) && adh_mem_region_end(source_sp, &source_end) && source_end > source_sp) {
            size_t avail = (size_t)(source_end - source_sp);
            size_t copied = avail < cap_s ? avail : cap_s;
            size_t top_slot = ((copied + 15u) & ~(size_t)15u) < 64u ? 64u : ((copied + 15u) & ~(size_t)15u);
            const uintptr_t guest_sp = used_real_stack
                ? (((uintptr_t)real_guest_area + guest_area_sz - top_slot) & ~(uintptr_t)15u)
                : (((uintptr_t)stack + 0x80000u) & ~(uintptr_t)15u);
            if (adh_mem_pread((void *)guest_sp, copied, source_sp) == (ssize_t)copied) {
                st->sp = (rword)guest_sp;
                if (!gpr_contains_current_jni_env(st)) {
                    if (gpr[9] >= source_sp && gpr[9] < source_sp + copied) {
                        st->x29 = (rword)(guest_sp + (uintptr_t)(gpr[9] - source_sp));
                    }
                    relocate_stack_gprs(st, source_sp, copied, guest_sp);
                }
            }
        }
    }

    struct RunCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.api = api;
    ctx.map = map;
    ctx.budget = snap->budget;
    ctx.raw_stop_pc = (unsigned long long)gpr[10];
    ctx.stop_pc = (unsigned long long)strip_pac_addr(gpr[10]);
    ctx.guest_stack_lo = used_real_stack ? (uintptr_t)real_guest_area : (uintptr_t)stack;
    ctx.cancel_gen = snap->generation;
    ctx.deadline_ms = monotonic_ms() + (unsigned long long)snap->time_ms;
    ctx.trace_mode = snap->filter.trace_mode;
    ctx.insns = snap->insns;
    ctx.regs_out = (ctx.trace_mode == ADH_QTRACE_MODE_FULL && snap->filter.record_regs) ? snap->regs_out : NULL;
    ctx.compact_out = (ctx.trace_mode == ADH_QTRACE_MODE_COMPACT) ? snap->compact_out : NULL;
    ctx.edges_out = (ctx.trace_mode == ADH_QTRACE_MODE_EDGE) ? snap->edges_out : NULL;
    ctx.heatmap_out = (ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP) ? snap->heatmap_out : NULL;
    ctx.max_insns = snap->capacity;
    ctx.last_rec_idx = -1;
    ctx.record_mem = (ctx.trace_mode == ADH_QTRACE_MODE_FULL && snap->filter.record_mem) ? 1 : 0;
    ctx.record_regs = (ctx.regs_out != NULL) ? 1 : 0;
    ctx.skip_insns = snap->filter.skip_insns;
    ctx.only_pc_count = snap->filter.only_pc_count;
    if (ctx.only_pc_count > 0) memcpy(ctx.only_pcs, snap->filter.only_pcs, (size_t)ctx.only_pc_count * sizeof(ctx.only_pcs[0]));
    ctx.pc_range_count = snap->filter.pc_range_count;
    if (ctx.pc_range_count > 0) memcpy(ctx.pc_ranges, snap->filter.pc_ranges, (size_t)ctx.pc_range_count * sizeof(ctx.pc_ranges[0]));

    int cb_ok = 0;
    if ((ctx.trace_mode == ADH_QTRACE_MODE_EDGE || ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP) &&
        ctx.only_pc_count == 0 && ctx.pc_range_count == 0 && api->addVMEventCB) {
        cb_ok = (api->addVMEventCB(vm, QBDI_BASIC_BLOCK_ENTRY, qbdi_bb_edge_or_heatmap_cb, &ctx) != QBDI_INVALID_EVENTID);
    } else if (ctx.only_pc_count > 0 && ctx.pc_range_count == 0 && !ctx.record_mem &&
               api->addCodeAddrCB && api->addVMEventCB) {
        cb_ok = (api->addVMEventCB(vm, QBDI_BASIC_BLOCK_ENTRY, qbdi_bb_guard_cb, &ctx) != QBDI_INVALID_EVENTID);
        for (int i = 0; cb_ok && i < ctx.only_pc_count; i++) {
            cb_ok = (api->addCodeAddrCB(vm, (rword)ctx.only_pcs[i], QBDI_PREINST, qbdi_only_pc_cb, &ctx, 0) != QBDI_INVALID_EVENTID);
        }
    } else {
        cb_ok = (api->addCodeCB(vm, QBDI_PREINST, qbdi_insn_cb, &ctx, 0) != QBDI_INVALID_EVENTID);
        if (cb_ok && ctx.record_mem && api->recordMemoryAccess && api->getInstMemoryAccess) {
            cb_ok = api->recordMemoryAccess(vm, QBDI_MEMORY_READ_WRITE) &&
                    (api->addCodeCB(vm, QBDI_POSTINST, qbdi_post_mem_cb, &ctx, 0) != QBDI_INVALID_EVENTID);
        }
    }
    if (cb_ok && api->addVMEventCB) {
        if (api->addVMEventCB(vm, QBDI_EXEC_TRANSFER_CALL, qbdi_exec_transfer_cb, &ctx) == QBDI_INVALID_EVENTID) {
            cb_ok = 0;
        }
    }
    bool ran = false;
    if (cb_ok) {
        const rword run_stop = (ctx.stop_pc && ctx.stop_pc != pc) ? (rword)ctx.stop_pc : (rword)0;
        t_qbdi_depth++;
        ran = api->run(vm, (rword)pc, run_stop);
        t_qbdi_depth--;
    }
    uint64_t endpc = strip_pac_addr((uint64_t)st->pc);
    if (ctx.stop_pc && endpc == ctx.stop_pc) ctx.returned = 1;
    uint64_t ret = (uint64_t)st->x0;
    if (stack) api->alignedFree(stack);
    api->terminateVM(vm);

    int n = (ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP && ctx.heatmap_out)
          ? heatmap_compact_and_sort(ctx.heatmap_out, snap->capacity)
          : ctx.n_insns;
    const char *mode_str = ctx.trace_mode == ADH_QTRACE_MODE_COMPACT ? "compact"
                         : ctx.trace_mode == ADH_QTRACE_MODE_EDGE ? "edge"
                         : ctx.trace_mode == ADH_QTRACE_MODE_HEATMAP ? "heatmap" : "full";
    const char *stop_reason = ctx.cancelled ? "cancelled"
                             : ctx.runaway ? "ran-away"
                             : ctx.time_hit ? "time-budget"
                             : ctx.budget_hit ? "instruction-budget"
                             : ctx.cap_hit ? "record-cap"
                             : ctx.left_range ? "left-range"
                             : !ran || ctx.seen == 0 ? "did-not-run"
                             : ctx.capped ? "completed-truncated"
                             : "completed";
    int retval_valid = ran && ctx.seen > 0 && !ctx.cancelled && !ctx.runaway && !ctx.budget_hit && !ctx.time_hit && !ctx.cap_hit && !ctx.left_range;
    snprintf(receipt_buf, sizeof(receipt_buf),
        "\"ok\":%s,\"traceId\":%llu,\"mode\":\"%s\",\"binaryRead\":true,\"execution\":\"next-hit-hook\",\"virtualStack\":%s,\"realStack\":%s,"
        "\"coverage\":\"instrumented-module\",\"complete\":%s,\"retval\":%llu,\"retvalHex\":\"0x%llx\",\"retvalValid\":%s,"
        "\"stopReason\":\"%s\",\"stopPc\":\"0x%llx\",\"budget\":%d,\"timeBudgetMs\":%d,"
        "\"count\":%d,\"seen\":%llu,\"skipped\":%llu,\"filtered\":%llu,\"recordMem\":%s,\"recordRegs\":%s,"
        "\"cap\":%d,\"truncated\":%s,\"textTruncatedCount\":%d",
        ctx.seen ? "true" : "false", snap->trace_id, mode_str,
        used_real_stack ? "false" : "true", used_real_stack ? "true" : "false",
        retval_valid && !ctx.capped && !ctx.text_clipped ? "true" : "false",
        (unsigned long long)ret, (unsigned long long)ret, retval_valid ? "true" : "false", stop_reason,
        ctx.runaway ? ctx.runaway_pc : ctx.left_range ? ctx.left_pc : ctx.returned ? ctx.stop_pc : ctx.last_pc,
        snap->budget, snap->time_ms, n, ctx.seen,
        ctx.skipped, ctx.filtered, ctx.record_mem ? "true" : "false", ctx.record_regs ? "true" : "false",
        snap->capacity, ctx.capped ? "true" : "false", ctx.text_clipped);
    publish_armed_result(snap->generation, ctx.seen > 0 ? 1 : 0, n, receipt_buf);
    return 1;
}

int adh_qbdi_try_run_armed_paged(uint64_t hook_target, uint64_t pc, uint64_t instrument_hint,
                                 const uint64_t gpr[24]) {
    if (__atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE) != 1) return 0;
    pthread_mutex_lock(&g_armed_meta_lock);
    if (g_armed_paged.state != 1 ||
        (g_armed_paged.target_addr != 0 && g_armed_paged.target_addr != hook_target && g_armed_paged.target_addr != pc)) {
        pthread_mutex_unlock(&g_armed_meta_lock);
        return 0;
    }
    struct ArmedRunSnap snap;
    memset(&snap, 0, sizeof(snap));
    snap.trace_id = g_armed_paged.trace_id;
    snap.generation = g_armed_paged.generation;
    snap.budget = g_armed_paged.budget;
    snap.time_ms = g_armed_paged.time_ms;
    snap.capacity = g_armed_paged.capacity;
    snap.filter = g_armed_paged.filter;
    snap.insns = g_paged;
    snap.regs_out = adh_trace_paged_regs;
    snap.compact_out = adh_trace_paged_compact;
    snap.edges_out = adh_trace_paged_edges;
    snap.heatmap_out = adh_trace_paged_heatmap;
    g_armed_paged.started_ms = monotonic_ms();
    g_armed_paged.worker_tid = (int)syscall(__NR_gettid);
    __atomic_store_n(&g_armed_paged.state, 2, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_armed_meta_lock);

    if (t_qbdi_depth || !gpr || !pc) {
        publish_armed_result(snap.generation, 0, 0,
                             "\"ok\":false,\"error\":\"armed paged trace skipped (reentrant or invalid context)\"");
        return 1;
    }
    volatile uintptr_t anchor = 0;
    size_t guest_area_sz = compute_real_guest_stack_size((uintptr_t)&anchor);
    if (guest_area_sz > 0) {
        uint8_t *real_guest_area = (uint8_t *)alloca(guest_area_sz);
        __asm__ volatile("" : "+r"(real_guest_area) :: "memory");
        int rv = run_armed_paged_impl(pc, instrument_hint, gpr, &snap, real_guest_area, guest_area_sz);
        __asm__ volatile("" : "+r"(rv) :: "memory");
        return rv;
    }
    return run_armed_paged_impl(pc, instrument_hint, gpr, &snap, NULL, 0);
}

static int validate_and_begin_armed_paged(uint64_t target_addr, int budget, int record_time_ms,
                                          int capacity, const adh_trace_filter_t *filter,
                                          int *eff_budget, int *eff_record_ms, int *eff_cap,
                                          const char **mode_name_out, char *out, int outsz) {
    if (!target_addr) {
        snprintf(out, (size_t)outsz, "\"ok\":false,\"error\":\"next_hit requires resolved target address\"");
        return -1;
    }
    if (!budget) budget = ADH_QTRACE_BUDGET;
    if (record_time_ms <= 0) record_time_ms = 4000;
    int mode = filter ? filter->trace_mode : ADH_QTRACE_MODE_FULL;
    int rec_regs = filter && filter->record_regs ? 1 : 0;
    int max_cap = mode == ADH_QTRACE_MODE_COMPACT ? ADH_QTRACE_COMPACT_MAX
                : mode == ADH_QTRACE_MODE_EDGE ? ADH_QTRACE_EDGE_MAX
                : mode == ADH_QTRACE_MODE_HEATMAP ? ADH_QTRACE_HEATMAP_MAX
                : (rec_regs ? ADH_QTRACE_FULL_REGS_MAX : ADH_QTRACE_FULL_MAX);
    if (!capacity) capacity = max_cap;
    if (budget < 1 || budget > ADH_QTRACE_BUDGET_MAX ||
        record_time_ms < 1 || record_time_ms > ADH_QTRACE_TIME_MAX_MS ||
        capacity < 1 || capacity > max_cap) {
        snprintf(out, (size_t)outsz, "\"ok\":false,\"error\":\"budget/recordTimeMs/capacity out of bounds\"");
        return -1;
    }
    if (mode != ADH_QTRACE_MODE_FULL && (rec_regs || (filter && filter->record_mem))) {
        snprintf(out, (size_t)outsz, "\"ok\":false,\"error\":\"recordMem/recordRegs require mode=full\"");
        return -1;
    }
    // Fail fast at arm time if libQBDI.so is unavailable (rather than arming and failing on hit).
    char apierr[256] = "";
    if (!shared_tv_api(apierr, sizeof(apierr))) {
        char errj[320];
        json_escape(apierr[0] ? apierr : "libQBDI.so unavailable", errj, sizeof(errj));
        snprintf(out, (size_t)outsz, "\"ok\":false,\"error\":\"%s\"", errj);
        return -1;
    }
    if (adh_trace_paged_begin_mode(mode, capacity, rec_regs, out, outsz)) return -1;
    *eff_budget = budget;
    *eff_record_ms = record_time_ms;
    *eff_cap = capacity;
    *mode_name_out = mode == ADH_QTRACE_MODE_COMPACT ? "compact"
                   : mode == ADH_QTRACE_MODE_EDGE ? "edge"
                   : mode == ADH_QTRACE_MODE_HEATMAP ? "heatmap" : "full";
    return 0;
}

int adh_qbdi_arm_next_hit_paged(uint64_t target_addr, int budget, int record_time_ms, int capacity,
                                const adh_trace_filter_t *filter, char *out, int outsz) {
    pthread_mutex_lock(&g_armed_meta_lock);
    int st = g_armed_paged.state;
    unsigned long long cur_tid = g_armed_paged.trace_id;
    unsigned long long started_ms = g_armed_paged.started_ms;
    int cur_budget_ms = g_armed_paged.time_ms;
    int wtid = g_armed_paged.worker_tid;
    pthread_mutex_unlock(&g_armed_meta_lock);
    if (st == 1) {
        snprintf(out, (size_t)outsz,
                 "\"ok\":false,\"error\":\"next_hit trace already armed (traceId=%llu); collect or disarm first\"",
                 cur_tid);
        return -1;
    }
    if (st == 2) {
        unsigned long long now = monotonic_ms();
        unsigned long long elapsed = (started_ms > 0 && now >= started_ms) ? (now - started_ms) : 0ULL;
        snprintf(out, (size_t)outsz,
                 "\"ok\":false,\"state\":\"running\",\"traceId\":%llu,\"workerTid\":%d,\"elapsedMs\":%llu,\"timeBudgetMs\":%d,"
                 "\"error\":\"next_hit trace already running (traceId=%llu, tid=%d, elapsed=%llums, budget=%dms); collect or call trace_session(action=\\\"disarm\\\", force=true) to detach wedged trace\"",
                 cur_tid, wtid, elapsed, cur_budget_ms, cur_tid, wtid, elapsed, cur_budget_ms);
        return -1;
    }
    if (st == 3) {
        snprintf(out, (size_t)outsz,
                 "\"ok\":false,\"error\":\"previous next_hit trace is ready (traceId=%llu); collect or disarm first\"",
                 cur_tid);
        return -1;
    }
    int eff_budget = 0, eff_record_ms = 0, eff_cap = 0;
    const char *mode_name = "full";
    if (validate_and_begin_armed_paged(target_addr, budget, record_time_ms, capacity, filter,
                                       &eff_budget, &eff_record_ms, &eff_cap, &mode_name, out, outsz)) {
        return -1;
    }
    pthread_mutex_lock(&g_armed_meta_lock);
    memset(&g_armed_paged, 0, sizeof(g_armed_paged));
    unsigned long long gen = ++g_armed_gen_seq;
    if (gen == 0) gen = ++g_armed_gen_seq;
    g_armed_paged.target_addr = target_addr;
    g_armed_paged.trace_id = g_paged_id;
    g_armed_paged.generation = gen;
    g_armed_paged.budget = eff_budget;
    g_armed_paged.time_ms = eff_record_ms;
    g_armed_paged.capacity = eff_cap;
    if (filter) g_armed_paged.filter = *filter;
    __atomic_store_n(&g_armed_live_gen, gen, __ATOMIC_RELEASE);
    __atomic_store_n(&g_armed_paged.state, 1, __ATOMIC_RELEASE);
    unsigned long long armed_tid = g_armed_paged.trace_id;
    pthread_mutex_unlock(&g_armed_meta_lock);
    // Keep the allocated paged store alive and unlock paged_lock; adh_qbdi_armed_busy() protects
    // the active buffers while state is armed(1) or running(2) so commands/java_call never deadlock.
    adh_trace_paged_end(1);
    snprintf(out, (size_t)outsz,
             "\"ok\":true,\"armed\":true,\"state\":\"armed\",\"traceId\":%llu,\"targetAddr\":\"0x%llx\","
             "\"mode\":\"%s\",\"budget\":%d,\"recordTimeMs\":%d,\"capacity\":%d",
             armed_tid, (unsigned long long)target_addr,
             mode_name, eff_budget, eff_record_ms, eff_cap);
    return 0;
}

int adh_qbdi_poll_next_hit_paged(int wait_ms, char *out, int outsz) {
    if (wait_ms < 0) wait_ms = 0;
    if (wait_ms > 5000) wait_ms = 5000;
    if (wait_ms > 0) {
        unsigned long long deadline = monotonic_ms() + (unsigned long long)wait_ms;
        while (monotonic_ms() < deadline) {
            int st = __atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE);
            if (st != 1 && st != 2) break;
            struct timespec ts = { 0, 5000000 };
            nanosleep(&ts, NULL);
        }
    }
    pthread_mutex_lock(&g_armed_meta_lock);
    int st = g_armed_paged.state;
    if (st == 0) {
        pthread_mutex_unlock(&g_armed_meta_lock);
        snprintf(out, (size_t)outsz, "\"ok\":true,\"ready\":false,\"state\":\"idle\"");
        return 0;
    }
    if (st == 1) {
        unsigned long long tid = g_armed_paged.trace_id;
        uint64_t taddr = g_armed_paged.target_addr;
        pthread_mutex_unlock(&g_armed_meta_lock);
        snprintf(out, (size_t)outsz,
                 "\"ok\":true,\"ready\":false,\"state\":\"armed\",\"traceId\":%llu,\"targetAddr\":\"0x%llx\"",
                 tid, (unsigned long long)taddr);
        return 0;
    }
    if (st == 2) {
        unsigned long long tid = g_armed_paged.trace_id;
        uint64_t taddr = g_armed_paged.target_addr;
        unsigned long long started_ms = g_armed_paged.started_ms;
        int tbudget = g_armed_paged.time_ms;
        int wtid = g_armed_paged.worker_tid;
        pthread_mutex_unlock(&g_armed_meta_lock);
        unsigned long long now = monotonic_ms();
        unsigned long long elapsed = (started_ms > 0 && now >= started_ms) ? (now - started_ms) : 0ULL;
        int alive = armed_worker_alive(wtid);
        int stalled = (!alive || elapsed > (unsigned long long)tbudget + 5000ULL) ? 1 : 0;
        snprintf(out, (size_t)outsz,
                 "\"ok\":true,\"ready\":false,\"state\":\"running\",\"traceId\":%llu,\"targetAddr\":\"0x%llx\","
                 "\"workerTid\":%d,\"workerAlive\":%s,\"elapsedMs\":%llu,\"timeBudgetMs\":%d,\"stalled\":%s",
                 tid, (unsigned long long)taddr, wtid, alive ? "true" : "false",
                 elapsed, tbudget, stalled ? "true" : "false");
        return 0;
    }
    int ok = g_armed_paged.ok;
    int cnt = g_armed_paged.count;
    unsigned long long tid = g_armed_paged.trace_id;
    char receipt_copy[1024];
    snprintf(receipt_copy, sizeof(receipt_copy), "%s", g_armed_paged.receipt);
    __atomic_store_n(&g_armed_live_gen, 0ULL, __ATOMIC_RELEASE);
    g_armed_paged.generation = 0;
    __atomic_store_n(&g_armed_paged.state, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_armed_meta_lock);
    snprintf(out, (size_t)outsz, "%s,\"ready\":true,\"state\":\"ready\"", receipt_copy);
    if (!ok) adh_trace_paged_discard_if_id(tid);
    return ok ? cnt : -1;
}

int adh_qbdi_disarm_next_hit_paged_ex(int force, char *out, int outsz) {
    // Immediately signal any active QBDI callback on the target thread to stop cleanly.
    __atomic_store_n(&g_armed_live_gen, 0ULL, __ATOMIC_RELEASE);
    int cur = __atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE);
    if (cur == 2) {
        unsigned long long wait_lim = force ? 1000ULL : 5000ULL;
        unsigned long long deadline = monotonic_ms() + wait_lim;
        while (__atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE) == 2 && monotonic_ms() < deadline) {
            struct timespec ts = { 0, 5000000 };
            nanosleep(&ts, NULL);
        }
    }
    pthread_mutex_lock(&g_armed_meta_lock);
    int st = g_armed_paged.state;
    if (st == 0) {
        pthread_mutex_unlock(&g_armed_meta_lock);
        snprintf(out, (size_t)outsz, "\"ok\":true,\"disarmed\":false,\"state\":\"idle\"");
        return 0;
    }
    if (st == 1 || st == 3) {
        unsigned long long tid = g_armed_paged.trace_id;
        int was_ready = (st == 3) ? 1 : 0;
        g_armed_paged.generation = 0;
        g_armed_paged.worker_tid = 0;
        g_armed_paged.started_ms = 0;
        __atomic_store_n(&g_armed_paged.state, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_armed_meta_lock);
        adh_trace_paged_discard_if_id(tid);
        snprintf(out, (size_t)outsz,
                 "\"ok\":true,\"disarmed\":true,\"state\":\"idle\"%s,\"traceId\":%llu",
                 was_ready ? ",\"wasReady\":true" : "", tid);
        return 0;
    }
    // st == 2: still running after cancellation wait.
    unsigned long long tid = g_armed_paged.trace_id;
    unsigned long long started_ms = g_armed_paged.started_ms;
    int tbudget = g_armed_paged.time_ms;
    int wtid = g_armed_paged.worker_tid;
    unsigned long long now = monotonic_ms();
    unsigned long long elapsed = (started_ms > 0 && now >= started_ms) ? (now - started_ms) : 0ULL;
    int alive = armed_worker_alive(wtid);
    int stale = (!alive || elapsed >= (unsigned long long)tbudget + ADH_QTRACE_STALE_GRACE_MS) ? 1 : 0;
    if (!force && !stale) {
        pthread_mutex_unlock(&g_armed_meta_lock);
        snprintf(out, (size_t)outsz,
                 "\"ok\":false,\"state\":\"running\",\"traceId\":%llu,\"workerTid\":%d,\"elapsedMs\":%llu,\"timeBudgetMs\":%d,"
                 "\"error\":\"armed trace is still executing on target thread (tid=%d, elapsed=%llums, budget=%dms); retry with force:true to detach and recover QBDI\"",
                 tid, wtid, elapsed, tbudget, wtid, elapsed, tbudget);
        return -1;
    }
    g_armed_paged.generation = 0;
    g_armed_paged.worker_tid = 0;
    g_armed_paged.started_ms = 0;
    g_armed_abandoned_count++;
    __atomic_store_n(&g_armed_paged.state, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_armed_meta_lock);
    // Free buffers ONLY when worker thread is provably dead (ESRCH); otherwise detach without UAF.
    adh_trace_paged_abandon_if_id(tid, !alive);
    snprintf(out, (size_t)outsz,
             "\"ok\":true,\"disarmed\":true,\"forced\":%s,\"staleAutoRecovered\":%s,\"abandoned\":true,"
             "\"workerAlive\":%s,\"state\":\"idle\",\"wasRunning\":true,\"traceId\":%llu,\"workerTid\":%d,\"elapsedMs\":%llu,\"timeBudgetMs\":%d",
             force ? "true" : "false", (!force && stale) ? "true" : "false",
             alive ? "true" : "false", tid, wtid, elapsed, tbudget);
    return 0;
}

int adh_qbdi_disarm_next_hit_paged(char *out, int outsz) {
    return adh_qbdi_disarm_next_hit_paged_ex(0, out, outsz);
}

int adh_qbdi_trace_next_hit_paged(uint64_t target_addr, int budget, int time_ms, int record_time_ms,
                                  int capacity, const adh_trace_filter_t *filter, char *out, int outsz) {
    if (!time_ms) time_ms = 5000;
    if (time_ms < 1 || time_ms > ADH_QTRACE_TIME_MAX_MS) {
        snprintf(out, (size_t)outsz, "\"ok\":false,\"error\":\"timeMs out of bounds\"");
        return -1;
    }
    int default_rec_ms = record_time_ms > 0 ? record_time_ms : (time_ms < 4000 ? time_ms : 4000);
    int eff_budget = 0, eff_record_ms = 0, eff_cap = 0;
    const char *mode_name = "full";
    if (validate_and_begin_armed_paged(target_addr, budget, default_rec_ms, capacity, filter,
                                       &eff_budget, &eff_record_ms, &eff_cap, &mode_name, out, outsz)) {
        return -1;
    }
    (void)mode_name;
    pthread_mutex_lock(&g_armed_meta_lock);
    memset(&g_armed_paged, 0, sizeof(g_armed_paged));
    unsigned long long gen = ++g_armed_gen_seq;
    if (gen == 0) gen = ++g_armed_gen_seq;
    g_armed_paged.target_addr = target_addr;
    g_armed_paged.trace_id = g_paged_id;
    g_armed_paged.generation = gen;
    g_armed_paged.budget = eff_budget;
    g_armed_paged.time_ms = eff_record_ms;
    g_armed_paged.capacity = eff_cap;
    if (filter) g_armed_paged.filter = *filter;
    __atomic_store_n(&g_armed_live_gen, gen, __ATOMIC_RELEASE);
    __atomic_store_n(&g_armed_paged.state, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_armed_meta_lock);

    // Wait up to `time_ms` for an already-installed native hook on `target_addr` to fire once.
    unsigned long long deadline = monotonic_ms() + (unsigned long long)time_ms;
    while (monotonic_ms() < deadline) {
        if (__atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE) == 3) break;
        struct timespec ts = { 0, 5000000 }; // 5ms poll
        nanosleep(&ts, NULL);
    }
    // Disarm safely under g_armed_meta_lock.
    pthread_mutex_lock(&g_armed_meta_lock);
    if (g_armed_paged.state == 1) {
        __atomic_store_n(&g_armed_live_gen, 0ULL, __ATOMIC_RELEASE);
        g_armed_paged.generation = 0;
        __atomic_store_n(&g_armed_paged.state, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_armed_meta_lock);
        adh_trace_paged_end(0);
        snprintf(out, (size_t)outsz,
                 "\"ok\":false,\"error\":\"trigger=next_hit timed out after %dms waiting for hook hit at 0x%llx (install native_hook on target first or use non-blocking trace_session action=arm -> trigger -> action=collect)\"",
                 time_ms, (unsigned long long)target_addr);
        return -1;
    }
    pthread_mutex_unlock(&g_armed_meta_lock);

    // Bounded wait if currently running (state == 2): never spin forever on the command thread!
    unsigned long long run_deadline = monotonic_ms() + (unsigned long long)eff_record_ms + 5000ULL;
    while (__atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE) == 2 && monotonic_ms() < run_deadline) {
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
    }
    if (__atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE) == 2) {
        __atomic_store_n(&g_armed_live_gen, 0ULL, __ATOMIC_RELEASE);
        unsigned long long cancel_deadline = monotonic_ms() + 1000ULL;
        while (__atomic_load_n(&g_armed_paged.state, __ATOMIC_ACQUIRE) == 2 && monotonic_ms() < cancel_deadline) {
            struct timespec ts = { 0, 5000000 };
            nanosleep(&ts, NULL);
        }
    }
    pthread_mutex_lock(&g_armed_meta_lock);
    if (g_armed_paged.state == 2) {
        int wtid = g_armed_paged.worker_tid;
        unsigned long long started_ms = g_armed_paged.started_ms;
        unsigned long long now = monotonic_ms();
        unsigned long long elapsed = (started_ms > 0 && now >= started_ms) ? (now - started_ms) : 0ULL;
        int alive = armed_worker_alive(wtid);
        g_armed_paged.generation = 0;
        g_armed_paged.worker_tid = 0;
        g_armed_paged.started_ms = 0;
        g_armed_abandoned_count++;
        __atomic_store_n(&g_armed_paged.state, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_armed_meta_lock);
        adh_trace_paged_end_abandoned(!alive);
        snprintf(out, (size_t)outsz,
                 "\"ok\":false,\"abandoned\":true,\"workerTid\":%d,\"elapsedMs\":%llu,\"timeBudgetMs\":%d,"
                 "\"error\":\"trigger=next_hit worker thread (tid=%d) did not return within %llums (budget %dms); detached safely so QBDI remains usable\"",
                 wtid, elapsed, eff_record_ms, wtid, elapsed, eff_record_ms);
        return -1;
    }
    int ok = g_armed_paged.ok;
    int cnt = g_armed_paged.count;
    char receipt_copy[1024];
    snprintf(receipt_copy, sizeof(receipt_copy), "%s", g_armed_paged.receipt);
    __atomic_store_n(&g_armed_live_gen, 0ULL, __ATOMIC_RELEASE);
    g_armed_paged.generation = 0;
    __atomic_store_n(&g_armed_paged.state, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_armed_meta_lock);
    snprintf(out, (size_t)outsz, "%s", receipt_copy);
    adh_trace_paged_end(ok ? 1 : 0);
    return ok ? cnt : -1;
}
