// mem_read.c — the agent's memory-read backend.
//
// Reading target memory through /proc/self/mem is the safe way to do it: an unmapped or
// non-resident page comes back as a short read or an error instead of a fault. But that fd is
// gated on the process being DUMPABLE: a target that calls prctl(PR_SET_DUMPABLE, 0) — which
// SecNeo/Bangcle and several other protectors do on startup — makes open("/proc/self/mem") fail
// with EACCES *even for the process itself*. Every ADH read path used to route through that fd,
// so on such a target read / search / magic-scan / dump / art_dexfiles all died at once with no
// way to tell why.
//
// The agent is already inside the address space, so it can read the bytes via non-faulting kernel
// interfaces: process_vm_readv/process_vm_writev(self) first, then /proc/self/mem pread/pwrite when
// those syscalls are refused. Target-thread paths (hook hits, TLS/file wrappers, in-hook traces)
// MUST use adh_mem_read_safe/adh_mem_write_safe: they never install or swap process SIGSEGV/SIGBUS
// handlers, so they cannot race ART's implicit null checks or a target's own crash handler; an
// unreadable pointer simply fails the capture/read cleanly. The old signal-guarded direct copy is
// retained only as a command-thread fallback (marked by adh_command_dispatch) for kernels/seccomp
// where process_vm_* is unavailable; it refuses to run on target threads.
//
// Backend selection is deliberately conservative: when /proc/self/mem can be opened, that is what
// command-thread reads use, byte-for-byte as before. The direct path only runs when the fd is
// refused, so targets that were fine continue to behave identically.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "agent_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <sys/uio.h>

static int g_mem_fd = -1;                 // cached /proc/self/mem, -1 = not usable
static int g_mem_open_errno = 0;          // why the last open failed (reported by compat_probe)
static pthread_mutex_t g_mem_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_mem_refs;
static pthread_once_t g_mem_key_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_mem_key;
static int g_mem_key_error;

// Forced direct read. A target that refuses /proc/self/mem cannot be reproduced on demand — on this
// ROM even prctl(PR_SET_DUMPABLE,0) leaves self-reads working — so the fallback was only ever tested
// on the one read path that has a per-call override (`via=direct`), leaving search / magic-scan /
// dump / art_dexfiles uncovered on the direct route. Forcing it here covers all of them at once:
// every call site already branches on `adh_mem_fd() >= 0`, so returning -1 puts the whole module on
// the direct path with no per-site change.
static int g_forced_direct = 0;

#define ADH_BACKEND_PROC_SELF_MEM 0
#define ADH_BACKEND_DIRECT        1

// "auto" (default) | "direct" (force) | "proc" (back to auto). Unknown values are rejected by the
// command layer; returns the effective mode name for the reply.
const char *adh_mem_set_backend(const char *name) {
    if (name && strcmp(name, "direct") == 0) __atomic_store_n(&g_forced_direct, 1, __ATOMIC_RELEASE);
    else if (name && (name[0] == 0 || strcmp(name, "auto") == 0 || strcmp(name, "proc") == 0)) __atomic_store_n(&g_forced_direct, 0, __ATOMIC_RELEASE);
    return adh_mem_backend_name();
}

int adh_mem_forced_direct(void) { return __atomic_load_n(&g_forced_direct, __ATOMIC_ACQUIRE); }

static int adh_mem_fd_acquire(void) {
    pthread_mutex_lock(&g_mem_lock);
    int fd = -1;
    if (!adh_mem_forced_direct()) {
        if (g_mem_fd < 0) {
            g_mem_fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
            if (g_mem_fd < 0) __atomic_store_n(&g_mem_open_errno, errno, __ATOMIC_RELEASE);
        }
        fd = g_mem_fd;
        if (fd >= 0) ++g_mem_refs;
    }
    pthread_mutex_unlock(&g_mem_lock);
    return fd;
}

static void adh_mem_fd_put(int fd) {
    if (fd < 0) return;
    pthread_mutex_lock(&g_mem_lock);
    if (fd == g_mem_fd && g_mem_refs && --g_mem_refs == 0) {
        close(g_mem_fd);
        g_mem_fd = -1;
    }
    pthread_mutex_unlock(&g_mem_lock);
}

static void adh_mem_fd_thread_exit(void *value) {
    if (value) adh_mem_fd_put((int)(uintptr_t)value - 1);
}
static void adh_mem_fd_make_key(void) {
    g_mem_key_error = pthread_key_create(&g_mem_key, adh_mem_fd_thread_exit);
}

// The cached fd, or -1. A failed open is NOT cached: if the target ever becomes dumpable again
// (e.g. a prctl round-trip), the cheap fd path comes back on its own.
int adh_mem_fd(void) {
    if (adh_mem_forced_direct()) return -1;
    pthread_once(&g_mem_key_once, adh_mem_fd_make_key);
    if (g_mem_key_error) return -1;
    void *value = pthread_getspecific(g_mem_key);
    if (value) return (int)(uintptr_t)value - 1;
    int fd = adh_mem_fd_acquire();
    if (fd >= 0 && pthread_setspecific(g_mem_key, (void *)((uintptr_t)fd + 1)) != 0) {
        adh_mem_fd_put(fd); return -1;
    }
    return fd;  // one lease per thread, including callers using raw pread(fd)
}

int adh_mem_backend(void) {
    int fd = adh_mem_fd_acquire();
    adh_mem_fd_put(fd);
    return fd >= 0 ? ADH_BACKEND_PROC_SELF_MEM : ADH_BACKEND_DIRECT;
}
const char *adh_mem_backend_name(void) {
    if (adh_mem_forced_direct()) return "direct(forced)";
    return adh_mem_backend() == ADH_BACKEND_PROC_SELF_MEM ? "proc-self-mem" : "direct";
}
// The errno from the last real open attempt. Deliberately does NOT re-probe when the direct route is
// forced, so the reported reason still describes why the fd route is unavailable.
int adh_mem_open_errno(void) {
    if (!adh_mem_forced_direct()) { int fd = adh_mem_fd_acquire(); adh_mem_fd_put(fd); }
    return __atomic_load_n(&g_mem_open_errno, __ATOMIC_ACQUIRE);
}

// Is `addr` inside a readable mapping? On success *end gets that mapping's end address.
// /proc/self/maps is sorted by address, so the first entry that starts past `addr` ends the search.
int adh_mem_region_end(unsigned long long addr, unsigned long long *end) {
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 0;
    // maps lists canonical ranges; a tagged heap pointer would sort past every of them.
    addr = adh_untag(addr);
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), m)) {
        char sa[64], ea[64], perms[8];
        if (sscanf(line, "%63[0-9a-f]-%63[0-9a-f] %7s", sa, ea, perms) < 3) continue;
        unsigned long long s = strtoull(sa, NULL, 16);
        unsigned long long e = strtoull(ea, NULL, 16);
        if (e <= s) continue;
        if (addr < s) break;                       // sorted: nothing later can contain addr
        if (addr < e) { found = (perms[0] == 'r'); if (found && end) *end = e; break; }
    }
    fclose(m);
    return found;
}

// ---- signal-guarded direct copy ---------------------------------------------------------
// A direct read of a bad page faults instead of returning an error. The guard turns that fault
// into a failed read for THIS thread only; a fault that is not ours (another thread, a real crash
// in the target) is handed straight back to whatever disposition was installed before us.
static pthread_mutex_t g_guard_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sigaction g_prev_segv, g_prev_bus;
static __thread sigjmp_buf *t_guard;
static __thread volatile sig_atomic_t t_guard_on;
// The signal-guarded fallback is allowed ONLY while a command handler is running on this thread.
// Target-thread hook/TLS/file paths use adh_mem_read_safe/adh_mem_write_safe instead.
static __thread int t_command_thread;
void adh_mem_mark_command_thread(int on) {
    if (on) t_command_thread++;
    else if (t_command_thread > 0) t_command_thread--;
}

static void adh_mem_fault_handler(int sig, siginfo_t *info, void *uc) {
    if (t_guard_on) { t_guard_on = 0; if (t_guard) siglongjmp(*t_guard, 1); }
    // Not our read (e.g. a concurrent ART thread triggering an implicit null-check or GC
    // checkpoint SIGSEGV): forward directly to the previous SA_SIGINFO handler with the ORIGINAL
    // siginfo_t and ucontext_t intact. Calling raise(sig) would synthesize SI_TKILL with the wrong
    // PC and break ART's FaultManager / libsigchain, killing the target process.
    struct sigaction *prev = (sig == SIGBUS) ? &g_prev_bus : &g_prev_segv;
    if ((prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction != NULL) {
        prev->sa_sigaction(sig, info, uc);
        return;
    }
    if (!(prev->sa_flags & SA_SIGINFO) &&
        prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN && prev->sa_handler != NULL) {
        prev->sa_handler(sig);
        return;
    }
    sigaction(sig, prev, NULL);
    raise(sig);
}

// memcpy that reports a fault as -1 instead of killing the target. `n` is the caller's promise
// that [src, src+n) is inside one readable mapping; the guard covers a mapping that goes away
// underneath us (another thread munmaps) and a file-backed page past EOF (SIGBUS).
// Also used by mem.c writes: a SINGLE process-wide handler lock serializes both
// directions, while only the faulting thread may jump back to its own guard.
ssize_t adh_mem_copy_guarded(void *dst, const void *src, size_t n, int executable) {
    // Refuse to swap process SIGSEGV/SIGBUS dispositions from a target thread (hook/TLS/file
    // callback) even if a future caller slips through. Command handlers mark themselves first.
    if (t_command_thread <= 0) { errno = EFAULT; return -1; }
    struct sigaction act, prev_segv, prev_bus, prev_bus_check;
    memset(&act, 0, sizeof(act));
    act.sa_sigaction = adh_mem_fault_handler;
    act.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&act.sa_mask);

    pthread_mutex_lock(&g_guard_lock);
    if (sigaction(SIGSEGV, NULL, &prev_segv) != 0 ||
        sigaction(SIGBUS, NULL, &prev_bus_check) != 0) {
        pthread_mutex_unlock(&g_guard_lock);
        return -1;
    }
    prev_bus = prev_bus_check;
    g_prev_segv = prev_segv;
    g_prev_bus = prev_bus;
    if (sigaction(SIGSEGV, &act, NULL) != 0 || sigaction(SIGBUS, &act, NULL) != 0) {
        sigaction(SIGSEGV, &prev_segv, NULL);
        sigaction(SIGBUS, &prev_bus, NULL);
        pthread_mutex_unlock(&g_guard_lock);
        return -1;
    }

    sigjmp_buf jb;
    t_guard = &jb;
    ssize_t out;
    if (sigsetjmp(jb, 1) == 0) {
        t_guard_on = 1;
        memcpy(dst, src, n);
        if (executable) {
            __builtin___clear_cache((char *)dst, (char *)dst + n);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
        }
        out = (ssize_t)n;
    } else {
        out = -1;                                  // faulted mid-copy: say so, don't report success
    }
    t_guard_on = 0;
    t_guard = NULL;

    sigaction(SIGSEGV, &prev_segv, NULL);
    sigaction(SIGBUS, &prev_bus, NULL);
    pthread_mutex_unlock(&g_guard_lock);
    return out;
}

// Target-thread-safe read. This is the route every TLS/file/hook-hit/TLS-callback path uses:
// it never installs a process SIGSEGV/SIGBUS handler and never swaps the process dispositions, so
// it cannot race ART's implicit null checks or the target's own crash handler. Both kernel routes
// are non-faulting:
//   1. process_vm_readv(self) -- no descriptor, returns EFAULT for an unmapped/gap range.
//   2. /proc/self/mem pread when that syscall is refused (seccomp/older kernel) and the fd is usable.
// On failure (unreadable/range crossing a gap/refused route) it returns -1 and the caller drops the
// capture or reports unreadable; it NEVER falls back to faulting the target thread.
ssize_t adh_mem_read_safe(void *dst, size_t n, unsigned long long addr) {
    if (!dst || n == 0) return 0;
    addr = adh_untag(addr);
    if (addr < 0x1000) { errno = EFAULT; return -1; }
    if (addr > ~0ull - (unsigned long long)n) { errno = EFAULT; return -1; }
    struct iovec local = { dst, n };
    struct iovec remote = { (void *)(uintptr_t)addr, n };
    ssize_t got = process_vm_readv(adh_raw_getpid(), &local, 1, &remote, 1, 0);
    if (got > 0) return got;
    if (got == 0) { errno = EFAULT; return -1; }
    if (errno == EFAULT) return -1;
    int saved = errno;
    int fd = adh_mem_fd_acquire();
    if (fd < 0) { errno = saved; return -1; }
    got = pread(fd, dst, n, (off_t)addr);
    int pread_errno = errno;
    adh_mem_fd_put(fd);
    errno = pread_errno;
    return got > 0 ? got : -1;
}

// Non-faulting write for hit-time pointer writes: process_vm_writev(self) first, then /proc/self/mem
// pwrite. Never installs a signal handler on the target thread and never calls mprotect.
ssize_t adh_mem_write_safe(unsigned long long addr, const void *src, size_t n) {
    if (!src || n == 0) return 0;
    addr = adh_untag(addr);
    if (addr < 0x1000 || addr > ~0ull - (unsigned long long)n) { errno = EFAULT; return -1; }
    struct iovec local = { (void *)src, n };
    struct iovec remote = { (void *)(uintptr_t)addr, n };
    ssize_t got = process_vm_writev(adh_raw_getpid(), &local, 1, &remote, 1, 0);
    if (got > 0 && (size_t)got == n) return got;
    if (got > 0) return got;                       // partial write: caller treats as failure
    if (errno == EFAULT) return -1;
    int saved = errno;
    int fd = adh_mem_fd_acquire();
    if (fd < 0) { errno = saved; return -1; }
    got = pwrite(fd, src, n, (off_t)addr);
    int pwrite_errno = errno;
    adh_mem_fd_put(fd);
    errno = pwrite_errno;
    return got;
}

// Generic read: /proc/self/mem when the target allows it, otherwise a bounds-checked non-faulting
// direct read. Semantics match pread(): bytes read, short on an unreadable tail, -1 when nothing is
// readable. Target-thread callers must use adh_mem_read_safe instead of this function.
ssize_t adh_mem_pread(void *dst, size_t n, unsigned long long addr) {
    if (!dst || n == 0) return 0;
    int fd = adh_mem_fd_acquire();
    // The tag (Scudo top byte) is not part of the address and is not a valid file offset: passing
    // it to pread answered EINVAL for EVERY heap pointer, so read/heap traces silently failed on
    // targets whose allocator tags pointers.
    if (fd >= 0) {
        ssize_t got = pread(fd, dst, n, (off_t)adh_untag(addr));
        int saved = errno;
        adh_mem_fd_put(fd);
        errno = saved;
        return got;
    }
    return adh_mem_read_safe(dst, n, addr);
}

// The direct route on its own, with no fd preference. Used by command-thread call sites and by the
// explicit `read ... via=direct` diagnostic, which lets a caller compare the two routes on a target
// that answers /proc/self/mem with plausible garbage (some protectors hook it). Tries
// process_vm_readv first (lock-free, non-faulting); the signal-guarded memcpy remains ONLY as a
// command-thread fallback for kernels/seccomp environments where process_vm_readv is unavailable.
// Target threads/hook hits must use adh_mem_read_safe (no process signal-handler swapping).
ssize_t adh_mem_read_direct(void *dst, size_t n, unsigned long long addr) {
    if (!dst || n == 0) return 0;
    addr = adh_untag(addr);
    if (addr < 0x1000) { errno = EFAULT; return -1; }          // page 0 is never mapped
    if (addr > ~0ull - (unsigned long long)n) { errno = EFAULT; return -1; }
    struct iovec local = { dst, n };
    struct iovec remote = { (void *)(uintptr_t)addr, n };
    ssize_t got = process_vm_readv(adh_raw_getpid(), &local, 1, &remote, 1, 0);
    if (got > 0) return got;
    if (got < 0 && errno == EFAULT) return -1;
    unsigned long long end = 0;
    if (!adh_mem_region_end(addr, &end)) { errno = EFAULT; return -1; }
    if (end - addr < n) n = (size_t)(end - addr);
    if (n == 0) { errno = EFAULT; return -1; }
    return adh_mem_copy_guarded(dst, (const void *)(uintptr_t)addr, n, 0);
}

// Drop the cached fd. Callers that open it for a bounded command release it when they are done, so
// ADH does not leave a standing /proc/self/mem descriptor in the target between commands (that open
// fd is itself an observable "someone is reading my memory" signal). The trace preview keeps it,
// as it did before, because it runs inside a hot hook.
void adh_mem_fd_release(void) {
    pthread_once(&g_mem_key_once, adh_mem_fd_make_key);
    if (g_mem_key_error) return;
    void *value = pthread_getspecific(g_mem_key);
    if (value && pthread_setspecific(g_mem_key, NULL) == 0)
        adh_mem_fd_put((int)(uintptr_t)value - 1);
}

// Direct read for callers that already iterated /proc/self/maps themselves (the scan loops) and
// therefore know [addr, addr+n) is readable. Only valid on the direct backend — callers must have
// checked adh_mem_fd() themselves and must keep using pread() when the fd exists.
ssize_t adh_mem_read_in_region(void *dst, size_t n, unsigned long long addr,
                               unsigned long long region_end) {
    if (!dst || n == 0) return 0;
    addr = adh_untag(addr);
    if (region_end <= addr) return -1;
    if (region_end - addr < n) n = (size_t)(region_end - addr);
    return adh_mem_copy_guarded(dst, (const void *)(uintptr_t)addr, n, 0);
}
