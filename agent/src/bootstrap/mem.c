// mem.c — target-memory commands: read a range, scan for container magics, search for a byte
// pattern, and dump /proc/self/maps. Collect-only, bounded, fail-loud. Uses util/io helpers.
#include "agent_internal.h"
#include <fcntl.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <sys/mman.h>
#include <stdint.h>

// mem_read.c owns the shared short-lived SIGSEGV/SIGBUS guard for reads AND writes.
ssize_t adh_mem_copy_guarded(void *dst, const void *src, size_t n, int executable);

// Annotate APK/ZIP-backed ELF mappings (extractNativeLibs=false / split APKs) with their real
// linker `dlpi_name` (e.g. `.../split_config.arm64_v8a.apk!/lib/arm64-v8a/libfoo.so`) so maps,
// native_symbols, disasm and backtrace can address archive-embedded .so modules by name.
struct phdr_so_span {
    unsigned long long start;
    unsigned long long end;
    char name[512];
};
struct phdr_so_list {
    struct phdr_so_span *items;
    size_t count;
    size_t cap;
};
static int collect_archive_so_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct phdr_so_list *list = (struct phdr_so_list *)data;
    if (!info || !info->dlpi_name || !strstr(info->dlpi_name, "!/")) return 0;
    unsigned long long lo = ~0ULL, hi = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type != PT_LOAD || !info->dlpi_phdr[i].p_memsz) continue;
        unsigned long long s = (unsigned long long)info->dlpi_phdr[i].p_vaddr;
        unsigned long long e = s + (unsigned long long)info->dlpi_phdr[i].p_memsz;
        if (s < lo) lo = s;
        if (e > hi) hi = e;
    }
    if (!hi || lo == ~0ULL) return 0;
    if (list->count >= list->cap) {
        size_t next = list->cap ? list->cap * 2 : 32;
        if (next > 1024) return 0;
        struct phdr_so_span *grown = (struct phdr_so_span *)realloc(list->items, next * sizeof(*grown));
        if (!grown) return 0;
        list->items = grown;
        list->cap = next;
    }
    struct phdr_so_span *sp = &list->items[list->count++];
    sp->start = (unsigned long long)(uintptr_t)info->dlpi_addr + lo;
    sp->end = (unsigned long long)(uintptr_t)info->dlpi_addr + hi;
    snprintf(sp->name, sizeof(sp->name), "%s", info->dlpi_name);
    return 0;
}
static int ends_with_archive_ext(const char *p) {
    size_t n = strlen(p);
    if (n < 4) return 0;
    const char *ext = p + n - 4;
    return strcasecmp(ext, ".apk") == 0 || strcasecmp(ext, ".zip") == 0 || strcasecmp(ext, ".jar") == 0;
}

static int ci_contains(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    if (!hay) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

// Build a JSON array of maps regions with optional filtering, offset/limit paging, and a hard
// byte budget so large processes (5000+ VMAs) never overflow AgentFrame.MAX_RESPONSE_BYTES.
// *total_matched is the count of regions matching filters (across the whole /proc/self/maps).
// *emitted_out is how many regions were placed in this page.
// *has_more_out is 1 iff additional matching regions remain after offset + emitted_out.
// *truncated_out is 1 iff OOM prevented growing the buffer (or budget stopped emission early).
char *build_maps_json_paged(int offset, int limit, const char *path_filter,
                            const char *perm_filter, const char *addr_hex,
                            size_t max_bytes, int *total_matched,
                            int *emitted_out, int *has_more_out, int *truncated_out) {
    if (offset < 0) offset = 0;
    if (total_matched) *total_matched = 0;
    if (emitted_out) *emitted_out = 0;
    if (has_more_out) *has_more_out = 0;
    if (truncated_out) *truncated_out = 0;

    unsigned long long target_addr = 0;
    int has_addr = 0;
    if (addr_hex && addr_hex[0]) {
        const char *s = addr_hex;
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
        char *endp = NULL;
        unsigned long long v = strtoull(s, &endp, 16);
        if (endp && endp != s && *endp == '\0') {
            target_addr = adh_untag(v);
            has_addr = 1;
        }
    }

    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return NULL;
    struct phdr_so_list archive_sos = { NULL, 0, 0 };
    dl_iterate_phdr(collect_archive_so_cb, &archive_sos);
    size_t cap = 1 << 16, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        free(archive_sos.items);
        fclose(m);
        if (truncated_out) *truncated_out = 1;
        return NULL;
    }
    buf[0] = 0;
    int matched = 0, emitted = 0, has_more = 0, trunc = 0;
    char line[1024];
    while (fgets(line, sizeof(line), m)) {
        char sa[64], ea[64], perms[8], off[32], dev[16], path[600] = "";
        unsigned long long inode = 0;
        int nf = sscanf(line, "%63[0-9a-f]-%63[0-9a-f] %7s %31s %15s %llu %599[^\n]",
                        sa, ea, perms, off, dev, &inode, path);
        if (nf < 6) continue;
        char *p = path; while (*p == ' ') p++;
        const char *effective_path = p;
        unsigned long long rs = 0, re = 0;
        int parsed_range = 0;
        if (has_addr || (archive_sos.count > 0 && ends_with_archive_ext(p))) {
            rs = strtoull(sa, NULL, 16);
            re = strtoull(ea, NULL, 16);
            parsed_range = 1;
        }
        if (has_addr && !(parsed_range && target_addr >= rs && target_addr < re)) continue;
        if (perm_filter && perm_filter[0] && !strstr(perms, perm_filter)) continue;
        if (archive_sos.count > 0 && ends_with_archive_ext(p)) {
            for (size_t i = 0; i < archive_sos.count; i++) {
                if (rs >= archive_sos.items[i].start && re <= archive_sos.items[i].end) {
                    effective_path = archive_sos.items[i].name;
                    break;
                }
            }
        }
        if (path_filter && path_filter[0] && !ci_contains(effective_path, path_filter)) continue;

        int idx = matched++;
        if (idx < offset) continue;
        if (limit > 0 && emitted >= limit) {
            has_more = 1;
            continue;
        }
        if (has_more) continue;

        char epath[640]; json_escape(effective_path, epath, sizeof(epath));
        char rec[1024];
        int w = snprintf(rec, sizeof(rec),
            "%s{\"start\":\"%s\",\"end\":\"%s\",\"perms\":\"%s\",\"offset\":\"%s\",\"dev\":\"%s\",\"inode\":%llu,\"path\":\"%s\"}",
            emitted ? "," : "", sa, ea, perms, off, dev, inode, epath);
        if (w < 0 || (size_t)w >= sizeof(rec)) continue;
        if (max_bytes > 0 && emitted > 0 && len + (size_t)w > max_bytes) {
            has_more = 1;
            trunc = 1;
            continue;
        }
        if (len + (size_t)w + 1 >= cap) {
            while (len + (size_t)w + 1 >= cap) cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { trunc = 1; has_more = 1; break; }
            buf = nb;
        }
        memcpy(buf + len, rec, (size_t)w);
        len += (size_t)w; buf[len] = 0;
        emitted++;
    }
    fclose(m);
    free(archive_sos.items);
    if (total_matched) *total_matched = matched;
    if (emitted_out) *emitted_out = emitted;
    if (has_more_out) *has_more_out = has_more;
    if (truncated_out) *truncated_out = trunc;
    return buf;
}

// Build a JSON array of maps regions. limit<=0 = all (subject to frame-safe budget).
char *build_maps_json(int limit, int *total, int *truncated) {
    return build_maps_json_paged(0, limit, NULL, NULL, NULL, 0, total, NULL, NULL, truncated);
}

// ---- address -> region metadata -----------------------------------------------------------
// Strict hex validation. hex2bytes stops at the first bad pair and returns what it got, which is
// fine for a capture name and wrong for a write: a typo must refuse the whole operation, not patch
// a prefix of the bytes the caller asked for.
int adh_hex_strict(const char *hex, size_t *len_out) {
    if (!hex) return 0;
    size_t n = strlen(hex);
    if (!n || (n & 1) || n > 4096 * 2) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return 0;
    }
    if (len_out) *len_out = n / 2;
    return 1;
}

// Address parsing shared by read/write. The host sends bare lowercase hex (no 0x) while a human or
// an MCP client often writes 0x...; both must mean the same address, and a partial parse must be
// refused (strtoull stops at the first bad character, so "0x1234zz" used to read as 0x1234).
static int parse_mem_addr(const char *text, unsigned long long *out) {
    if (!text || !text[0]) return 0;
    const char *p = text;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    if (!*p) return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 16);
    if (end == p || (end && *end) || errno == ERANGE) return 0;
    *out = v;
    return 1;
}

// The ONE place that answers "what is at this address". /proc/self/maps is readable even for a
// non-dumpable target (the maps command already relies on that), so a write never has to probe
// with a signal handler first.
int adh_mem_region_of(unsigned long long addr, char perms[5], unsigned long long *lo_out,
                      unsigned long long *hi_out) {
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 0;
    addr = adh_untag(addr);          // maps only lists canonical ranges
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), m)) {
        unsigned long long lo = 0, hi = 0;
        char p[8] = "";
        if (sscanf(line, "%llx-%llx %7s", &lo, &hi, p) != 3) continue;
        if (addr < lo || addr >= hi) continue;
        if (perms) snprintf(perms, 5, "%s", p);
        if (lo_out) *lo_out = lo;
        if (hi_out) *hi_out = hi;
        found = 1;
        break;
    }
    fclose(m);
    return found;
}

// Copy bytes into the target ONLY inside one already-writable mapping. Called from the native-hook
// recorder on an arbitrary target thread, so it must not mprotect and must not fault: a bad pointer
// answers "no", and the event reports that the write did not land.
int adh_mem_write_checked(unsigned long long addr, const void *src, size_t len) {
    if (!src || !len) return 0;
    if (addr + len < addr) return 0;              // wrap-around
    addr = adh_untag(addr);
    char perms[5] = "";
    unsigned long long lo = 0, hi = 0;
    if (!adh_mem_region_of(addr, perms, &lo, &hi)) return 0;
    if (perms[1] != 'w') return 0;
    if (addr + len > hi) return 0;                // leaves the mapping
    // Non-faulting kernel write: this runs on arbitrary target threads (hook hit path), so it must
    // never install a process signal handler. A refused/unwritable pointer answers 0; the hook event
    // reports write.ok:false rather than crashing the target.
    if (adh_mem_write_safe(addr, src, len) != (ssize_t)len) return 0;
    if (perms[2] == 'x') {
        __builtin___clear_cache((char *)(uintptr_t)addr, (char *)(uintptr_t)addr + len);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
    }
    return 1;
}

static int prot_from_perms(const char *perms) {
    int p = 0;
    if (perms[0] == 'r') p |= PROT_READ;
    if (perms[1] == 'w') p |= PROT_WRITE;
    if (perms[2] == 'x') p |= PROT_EXEC;
    return p;
}

// Write bytes at an address: the deliberate, host-driven counterpart of adh_mem_write_checked.
// It MAY patch a read-only page, but only when the caller says force:true; it restores the original
// protection immediately, flushes the instruction cache for code pages, and returns the bytes it
// replaced so the host can build an undo record. This is the primitive VMP handler tables, OLLVM
// state variables and inline checks need: read-only observation cannot change a branch.
void cmd_write(int fd, const char *id, const char *addr_hex, const char *hex, int force) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    char err[512];
    unsigned long long addr = 0;
    if (!parse_mem_addr(addr_hex, &addr) || addr == 0) {
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                 "\"error\":\"bad addr: expected a hex address like 0x7f12345678 or 7f12345678\"}\n", idj);
        send_line(fd, err); return;
    }
    // A tagged pointer (Scudo top byte) is the same address; maps wants it canonical.
    addr = adh_untag(addr);
    size_t want = 0;
    if (!adh_hex_strict(hex, &want) || want == 0) {
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                 "\"error\":\"bad hex: 1..4096 bytes, even-length, hex only\"}\n", idj);
        send_line(fd, err); return;
    }
    unsigned char bytes[4096];
    int len = hex2bytes(hex, bytes, (int)sizeof(bytes));
    if (len <= 0 || (size_t)len != want) {
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,\"error\":\"hex decode failed\"}\n", idj);
        send_line(fd, err); return;
    }
    char perms[5] = "";
    unsigned long long lo = 0, hi = 0;
    if (!adh_mem_region_of(addr, perms, &lo, &hi)) {
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                 "\"error\":\"addr 0x%llx is not in any mapping of this process\"}\n", idj, addr);
        send_line(fd, err); return;
    }
    if (addr + (unsigned long long)len > hi) {
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                 "\"error\":\"write of %d bytes crosses the end of its mapping (region 0x%llx-0x%llx)\"}\n",
                 idj, len, lo, hi);
        send_line(fd, err); return;
    }
    const int writable = (perms[1] == 'w');
    if (!writable && !force) {
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                 "\"error\":\"mapping is %s (not writable); pass force:true to patch it - the original protection is restored immediately\"}\n",
                 idj, perms);
        send_line(fd, err); return;
    }
    // Bytes being replaced, only when the page is readable (a --w mapping cannot be read from).
    unsigned char before[4096];
    int have_before = 0;
    if (perms[0] == 'r') {
        if (adh_mem_copy_guarded(before, (void *)(uintptr_t)addr, (size_t)len, 0) < 0) {
            snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                     "\"error\":\"before-image read faulted; mapping changed or backing file truncated\"}\n", idj);
            send_line(fd, err); return;
        }
        have_before = 1;
    }
    int mp_used = 0;
    int write_ok = 0, restore_errno = 0;
    if (!writable) {
        const long page = sysconf(_SC_PAGESIZE);
        if (page <= 0) {
            snprintf(err, sizeof(err),
                     "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,\"error\":\"cannot read page size\"}\n", idj);
            send_line(fd, err); return;
        }
        const uintptr_t pstart = (uintptr_t)addr & ~((uintptr_t)page - 1);
        const uintptr_t plast = ((uintptr_t)addr + (uintptr_t)len - 1) & ~((uintptr_t)page - 1);
        const size_t span = (size_t)(plast - pstart) + (size_t)page;
        const int prot = prot_from_perms(perms);
        if (mprotect((void *)pstart, span, prot | PROT_WRITE) != 0) {
            snprintf(err, sizeof(err),
                     "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                     "\"error\":\"mprotect(%s|w) failed: errno %d\"}\n", idj, perms, errno);
            send_line(fd, err); return;
        }
        write_ok = adh_mem_copy_guarded((void *)(uintptr_t)addr, bytes, (size_t)len, prot & PROT_EXEC) == len;
        mp_used = 1;
        if (mprotect((void *)pstart, span, prot) != 0) {
            // The bytes are already written; report the weakened protection instead of claiming
            // a clean patch. The host can retry/restore.
            restore_errno = errno;
            LOGE("cmd_write: restoring protection on %p failed (errno %d)", (void *)pstart, restore_errno);
        }
    } else {
        // RWX/JIT pages need the exact same cache synchronization as forced RX writes.
        write_ok = adh_mem_copy_guarded((void *)(uintptr_t)addr, bytes, (size_t)len, perms[2] == 'x') == len;
    }
    if (!write_ok || restore_errno) {
        snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":false,"
                 "\"error\":\"%s\",\"mayHaveWritten\":true,\"protectionRestoreErrno\":%d}\n", idj,
                 write_ok ? "original protection could not be restored" : "memory write faulted; bytes may be partially changed", restore_errno);
        send_line(fd, err); return;
    }
    char before_hex[8193];
    before_hex[0] = 0;
    if (have_before) {
        static const char *hx = "0123456789abcdef";
        for (int i = 0; i < len; i++) {
            before_hex[i * 2] = hx[before[i] >> 4];
            before_hex[i * 2 + 1] = hx[before[i] & 15];
        }
        before_hex[len * 2] = 0;
    }
    const size_t cap = 512 + (size_t)len * 2 + strlen(before_hex);
    char *out = (char *)malloc(cap);
    if (!out) { send_oom(fd, idj, "write"); return; }
    snprintf(out, cap,
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"write\",\"ok\":true,\"addr\":\"0x%llx\","
             "\"wrote\":%d,\"permBefore\":\"%s\",\"mprotectUsed\":%s,\"beforeReadable\":%s,"
             "\"before\":\"%s\"}\n",
             idj, addr, len, perms, mp_used ? "true" : "false",
             have_before ? "true" : "false", before_hex);
    send_line(fd, out);
    free(out);
}

// Read `size` bytes at hex `addr` and reply as base64 cmdResult. Uses the shared backend
// (mem_read.c), so a target that refuses /proc/self/mem still reads through a direct copy.
// `via` = "direct" forces the direct route for this one read, so the two routes can be
// cross-checked against a target that answers /proc/self/mem with plausible garbage.
void cmd_read(int fd, const char *id, const char *addr_hex, long long size, const char *via) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    if (size <= 0 || size > (1 << 20)) {  // cap 1MB per read in v0.2
        char err[160];
        snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"read\",\"ok\":false,\"error\":\"bad size\"}\n", idj);
        send_line(fd, err); return;
    }
    unsigned long long addr = 0;
    if (!parse_mem_addr(addr_hex, &addr)) {
        char err[200];
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"read\",\"ok\":false,"
                 "\"error\":\"bad addr: expected a hex address like 0x7f12345678 or 7f12345678\"}\n", idj);
        send_line(fd, err); return;
    }
    int direct = (via && strcmp(via, "direct") == 0);
    const char *route = direct ? "direct" : adh_mem_backend_name();
    // Canonical echo: the caller may have sent 0x-prefixed or a tagged pointer, and both errors and
    // the success reply must state the address that was actually used.
    char addr_text[24];
    snprintf(addr_text, sizeof(addr_text), "%llx", addr);
    unsigned char *raw = (unsigned char *)malloc((size_t)size);
    if (!raw) { send_oom(fd, idj, "read"); return; }
    ssize_t got = direct ? adh_mem_read_direct(raw, (size_t)size, addr)
                         : adh_mem_pread(raw, (size_t)size, addr);
    adh_mem_fd_release();          // no standing /proc/self/mem fd between commands
    if (got <= 0) {
        free(raw);
        char err[220];
        // errno only means something on the fd route; the direct route refused the range itself.
        if (direct || strcmp(route, "direct") == 0)
            snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"read\",\"ok\":false,"
                     "\"error\":\"unreadable at 0x%s (via direct)\"}\n", idj, addr_text);
        else
            snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"read\",\"ok\":false,"
                     "\"error\":\"unreadable at 0x%s (via %s, errno %d)\"}\n", idj, addr_text, route, errno);
        send_line(fd, err); return;
    }
    char *b64 = (char *)malloc((size_t)got * 4 / 3 + 8);
    if (!b64) { free(raw); send_oom(fd, idj, "read"); return; }
    b64_encode(raw, (size_t)got, b64);
    free(raw);
    size_t hlen = strlen(b64) + 200;
    char *out = (char *)malloc(hlen);
    if (out) {
        snprintf(out, hlen,
            "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"read\",\"ok\":true,\"addr\":\"%s\",\"size\":%zd,"
            "\"requested\":%lld,\"short\":%s,\"via\":\"%s\",\"b64\":\"%s\"}\n",
            idj, addr_text, got, size, (got < size) ? "true" : "false", route, b64);
        send_line(fd, out);
        free(out);
    }
    free(b64);
}

void adh_cmd_bulk_memory(int fd,const char *id,const char *addr_hex,size_t size) {
    char idj[128],addrj[64],out[512];json_escape(id,idj,sizeof(idj));json_escape(addr_hex?addr_hex:"",addrj,sizeof(addrj));unsigned long long addr=0;
    if(!size||size>65536||!parse_mem_addr(addr_hex,&addr)) {
        snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_read\",\"ok\":false,\"error\":\"INVALID_MEMORY_RANGE: addr=%s size=%zu (expected hex addr and 1..65536 bytes)\"}",idj,addrj,size);send_line(fd,out);return;
    }
    unsigned char *raw=malloc(size);char *encoded=malloc(size*4/3+8);
    if(!raw||!encoded){free(raw);free(encoded);send_oom(fd,idj,"bulk_read");return;}
    /* Reuse the non-faulting checked reader, but never acquire/release the shared
     * command-thread /proc/self/mem fd from this independent transport. */
    ssize_t got=adh_mem_read_safe(raw,size,addr);
    if(got<=0){free(raw);free(encoded);snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_read\",\"ok\":false,\"error\":\"MEMORY_UNREADABLE: addr=0x%llx size=%zu (unmapped, guard page, or unreadable)\"}",idj,addr,size);send_line(fd,out);return;}
    b64_encode(raw,(size_t)got,encoded);free(raw);
    size_t cap=strlen(encoded)+512;char *message=malloc(cap);
    if(message){snprintf(message,cap,"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"bulk_read\",\"ok\":true,\"source\":\"memory\",\"addr\":\"%llx\",\"read\":%zd,\"size\":%zd,\"requested\":%zu,\"complete\":%s,\"consistency\":\"live-nonatomic\",\"b64\":\"%s\"}",idj,addr,got,got,size,(size_t)got==size?"true":"false",encoded);send_line(fd,message);free(message);}else send_oom(fd,idj,"bulk_read");
    free(encoded);
}

// Scan readable regions of /proc/self/maps for known container magics.
// Bounded: <=64MB scanned per region, <=512MB total, <=256 hits. Collect-only.
void cmd_scan_magic(int fd, const char *id, unsigned long long win_lo, unsigned long long win_hi) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    struct { const char *name; const char *pat; int len; } P[] = {
        { "dex",  "dex\n03", 6 },   // dex\n035..041 (match "dex\n03" prefix)
        { "cdex", "cdex",    4 },
        { "elf",  "\x7f""ELF", 4 },
        { "zip",  "PK\x03\x04", 4 },
        { "oat",  "oat\n",   4 },
        { "vdex", "vdex",    4 },
    };
    const int NP = (int)(sizeof(P) / sizeof(P[0]));
    // Budgets. The old 256-hit / 512 MB / 64 MB-per-region caps were exhausted by the framework's
    // own OAT dex magics before the scan ever reached the app's heap, so a packed target looked
    // like it had no dex in memory at all. Raise all three and report a clipped region as
    // truncated instead of silently stopping short of it.
    const size_t CHUNK = 1u << 20, PERREGION = 256u << 20, TOTALCAP = 2048u << 20;
    const int MAXHITS = 2048;
    // Keep the serialized hits array well inside the local control reply budget (768 KiB). Exceeding
    // it used to be dropped by the controller capture frame and turn scan_magic into `unknown`.
    const size_t MAX_HITS_BYTES = 512u << 10;

    int mem = adh_mem_fd();          // -1 on a non-dumpable target: fall back to a direct read
    const char *route = adh_mem_backend_name();   // captured before the fd is released
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) {
        adh_mem_fd_release();
        char err[160];
        snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"scan_magic\",\"ok\":false,\"error\":\"read maps\"}\n", idj);
        send_line(fd, err); return;
    }

    size_t cap = 1 << 16, len = 0;
    char *hits = (char *)malloc(cap); if (hits) hits[0] = 0;
    int nhits = 0, truncated = 0, clipped = 0, hits_budget_hit = 0;
    size_t total_scanned = 0;
    unsigned char *cbuf = (unsigned char *)malloc(CHUNK + 8);
    char line[1024];

    while (hits && cbuf && fgets(line, sizeof(line), m)) {
        char sa[64], ea[64], perms[8], off[32], dev[16], path[600] = "";
        unsigned long long inode = 0;
        int nf = sscanf(line, "%63[0-9a-f]-%63[0-9a-f] %7s %31s %15s %llu %599[^\n]",
                        sa, ea, perms, off, dev, &inode, path);
        if (nf < 5 || perms[0] != 'r') continue;
        char *pp = path; while (*pp == ' ') pp++;
        if (strncmp(pp, "/dev/", 5) == 0) continue;          // avoid device mmaps (fault/block)
        unsigned long long start = strtoull(sa, NULL, 16);
        unsigned long long end = strtoull(ea, NULL, 16);
        if (end <= start) continue;
        // Optional window. A 3700-region app burns the whole budget on framework OAT before the scan
        // reaches its heap, and there was no way to aim it. Regions outside the window are SKIPPED
        // (not clipped), so the caps apply to the part the caller actually asked about.
        if (win_hi && start >= win_hi) continue;
        if (win_lo && end <= win_lo) continue;
        unsigned long long rsize = end - start;
        if (rsize > PERREGION) { rsize = PERREGION; clipped = 1; }   // say so, don't clip silently
        if (total_scanned >= TOTALCAP) { truncated = 1; break; }

        unsigned long long o = 0;
        int carry = 0;                                       // bytes kept from previous chunk tail
        while (o < rsize && nhits < MAXHITS && !hits_budget_hit) {
            size_t want = (size_t)((rsize - o) < CHUNK ? (rsize - o) : CHUNK);
            ssize_t got = (mem >= 0)
                ? pread(mem, cbuf + carry, want, (off_t)(start + o))
                : adh_mem_read_in_region(cbuf + carry, want, start + o, end);
            if (got <= 0) break;                             // unreadable/uncommitted -> skip region
            size_t avail = (size_t)got + (size_t)carry;
            total_scanned += (size_t)got;
            for (int pi = 0; pi < NP && nhits < MAXHITS && !hits_budget_hit; pi++) {
                unsigned char *base = cbuf, *found;
                size_t remain = avail;
                while ((found = (unsigned char *)memmem(base, remain, P[pi].pat, (size_t)P[pi].len)) != NULL) {
                    size_t pos = (size_t)(found - cbuf);
                    if (carry > 0 && pos + (size_t)P[pi].len <= (size_t)carry) {
                        base = found + 1; remain = avail - (size_t)(base - cbuf);
                        continue;
                    }
                    unsigned long long hitaddr = start + o - (unsigned long long)carry + pos;
                    char rec[900], epath[640]; json_escape(pp, epath, sizeof(epath));
                    int w = snprintf(rec, sizeof(rec),
                        "%s{\"addr\":\"%llx\",\"magic\":\"%s\",\"region\":\"%s-%s\",\"perms\":\"%s\",\"path\":\"%s\"}",
                        nhits ? "," : "", hitaddr, P[pi].name, sa, ea, perms, epath);
                    if (w > 0) {
                        if (len + (size_t)w >= MAX_HITS_BYTES) { truncated = 1; hits_budget_hit = 1; break; }
                        if (len + (size_t)w + 1 >= cap) { while (len + (size_t)w + 1 >= cap) cap *= 2; char *nb = realloc(hits, cap); if (!nb) { truncated = 1; break; } hits = nb; }
                        memcpy(hits + len, rec, (size_t)w); len += (size_t)w; hits[len] = 0; nhits++;
                    }
                    base = found + 1; remain = avail - (size_t)(base - cbuf);
                    if (nhits >= MAXHITS) { truncated = 1; break; }
                }
            }
            // keep last 5 bytes as carry so max 6-byte patterns spanning chunk edges are caught without dupes
            carry = (avail >= 5) ? 5 : (int)avail;
            memmove(cbuf, cbuf + avail - carry, (size_t)carry);
            o += (unsigned long long)got;
        }
    }
    fclose(m); free(cbuf); adh_mem_fd_release();

    // Window label: "all" when unbounded, else "lo-hi" in hex. A reply must never read like a full
    // scan when it only covered the part of the address space the caller asked about.
    char window[48];
    if (win_lo || win_hi) snprintf(window, sizeof(window), "0x%llx-0x%llx", win_lo, win_hi);
    else snprintf(window, sizeof(window), "all");
    size_t hlen = (hits ? strlen(hits) : 0) + 512;
    char *out = (char *)malloc(hlen);
    if (out) {
        snprintf(out, hlen,
            "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"scan_magic\",\"ok\":true,\"count\":%d,\"truncated\":%s,\"regionClipped\":%s,\"scanned\":%zu,\"backend\":\"%s\",\"window\":\"%s\",\"hits\":[%s]}\n",
            idj, nhits, truncated ? "true" : "false", clipped ? "true" : "false", total_scanned, route, window, hits ? hits : "");
        send_line(fd, out);
        free(out);
    }
    free(hits);
}

// Search readable memory for a byte pattern (hex-encoded). Returns hit addresses.
// Supports optional perm_filter (e.g. "rw", "rx") and anon_only (anonymous/heap/stack
// mappings only, skipping file-backed .so/.odex/.apk), and caps serialized hits at
// 48 KiB so large match sets never overflow the runtime control response frame.
void cmd_search(int fd, const char *id, const char *pat_hex, int limit,
                unsigned long long win_lo, unsigned long long win_hi,
                const char *perm_filter, int anon_only) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    unsigned char pat[256];
    int patlen = hex2bytes(pat_hex, pat, sizeof(pat));
    if (patlen <= 0) {
        char err[192];
        snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"search\",\"ok\":false,\"error\":\"%s\"}\n",
                 idj, (pat_hex && pat_hex[0]) ? "invalid hex pattern (must be 1..256 bytes of even-length hex)" : "empty pattern");
        send_line(fd, err); return;
    }
    if (limit <= 0 || limit > 4096) limit = 256;
    // Same budget reasoning as scan_magic: the old 128 MB per-region cap never reached the app's
    // own heap on a large target, and clipping a region was not reported.
    const size_t CHUNK = 1u << 20, PERREGION = 256u << 20, TOTALCAP = 2048u << 20;
    const size_t MAX_HITS_BYTES = 48u << 10;

    int mem = adh_mem_fd();          // -1 on a non-dumpable target: fall back to a direct read
    const char *route = adh_mem_backend_name();   // captured before the fd is released
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) {
        adh_mem_fd_release();
        char e[160]; snprintf(e, sizeof(e), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"search\",\"ok\":false,\"error\":\"read maps\"}\n", idj);
        send_line(fd, e); return; }

    size_t cap = 1 << 14, len = 0; char *hits = (char *)malloc(cap); if (hits) hits[0] = 0;
    int nhits = 0, clipped = 0, byte_truncated = 0, budget_truncated = 0; size_t total = 0;
    unsigned char *cbuf = (unsigned char *)malloc(CHUNK + (size_t)patlen);
    char line[1024];
    while (hits && cbuf && fgets(line, sizeof(line), m) && nhits < limit && !byte_truncated) {
        char sa[64], ea[64], perms[8], off[32], dev[16], path[600] = "";
        unsigned long long inode = 0;
        int nf = sscanf(line, "%63[0-9a-f]-%63[0-9a-f] %7s %31s %15s %llu %599[^\n]", sa, ea, perms, off, dev, &inode, path);
        if (nf < 5 || perms[0] != 'r') continue;
        if (perm_filter && perm_filter[0]) {
            int ok = 1;
            for (const char *q = perm_filter; *q; q++) {
                if (*q == 'r' && perms[0] != 'r') ok = 0;
                else if (*q == 'w' && perms[1] != 'w') ok = 0;
                else if (*q == 'x' && perms[2] != 'x') ok = 0;
                else if ((*q == 'p' || *q == 's') && perms[3] != *q) ok = 0;
            }
            if (!ok) continue;
        }
        char *pp = path; while (*pp == ' ') pp++;
        if (strncmp(pp, "/dev/", 5) == 0) continue;
        if (anon_only && pp[0] != '\0' && pp[0] != '[') continue;
        unsigned long long start = strtoull(sa, NULL, 16), end = strtoull(ea, NULL, 16);
        if (end <= start) continue;
        // Same optional window as scan_magic: aim the bounded scan instead of spending its budget on
        // whatever happens to come first in address order.
        if (win_hi && start >= win_hi) continue;
        if (win_lo && end <= win_lo) continue;
        // NEVER scan this thread's own stack. The pattern was just decoded into a buffer in this
        // very function, so its bytes live in the frame we are standing in: every search would
        // then "find" its own input at a fixed stack address, and such a hit is indistinguishable
        // from a real one. Measured: a random 16-byte pattern that had never been sent anywhere
        // returned exactly one hit, always at the same address, across processes and restarts.
        {
            static __thread unsigned long long self_lo = 0, self_hi = 0;
            if (!self_hi) {
                pthread_attr_t ta;
                if (pthread_getattr_np(pthread_self(), &ta) == 0) {
                    void *saddr = NULL;
                    size_t ssize = 0;
                    if (pthread_attr_getstack(&ta, &saddr, &ssize) == 0 && ssize > 0) {
                        self_lo = (unsigned long long)(uintptr_t)saddr;
                        self_hi = self_lo + ssize;
                    }
                    pthread_attr_destroy(&ta);
                }
            }
            if (self_hi && start < self_hi && end > self_lo) continue;
        }
        unsigned long long rsize = end - start; if (rsize > PERREGION) { rsize = PERREGION; clipped = 1; }
        if (total >= TOTALCAP) { budget_truncated = 1; break; }
        unsigned long long o = 0; int carry = 0;
        while (o < rsize && nhits < limit && !byte_truncated) {
            size_t want = (size_t)((rsize - o) < CHUNK ? (rsize - o) : CHUNK);
            ssize_t got = (mem >= 0) ? pread(mem, cbuf + carry, want, (off_t)(start + o))
                                     : adh_mem_read_in_region(cbuf + carry, want, start + o, end);
            if (got <= 0) break;
            size_t avail = (size_t)got + (size_t)carry; total += (size_t)got;
            unsigned char *base = cbuf; size_t remain = avail; unsigned char *found;
            while ((found = (unsigned char *)memmem(base, remain, pat, (size_t)patlen)) != NULL && nhits < limit) {
                unsigned long long hitaddr = start + o - (unsigned long long)carry + (size_t)(found - cbuf);
                char rec[800], epath[640]; json_escape(pp, epath, sizeof(epath));
                int w = snprintf(rec, sizeof(rec), "%s{\"addr\":\"%llx\",\"region\":\"%s-%s\",\"perms\":\"%s\",\"path\":\"%s\"}",
                                 nhits ? "," : "", hitaddr, sa, ea, perms, epath);
                if (w > 0) {
                    if (len + (size_t)w >= MAX_HITS_BYTES) { byte_truncated = 1; break; }
                    if (len + (size_t)w + 1 >= cap) {
                        while (len + (size_t)w + 1 >= cap) cap *= 2;
                        char *nb = realloc(hits, cap);
                        if (!nb) { byte_truncated = 1; break; }
                        hits = nb;
                    }
                    memcpy(hits + len, rec, (size_t)w); len += (size_t)w; hits[len] = 0; nhits++;
                }
                base = found + 1; remain = avail - (size_t)(base - cbuf);
            }
            carry = (avail >= (size_t)patlen) ? patlen - 1 : (int)avail;
            memmove(cbuf, cbuf + avail - carry, (size_t)carry);
            o += (unsigned long long)got;
        }
    }
    fclose(m); free(cbuf); adh_mem_fd_release();
    char window[48];
    if (win_lo || win_hi) snprintf(window, sizeof(window), "0x%llx-0x%llx", win_lo, win_hi);
    else snprintf(window, sizeof(window), "all");
    int any_truncated = (nhits >= limit || byte_truncated || budget_truncated);
    size_t hlen = (hits ? strlen(hits) : 0) + 512; char *out = (char *)malloc(hlen);
    if (out) { snprintf(out, hlen, "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"search\",\"ok\":true,\"count\":%d,\"truncated\":%s,\"byteTruncated\":%s,\"regionClipped\":%s,\"scanned\":%zu,\"backend\":\"%s\",\"window\":\"%s\",\"hits\":[%s]}\n", idj, nhits, any_truncated ? "true" : "false", byte_truncated ? "true" : "false", clipped ? "true" : "false", total, route, window, hits ? hits : ""); send_line(fd, out); free(out); }
    free(hits);
}

// Force the memory-read route. Only "direct" is meaningful as a FORCE (auto and proc both mean "let
// the backend decide"); an unknown value is rejected instead of silently ignored. This exists so the
// direct fallback can be exercised across every read command — a target that refuses /proc/self/mem
// cannot be produced on demand, so without it search / magic-scan / dump / art_dexfiles never run on
// the direct route at all.
void cmd_mem_backend(int fd, const char *id, const char *backend) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    char want[32] = "";
    snprintf(want, sizeof(want), "%s", backend ? backend : "");
    if (want[0] && strcmp(want, "auto") != 0 && strcmp(want, "proc") != 0 && strcmp(want, "direct") != 0) {
        char wantj[96];
        json_escape(want, wantj, sizeof(wantj));
        char err[256];
        snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"mem_backend\",\"ok\":false,"
                 "\"error\":\"unknown backend '%s' (expected auto|direct|proc)\"}\n", idj, wantj);
        send_line(fd, err); return;
    }
    adh_mem_set_backend(want);
    char out[340];
    snprintf(out, sizeof(out),
        "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"mem_backend\",\"ok\":true,\"requested\":\"%s\","
        "\"backend\":\"%s\",\"forced\":%s,\"memOpenErrno\":%d}\n",
        idj, want[0] ? want : "auto", adh_mem_backend_name(),
        adh_mem_forced_direct() ? "true" : "false", adh_mem_open_errno());
    send_line(fd, out);
    LOGI("mem_backend: requested=%s effective=%s forced=%d", want[0] ? want : "auto",
         adh_mem_backend_name(), adh_mem_forced_direct());
}

// Default byte budget for one maps reply (400 KiB raw JSON): even after AOSP JSONObject
// escapes every '/' in file paths, the frame stays well under AgentFrame.MAX_RESPONSE_BYTES (768 KiB).
#define ADH_MAPS_PAGE_MAX_BYTES (400 * 1024)

void cmd_maps(int fd, const char *id, int offset, int limit,
              const char *path_filter, const char *perm_filter, const char *addr_hex) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    if (offset < 0) offset = 0;
    if (limit < 0) limit = 0;
    int total = 0, emitted = 0, has_more = 0, trunc = 0;
    char *regions = build_maps_json_paged(offset, limit, path_filter, perm_filter, addr_hex,
                                          ADH_MAPS_PAGE_MAX_BYTES, &total, &emitted, &has_more, &trunc);
    if (!regions) {
        char err[160];
        snprintf(err, sizeof(err), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"maps\",\"ok\":false,\"error\":\"read maps\"}\n", idj);
        send_line(fd, err); return;
    }
    char next_buf[32];
    if (has_more) snprintf(next_buf, sizeof(next_buf), "%d", offset + emitted);
    else snprintf(next_buf, sizeof(next_buf), "null");
    size_t hlen = strlen(regions) + 512;
    char *out = (char *)malloc(hlen);
    if (out) {
        snprintf(out, hlen,
            "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"maps\",\"ok\":true,\"count\":%d,\"returned\":%d,\"offset\":%d,\"nextOffset\":%s,\"hasMore\":%s,\"truncated\":%s,\"regions\":[%s]}\n",
            idj, total, emitted, offset, next_buf, has_more ? "true" : "false",
            (trunc || has_more) ? "true" : "false", regions);
        send_line(fd, out);
        free(out);
    }
    free(regions);
}
