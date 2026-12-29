// agent_internal.h — shared declarations across the agent's compilation units.
//
// Shared declarations for bootstrap helpers used across focused agent modules.
//
// This header carries the common macros + the cross-module function prototypes. No target
// knowledge lives anywhere in the agent (architecture red line): every class/module name the
// one-shot ops drive is supplied by adhd at runtime.
#ifndef ADH_AGENT_INTERNAL_H
#define ADH_AGENT_INTERNAL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stddef.h>
#include <time.h>
#include <android/log.h>

// Agent build version. Keep it equal to injector/zygisk/module/module.prop: the module ships this
// .so, so "which agent is flashed?" and "which module is flashed?" must not be two different
// answers. Reported by compat_probe and in the hello; the string is already compiled in either
// way, so surfacing it adds no new string to the release image (v88 unaffected).
#define AGENT_VER   "3.7.0"
#define TAG         "rt.agent"
#ifdef __cplusplus
extern "C" {
#endif
int adh_agent_log_verbose(void);
// Direct kernel syscalls so target/user hooks on libc clock_gettime or getpid
// cannot stall controller lease timers, corrupt target identity, or recurse in hooks.
int adh_raw_clock_gettime(clockid_t clk, struct timespec *ts);
pid_t adh_raw_getpid(void);
#ifdef __cplusplus
}
#endif
#define LOGI(...)   do { if (adh_agent_log_verbose()) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__); } while (0)
#define LOGE(...)   __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// Wire framing (v2.0, WS-D): [u32 len BE][u8 type][payload of len bytes].
#define FRAME_JSON     0x01
#define FRAME_CAPTURE  0x02          // reserved (WS-C)
#define FRAME_MAX_IN   (16u << 20)   // inbound (command) payload cap — fail-loud beyond

// ---- util.c ----
void prop(const char *key, char *out, size_t n);
void read_cmdline(char *out, size_t n);
void json_escape(const char *in, char *out, size_t n);
int json_get_str(const char *json, const char *key, char *out, size_t n);
long long json_get_num(const char *json, const char *key);
size_t b64_encode(const unsigned char *in, size_t len, char *out);
int hex2bytes(const char *hex, unsigned char *out, int maxlen);
int adh_parse_u64_csv(const char *csv, unsigned long long *out, int max,
                       int *count_out, char *error, size_t error_size);
long long now_ns(void);

// ---- io.c ----
int send_all(int fd, const char *s, size_t len);
int send_frame(int fd, unsigned char type, const char *payload, size_t len);
int send_line(int fd, const char *s);
/* Capture one synchronous handler result before acknowledging an effect. No
 * socket writes and no global Host send lock are used while this sink is set. */
void adh_frame_capture_begin(int fd, size_t limit);
int adh_frame_capture_end(char **payload, size_t *length);
// 1 when the captured handler tried to emit a frame larger than the capture limit (deterministic
// transport size failure, distinct from a handler that emitted no/malformed frames).
int adh_frame_capture_oversized(void);
void send_oom(int fd, const char *idj, const char *op);
int read_full(int fd, unsigned char *buf, size_t n);
// Only for a connection whose entire lifetime has one writer on this thread.
// Local control results must not queue behind a backpressured Host capture fd.
void adh_frame_single_writer_begin(int fd, size_t max_out, int timeout_ms);
int adh_frame_single_writer_end(void);

// ---- mem.c ----
char *build_maps_json(int limit, int *total, int *truncated);
char *build_maps_json_paged(int offset, int limit, const char *path_filter,
                            const char *perm_filter, const char *addr_hex,
                            size_t max_bytes, int *total_matched,
                            int *emitted_out, int *has_more_out, int *truncated_out);
void cmd_read(int fd, const char *id, const char *addr_hex, long long size, const char *via);
void adh_cmd_bulk_memory(int fd,const char *id,const char *addr_hex,size_t size);
// Deliberate host-driven write (up to 4096 bytes). force:1 may patch a non-writable page; the
// original protection is restored immediately, code pages get an I-cache flush, and the reply
// carries the bytes that were replaced so the host can undo it. No force + a read-only page is
// refused with the mapping's perms in the error, not attempted.
void cmd_write(int fd, const char *id, const char *addr_hex, const char *hex, int force);
// Strict even-length hex validation (hex2bytes stops at the first bad pair; a write may not).
int adh_hex_strict(const char *hex, size_t *len_out);
// The one "what is at this address" query (reads /proc/self/maps). perms is "rwx"-shaped, 5 bytes.
int adh_mem_region_of(unsigned long long addr, char perms[5], unsigned long long *lo_out,
                      unsigned long long *hi_out);
// Copy into the target ONLY inside one already-writable mapping; never faults the caller's thread.
// Used by the native-hook hit-time write.
int adh_mem_write_checked(unsigned long long addr, const void *src, size_t len);

// arm64 TBI / MTE: Scudo hands out heap pointers with a non-zero top byte (0xb4... on this ROM).
// The tag is NOT part of the address: user VA is <= 56 bits. A direct dereference ignores it under
// TBI, but the kernel interfaces do not - /proc/self/mem takes an off_t (a tagged value becomes a
// huge/negative offset -> EINVAL) and /proc/self/maps only lists canonical ranges. Mask the top
// byte for every kernel lookup; keep it for user-space copies so an MTE-tagged pointer still works.
static inline unsigned long long adh_untag(unsigned long long addr) {
    return addr & 0x00ffffffffffffffull;
}
// win_lo/win_hi bound the scan to [lo, hi) (0 = unbounded); regions outside are skipped, and the
// reply echoes the window so a partial scan cannot read like a full one.
void cmd_scan_magic(int fd, const char *id, unsigned long long win_lo, unsigned long long win_hi);
void cmd_search(int fd, const char *id, const char *pat_hex, int limit,
                unsigned long long win_lo, unsigned long long win_hi,
                const char *perm_filter, int anon_only);
void cmd_maps(int fd, const char *id, int offset, int limit,
              const char *path_filter, const char *perm_filter, const char *addr_hex);

// ---- mem_read.c ----
// The one memory-read backend. /proc/self/mem when the target is dumpable, a bounds-checked
// direct read otherwise (see mem_read.c). Callers must not open /proc/self/mem themselves.
int adh_mem_fd(void);
void adh_mem_fd_release(void);
ssize_t adh_mem_pread(void *dst, size_t n, unsigned long long addr);
ssize_t adh_mem_read_direct(void *dst, size_t n, unsigned long long addr);
ssize_t adh_mem_read_safe(void *dst, size_t n, unsigned long long addr);
ssize_t adh_mem_write_safe(unsigned long long addr, const void *src, size_t n);
void adh_mem_mark_command_thread(int on);
ssize_t adh_mem_read_in_region(void *dst, size_t n, unsigned long long addr,
                               unsigned long long region_end);
int adh_mem_region_end(unsigned long long addr, unsigned long long *end);
int adh_mem_backend(void);
const char *adh_mem_backend_name(void);
int adh_mem_open_errno(void);
const char *adh_mem_set_backend(const char *name);
int adh_mem_forced_direct(void);
void cmd_mem_backend(int fd, const char *id, const char *backend);

// ---- fs.c ----
void cmd_list_dir(int fd, const char *id, const char *path);
void cmd_read_file(int fd, const char *id, const char *path);
int adh_fs_open_local_regular(const char *path,const char **error);
void adh_cmd_bulk_prepare(int fd,const char *id,const char *request);
void adh_cmd_bulk_release(int fd,const char *id,const char *request);
void adh_cmd_bulk_file(int fd,const char *id,const char *transfer_id,
                       unsigned long long offset,size_t size);
void adh_cmd_bulk_trace(int fd,const char *id,unsigned long long trace_id,
                        unsigned long long offset,int limit,const char *format);
int adh_bulk_release_owned(const char *transfer_id,unsigned long long epoch);
// Local-only filesystem policy. The legacy Host does not enter this TLS scope.
// Cooperative checks bound work between syscalls, NOT uninterruptible kernel I/O.
#define ADH_LOCAL_FS_MAX_BYTES (256u << 10)
#define ADH_LOCAL_FS_MAX_ENTRIES 256
#define ADH_LOCAL_FS_BUDGET_NS 250000000LL
void adh_fs_local_scope_begin(void);
void adh_fs_local_scope_end(void);
int adh_fs_local_scope_active(void);

#endif
