// Synthetic data only. These targets neither inspect nor alter other processes.
#include "regression_targets.h"
#include <string.h>
#include <errno.h>
#ifdef __ANDROID__
#include <unistd.h>
#include <sys/mman.h>
#elif defined(_WIN32)
#include <malloc.h>
#else
#include <stdlib.h>
#endif

#define EXPORTED __attribute__((noinline, used, visibility("default")))
static volatile uint64_t stack_values[11] = {11,22,33,44,55,66,77,88,99,110,121};
static uint64_t stack_out = 132;
static volatile uint64_t stack_sink;
enum { ALL_FF_BYTES = 65536 };
static unsigned char *all_ff;

__attribute__((constructor)) static void regression_init(void) {
#ifdef __ANDROID__
    void *mapping = mmap(NULL, ALL_FF_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return;
    all_ff = mapping; // the full range belongs to one anonymous VMA, not ELF .bss
#elif defined(_WIN32)
    all_ff = _aligned_malloc(ALL_FF_BYTES, ALL_FF_BYTES);
#else
    all_ff = aligned_alloc(ALL_FF_BYTES, ALL_FF_BYTES);
#endif
    if (all_ff) memset(all_ff, 0xff, ALL_FF_BYTES);
}

// AAPCS64 x0..x7 plus FOUR real stack arguments (a8, a9, a10 and out-pointer a11).
// a11 contributes its initial pointee with weight 12, avoiding ASLR-dependent results.
EXPORTED uint64_t adh_stack_args_target(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                        uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                                        uint64_t a8, uint64_t a9, uint64_t a10, uint64_t *a11) {
    uint64_t sum = a0 + 2*a1 + 3*a2 + 4*a3 + 5*a4 + 6*a5 + 7*a6 + 8*a7 +
                   9*a8 + 10*a9 + 11*a10 + 12*(*a11);
    *a11 = sum + UINT64_C(0x1200);
    return sum;
}

struct adh_stack_table { adh_stack_args_fn target; };
const volatile struct adh_stack_table adh_stack_args_vtable = { adh_stack_args_target };

#define STACK_INPUTS stack_values[0],stack_values[1],stack_values[2],stack_values[3], \
    stack_values[4],stack_values[5],stack_values[6],stack_values[7],stack_values[8], \
    stack_values[9],stack_values[10],&stack_out

EXPORTED uint64_t adh_stack_args_site_probe(void) {
    stack_out = 132;
    uint64_t result = adh_stack_args_target(STACK_INPUTS);
    stack_sink = result; // retain a real BL, not a tail call
    return result;
}
EXPORTED uint64_t adh_stack_args_vtable_probe(void) {
    stack_out = 132;
    uint64_t result = adh_stack_args_vtable.target(STACK_INPUTS);
    stack_sink = result;
    return result;
}
EXPORTED uintptr_t adh_stack_args_out_addr(void) { return (uintptr_t)&stack_out; }
EXPORTED uintptr_t adh_stack_args_vtable_addr(void) { return (uintptr_t)&adh_stack_args_vtable; }
EXPORTED uint64_t adh_stack_args_out_value(void) { return stack_out; }
EXPORTED uintptr_t adh_all_ff_64k_addr(void) { return (uintptr_t)all_ff; }
EXPORTED uint32_t adh_all_ff_64k_checksum(void) {
    uint32_t sum = 0;
    if (!all_ff) return 0; // allocation failure is an explicit failed fixture oracle
    for (size_t i=0;i<ALL_FF_BYTES;++i) sum += all_ff[i];
    return sum; // 16711680 == 65536 * 255
}
EXPORTED double adh_noarg_double_return(void) { return 3.141592653589793; }

EXPORTED int adh_efault_write_probe(struct adh_efault_result *result) {
    memset(result, 0, sizeof(*result));
#ifdef __ANDROID__
    int fds[2];
    if (pipe(fds) != 0) { result->setup_errno=errno; return 0; }
    // /dev/null does NOT copy_from_user and can succeed for invalid pointers. A pipe must copy.
    volatile uintptr_t bad_buffer = 0x1000, bad_path = 0x1;
    errno = 0;
    result->write_result = write(fds[1], (const void *)bad_buffer, 16);
    result->write_errno = errno;
    errno = 0;
    result->access_result = access((const char *)bad_path, F_OK);
    result->access_errno = errno;
    close(fds[0]); close(fds[1]);
    return (result->write_result == -1 && result->write_errno == EFAULT ? 1 : 0) |
           (result->access_result == -1 && result->access_errno == EFAULT ? 2 : 0);
#else
    result->setup_errno = ENOSYS; // host arithmetic tests do not execute Android libc probes
    return 0;
#endif
}
