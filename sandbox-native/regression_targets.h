#ifndef ADH_SANDBOX_REGRESSION_TARGETS_H
#define ADH_SANDBOX_REGRESSION_TARGETS_H
#include <stdint.h>
#include <stddef.h>

#define ADH_STACK_EXPECTED UINT64_C(7150)
#define ADH_STACK_OUT_EXPECTED UINT64_C(11758)
typedef uint64_t (*adh_stack_args_fn)(uint64_t, uint64_t, uint64_t, uint64_t,
                                    uint64_t, uint64_t, uint64_t, uint64_t,
                                    uint64_t, uint64_t, uint64_t, uint64_t *);
uint64_t adh_stack_args_target(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                              uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                              uint64_t a8, uint64_t a9, uint64_t a10, uint64_t *a11);
uint64_t adh_stack_args_site_probe(void);
uint64_t adh_stack_args_vtable_probe(void);
uintptr_t adh_stack_args_out_addr(void);
uintptr_t adh_stack_args_vtable_addr(void);
uint64_t adh_stack_args_out_value(void);
uintptr_t adh_all_ff_64k_addr(void);
uint32_t adh_all_ff_64k_checksum(void);
double adh_noarg_double_return(void);
struct adh_efault_result { long write_result; int write_errno; int access_result; int access_errno; int setup_errno; };
int adh_efault_write_probe(struct adh_efault_result *result);
#endif
