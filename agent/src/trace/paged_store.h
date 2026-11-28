#ifndef ADH_TRACE_PAGED_STORE_H
#define ADH_TRACE_PAGED_STORE_H
#include <stddef.h>
/* Raw bounded instruction records only; execution remains in qbdi_trace.c. */
struct QInsn {unsigned long long addr;char text[56];};
extern struct QInsn *adh_trace_paged_records;
extern int adh_trace_paged_count;
extern unsigned long long adh_trace_paged_id;
int adh_trace_paged_begin(int capacity,char *error,int error_size);
void adh_trace_paged_end(int success);
#endif
