#ifndef ADH_TRACE_PAGED_STORE_H
#define ADH_TRACE_PAGED_STORE_H
#include <stddef.h>
#include <stdint.h>
/* Raw bounded instruction records only; execution remains in qbdi_trace.c. */
#define ADH_QINSN_MAX_MEM 4
struct QMemAccess {
    uint64_t addr;
    uint64_t val;
    uint64_t val_hi; // upper 64 bits for 128-bit NEON loads/stores when size > 8
    uint8_t op;      // 1=r, 2=w, 3=rw
    uint8_t size;    // bytes accessed
};
struct QInsn {
    unsigned long long addr;
    char text[56];
    uint8_t mem_n;
    uint8_t has_regs;
    struct QMemAccess mem[ADH_QINSN_MAX_MEM];
};
struct QRegs {
    uint64_t x[31];
    uint64_t sp;
    uint64_t nzcv;
};
struct QEdge {
    uint64_t seq;
    uint64_t from_pc;
    uint64_t to_pc;
};
_Static_assert(sizeof(struct QEdge) == 24, "QEdge must remain 24 bytes packed for binary trace paging");
struct QHeatmapEntry {
    uint64_t from_pc;
    uint64_t to_pc;
    uint64_t hits;
    uint64_t first_seq;
    uint64_t last_seq;
};
_Static_assert(sizeof(struct QHeatmapEntry) == 40, "QHeatmapEntry must remain 40 bytes packed for binary trace paging");
extern struct QInsn *adh_trace_paged_records;
extern struct QRegs *adh_trace_paged_regs;
extern uint64_t *adh_trace_paged_compact;
extern struct QEdge *adh_trace_paged_edges;
extern struct QHeatmapEntry *adh_trace_paged_heatmap;
extern int adh_trace_paged_mode;
extern int adh_trace_paged_count;
extern unsigned long long adh_trace_paged_id;
int adh_trace_paged_begin(int capacity,char *error,int error_size);
int adh_trace_paged_begin_ex(int capacity,int record_regs,char *error,int error_size);
int adh_trace_paged_begin_mode(int mode,int capacity,int record_regs,char *error,int error_size);
void adh_trace_paged_end(int success);
void adh_trace_paged_end_abandoned(int free_buffers);
void adh_trace_paged_discard_if_id(unsigned long long trace_id);
/* Detach an abandoned/wedged armed trace from paged_store so future traces are unblocked.
 * Pass free_buffers=0 whenever the worker thread may still be alive (prevents use-after-free). */
void adh_trace_paged_abandon_if_id(unsigned long long trace_id, int free_buffers);
#endif
