#include "paged_store.h"
#include "qbdi_trace.h"
#include "../bootstrap/agent_internal.h"
#include "../bootstrap/runtime_control.h"
#include <limits.h>
#include <pthread.h>

struct QInsn *adh_trace_paged_records;
struct QRegs *adh_trace_paged_regs;
uint64_t *adh_trace_paged_compact;
struct QEdge *adh_trace_paged_edges;
struct QHeatmapEntry *adh_trace_paged_heatmap;
int adh_trace_paged_mode;
int adh_trace_paged_count;
unsigned long long adh_trace_paged_id;
static pthread_mutex_t paged_lock=PTHREAD_MUTEX_INITIALIZER;
static unsigned long long paged_epoch;

static const char *trace_mode_name(int mode) {
    if (mode == ADH_QTRACE_MODE_COMPACT) return "compact";
    if (mode == ADH_QTRACE_MODE_EDGE) return "edge";
    if (mode == ADH_QTRACE_MODE_HEATMAP) return "heatmap";
    return "full";
}

static int paged_has_active_buffer(void) {
    return adh_trace_paged_records != NULL || adh_trace_paged_compact != NULL ||
           adh_trace_paged_edges != NULL || adh_trace_paged_heatmap != NULL;
}

static void paged_free_buffers(void) {
    free(adh_trace_paged_records); adh_trace_paged_records = NULL;
    free(adh_trace_paged_regs);    adh_trace_paged_regs = NULL;
    free(adh_trace_paged_compact); adh_trace_paged_compact = NULL;
    free(adh_trace_paged_edges);   adh_trace_paged_edges = NULL;
    free(adh_trace_paged_heatmap); adh_trace_paged_heatmap = NULL;
    adh_trace_paged_count = 0;
    adh_trace_paged_mode = ADH_QTRACE_MODE_FULL;
}

int adh_trace_paged_begin_mode(int mode,int capacity,int record_regs,char *out,int outsz) {
    int max_cap = ADH_QTRACE_FULL_MAX;
    if (mode == ADH_QTRACE_MODE_COMPACT) max_cap = ADH_QTRACE_COMPACT_MAX;
    else if (mode == ADH_QTRACE_MODE_EDGE) max_cap = ADH_QTRACE_EDGE_MAX;
    else if (mode == ADH_QTRACE_MODE_HEATMAP) max_cap = ADH_QTRACE_HEATMAP_MAX;
    else if (mode == ADH_QTRACE_MODE_FULL) max_cap = record_regs ? ADH_QTRACE_FULL_REGS_MAX : ADH_QTRACE_FULL_MAX;
    else { snprintf(out,outsz,"\"ok\":false,\"error\":\"invalid trace mode\""); return -1; }
    if (mode != ADH_QTRACE_MODE_FULL && record_regs) {
        snprintf(out,outsz,"\"ok\":false,\"error\":\"recordRegs is supported only in mode=full\""); return -1;
    }
    if(capacity<1||capacity>max_cap||!adh_controller_install_permitted(adh_controller_current_epoch())||
       !adh_controller_resource_allowed("trace",NULL,adh_controller_current_epoch())){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_NOT_OWNED\"");return -1;}
    if(adh_qbdi_armed_busy()){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    if(pthread_mutex_trylock(&paged_lock)){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    if(adh_qbdi_armed_busy()){pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    if(adh_trace_paged_id==ULLONG_MAX){pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_ID_EXHAUSTED\"");return -1;}

    struct QInsn *next_rec = NULL;
    struct QRegs *next_regs = NULL;
    uint64_t *next_compact = NULL;
    struct QEdge *next_edges = NULL;
    struct QHeatmapEntry *next_heatmap = NULL;
    if (mode == ADH_QTRACE_MODE_COMPACT) {
        next_compact = (uint64_t *)calloc((size_t)capacity, sizeof(*next_compact));
        if (!next_compact) { pthread_mutex_unlock(&paged_lock); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace allocation failed\""); return -1; }
    } else if (mode == ADH_QTRACE_MODE_EDGE) {
        next_edges = (struct QEdge *)calloc((size_t)capacity, sizeof(*next_edges));
        if (!next_edges) { pthread_mutex_unlock(&paged_lock); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace allocation failed\""); return -1; }
    } else if (mode == ADH_QTRACE_MODE_HEATMAP) {
        next_heatmap = (struct QHeatmapEntry *)calloc((size_t)ADH_QTRACE_HEATMAP_SLOTS, sizeof(*next_heatmap));
        if (!next_heatmap) { pthread_mutex_unlock(&paged_lock); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace allocation failed\""); return -1; }
    } else {
        next_rec = (struct QInsn *)calloc((size_t)capacity, sizeof(*next_rec));
        next_regs = record_regs ? (struct QRegs *)calloc((size_t)capacity, sizeof(*next_regs)) : NULL;
        if(!next_rec||(record_regs&&!next_regs)){free(next_rec);free(next_regs);pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"trace allocation failed\"");return -1;}
    }

    if(paged_has_active_buffer()){char previous[32];snprintf(previous,sizeof(previous),"%llu",adh_trace_paged_id);adh_controller_resource_done("trace",previous,paged_epoch,1);}
    paged_free_buffers();
    adh_trace_paged_records = next_rec;
    adh_trace_paged_regs = next_regs;
    adh_trace_paged_compact = next_compact;
    adh_trace_paged_edges = next_edges;
    adh_trace_paged_heatmap = next_heatmap;
    adh_trace_paged_mode = mode;
    adh_trace_paged_count = 0;
    adh_trace_paged_id++;
    paged_epoch = adh_controller_current_epoch();
    char id[32];snprintf(id,sizeof(id),"%llu",adh_trace_paged_id);adh_controller_resource("trace",id,paged_epoch);
    return 0;
}

int adh_trace_paged_begin_ex(int capacity,int record_regs,char *out,int outsz) {
    return adh_trace_paged_begin_mode(ADH_QTRACE_MODE_FULL, capacity, record_regs, out, outsz);
}

int adh_trace_paged_begin(int capacity,char *out,int outsz) {
    return adh_trace_paged_begin_mode(ADH_QTRACE_MODE_FULL, capacity, 0, out, outsz);
}

void adh_trace_paged_end(int success) {
    if(!success){paged_free_buffers();char id[32];snprintf(id,sizeof(id),"%llu",adh_trace_paged_id);adh_controller_resource_done("trace",id,paged_epoch,1);}
    pthread_mutex_unlock(&paged_lock);
}

void adh_trace_paged_end_abandoned(int free_buffers) {
    if (free_buffers) {
        paged_free_buffers();
    } else {
        adh_trace_paged_records = NULL;
        adh_trace_paged_regs = NULL;
        adh_trace_paged_compact = NULL;
        adh_trace_paged_edges = NULL;
        adh_trace_paged_heatmap = NULL;
        adh_trace_paged_count = 0;
        adh_trace_paged_mode = ADH_QTRACE_MODE_FULL;
    }
    char id[32];
    snprintf(id, sizeof(id), "%llu", adh_trace_paged_id);
    adh_controller_resource_done("trace", id, paged_epoch, 1);
    pthread_mutex_unlock(&paged_lock);
}

void adh_trace_paged_discard_if_id(unsigned long long trace_id) {
    if (!trace_id) return;
    pthread_mutex_lock(&paged_lock);
    if (paged_has_active_buffer() && adh_trace_paged_id == trace_id) {
        paged_free_buffers();
        char id[32];
        snprintf(id, sizeof(id), "%llu", trace_id);
        adh_controller_resource_done("trace", id, paged_epoch, 1);
    }
    pthread_mutex_unlock(&paged_lock);
}

void adh_trace_paged_abandon_if_id(unsigned long long trace_id, int free_buffers) {
    if (!trace_id) return;
    pthread_mutex_lock(&paged_lock);
    if (paged_has_active_buffer() && adh_trace_paged_id == trace_id) {
        if (free_buffers) {
            paged_free_buffers();
        } else {
            // Detach global pointers WITHOUT calling free() while a wedged worker thread may still
            // hold pointers inside RunCtx: prevents use-after-free if the blocked thread wakes later.
            adh_trace_paged_records = NULL;
            adh_trace_paged_regs = NULL;
            adh_trace_paged_compact = NULL;
            adh_trace_paged_edges = NULL;
            adh_trace_paged_heatmap = NULL;
            adh_trace_paged_count = 0;
            adh_trace_paged_mode = ADH_QTRACE_MODE_FULL;
        }
        char id[32];
        snprintf(id, sizeof(id), "%llu", trace_id);
        adh_controller_resource_done("trace", id, paged_epoch, 1);
    }
    pthread_mutex_unlock(&paged_lock);
}

int adh_qbdi_read_ex(unsigned long long trace_id,int offset,int limit,int release,int binary_format,char*out,int outsz) {
    char id[32];snprintf(id,sizeof(id),"%llu",trace_id);
    if(!adh_controller_resource_allowed("trace",id,adh_controller_current_epoch())){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_NOT_OWNED\"");return -1;}
    if(adh_qbdi_armed_busy()){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    if(pthread_mutex_trylock(&paged_lock)){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    int result=-1;
    if(adh_qbdi_armed_busy()){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");goto done;}
    if(!paged_has_active_buffer()||!trace_id||trace_id!=adh_trace_paged_id||paged_epoch!=adh_controller_current_epoch()){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace expired, released, replaced or not owned; do not join runs\"");goto done;}
    if(release){paged_free_buffers();adh_controller_resource_done("trace",id,paged_epoch,1);result=snprintf(out,outsz,"\"ok\":true,\"released\":true,\"traceId\":%llu",trace_id);goto done;}

    if (binary_format && adh_trace_paged_mode == ADH_QTRACE_MODE_FULL && adh_trace_paged_records) {
        // Compact binary framing for mode="full" (ADH-14): packs 200-512 full rows per 64 KiB frame
        // (8-10x fewer RPCs than JSON paging) while preserving mem[0..3], val_hi (NEON 128b), and nzcv.
        const int max_lim = 512;
        if (offset < 0 || adh_trace_paged_count <= 0 || offset >= adh_trace_paged_count || limit < 1 || limit > max_lim) {
            snprintf(out, outsz, "\"ok\":false,\"error\":\"offset outside recording or full binary limit outside 1..%d\"", max_lim);
            goto done;
        }
        const int header_reserve = 260;
        if (outsz <= header_reserve + 128) {
            snprintf(out, outsz, "\"ok\":false,\"error\":\"binary trace page does not fit\"");
            goto done;
        }
        // Raw byte budget so base64 (~4/3x) fits comfortably inside outsz
        size_t max_raw = ((size_t)(outsz - header_reserve) * 3u) / 4u;
        if (max_raw > 44000u) max_raw = 44000u;
        unsigned char *raw = (unsigned char *)malloc(max_raw + 16u);
        if (!raw) { snprintf(out, outsz, "\"ok\":false,\"error\":\"trace page allocation failed\""); goto done; }
        size_t pos = 8; // [magic 'QFL1':4][count:u32]
        int cnt = 0;
        int max_end_b = offset + limit;
        if (max_end_b > adh_trace_paged_count) max_end_b = adh_trace_paged_count;
        for (int i = offset; i < max_end_b; i++) {
            const struct QInsn *rec = &adh_trace_paged_records[i];
            size_t tlen = strnlen(rec->text, sizeof(rec->text) - 1);
            uint8_t mn = rec->mem_n > ADH_QINSN_MAX_MEM ? ADH_QINSN_MAX_MEM : rec->mem_n;
            uint8_t hreg = (rec->has_regs && adh_trace_paged_regs) ? 1u : 0u;
            size_t need = 8u + 4u + tlen + (size_t)mn * 28u + (hreg ? (33u * 8u) : 0u);
            if (pos + need > max_raw) {
                if (cnt == 0) { free(raw); snprintf(out, outsz, "\"ok\":false,\"error\":\"binary trace row does not fit\""); goto done; }
                break;
            }
            uint64_t addr64 = (uint64_t)rec->addr;
            memcpy(raw + pos, &addr64, 8); pos += 8;
            raw[pos++] = (uint8_t)tlen;
            raw[pos++] = mn;
            raw[pos++] = hreg;
            raw[pos++] = 0;
            if (tlen) { memcpy(raw + pos, rec->text, tlen); pos += tlen; }
            for (uint8_t m = 0; m < mn; m++) {
                uint64_t ma = rec->mem[m].addr, mv = rec->mem[m].val, mvh = rec->mem[m].val_hi;
                memcpy(raw + pos, &ma, 8); pos += 8;
                memcpy(raw + pos, &mv, 8); pos += 8;
                memcpy(raw + pos, &mvh, 8); pos += 8;
                raw[pos++] = rec->mem[m].op;
                raw[pos++] = rec->mem[m].size;
                raw[pos++] = 0;
                raw[pos++] = 0;
            }
            if (hreg) {
                const struct QRegs *rg = &adh_trace_paged_regs[i];
                memcpy(raw + pos, rg->x, 31u * 8u); pos += 31u * 8u;
                memcpy(raw + pos, &rg->sp, 8); pos += 8;
                memcpy(raw + pos, &rg->nzcv, 8); pos += 8;
            }
            cnt++;
        }
        memcpy(raw, "QFL1", 4);
        uint32_t cnt32 = (uint32_t)cnt;
        memcpy(raw + 4, &cnt32, 4);
        size_t b64_need = ((pos + 2u) / 3u) * 4u + 1u;
        char *b64 = (char *)malloc(b64_need + 16u);
        if (!b64) { free(raw); snprintf(out, outsz, "\"ok\":false,\"error\":\"trace page allocation failed\""); goto done; }
        size_t b64_len = b64_encode(raw, pos, b64);
        b64[b64_len] = 0;
        free(raw);
        result = snprintf(out, outsz,
            "\"ok\":true,\"traceId\":%llu,\"mode\":\"full\",\"format\":\"bin\",\"recordBytes\":0,"
            "\"offset\":%d,\"nextOffset\":%d,\"total\":%d,\"count\":%d,\"dataB64\":\"%s\"",
            trace_id, offset, offset + cnt, adh_trace_paged_count, cnt, b64);
        free(b64);
        goto done;
    }

    if (binary_format && (adh_trace_paged_mode == ADH_QTRACE_MODE_COMPACT ||
                          adh_trace_paged_mode == ADH_QTRACE_MODE_EDGE ||
                          adh_trace_paged_mode == ADH_QTRACE_MODE_HEATMAP)) {
        const int is_edge = (adh_trace_paged_mode == ADH_QTRACE_MODE_EDGE);
        const int is_heatmap = (adh_trace_paged_mode == ADH_QTRACE_MODE_HEATMAP);
        const int rec_bytes = is_heatmap ? (int)sizeof(struct QHeatmapEntry)
                            : (is_edge ? (int)sizeof(struct QEdge) : (int)sizeof(uint64_t));
        const int max_lim = is_heatmap ? 1024 : (is_edge ? 1536 : 4096);
        if (offset < 0 || adh_trace_paged_count <= 0 || offset >= adh_trace_paged_count || limit < 1 || limit > max_lim) {
            snprintf(out,outsz,"\"ok\":false,\"error\":\"offset outside recording or binary limit outside 1..%d\"", max_lim);
            goto done;
        }
        int cnt = adh_trace_paged_count - offset;
        if (cnt > limit) cnt = limit;
        const size_t raw_bytes = (size_t)cnt * (size_t)rec_bytes;
        const size_t b64_need = ((raw_bytes + 2u) / 3u) * 4u + 1u;
        const int header_reserve = 220;
        if ((size_t)outsz <= (size_t)header_reserve + b64_need) {
            snprintf(out,outsz,"\"ok\":false,\"error\":\"binary trace page does not fit\"");
            goto done;
        }
        char *b64 = (char *)malloc(b64_need + 16u);
        if (!b64) { snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page allocation failed\""); goto done; }
        const unsigned char *src = is_heatmap
            ? (const unsigned char *)(adh_trace_paged_heatmap + offset)
            : (is_edge
                ? (const unsigned char *)(adh_trace_paged_edges + offset)
                : (const unsigned char *)(adh_trace_paged_compact + offset));
        size_t b64_len = b64_encode(src, raw_bytes, b64);
        b64[b64_len] = 0;
        int actual_end = offset + cnt;
        result = snprintf(out, outsz,
            "\"ok\":true,\"traceId\":%llu,\"mode\":\"%s\",\"format\":\"bin\",\"recordBytes\":%d,"
            "\"offset\":%d,\"nextOffset\":%d,\"total\":%d,\"count\":%d,\"dataB64\":\"%s\"",
            trace_id, trace_mode_name(adh_trace_paged_mode), rec_bytes,
            offset, actual_end, adh_trace_paged_count, cnt, b64);
        free(b64);
        goto done;
    }

    if(offset<0||adh_trace_paged_count<=0||offset>=adh_trace_paged_count||limit<1||limit>128){snprintf(out,outsz,"\"ok\":false,\"error\":\"offset outside recording or limit outside 1..128\"");goto done;}
    int max_end=offset+limit;if(max_end>adh_trace_paged_count)max_end=adh_trace_paged_count;
    // Reserve header headroom so adaptive page truncation can report the exact nextOffset.
    const int header_reserve=180;
    if(outsz<=header_reserve+64){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\"");goto done;}
    size_t items_cap=(size_t)(outsz-header_reserve);
    char *items=malloc(items_cap);
    if(!items){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page allocation failed\"");goto done;}
    size_t ioff=0;
    int actual_end=offset;
    for(int i=offset;i<max_end;i++) {
        char row[1536];
        size_t roff=0;
        if (adh_trace_paged_mode == ADH_QTRACE_MODE_COMPACT && adh_trace_paged_compact) {
            int rn = snprintf(row, sizeof(row), "%s{\"seq\":%d,\"addr\":\"0x%llx\",\"text\":\"\"}",
                              i == offset ? "" : ",", i, (unsigned long long)adh_trace_paged_compact[i]);
            if (rn < 0 || (size_t)rn >= sizeof(row)) break;
            roff = (size_t)rn;
        } else if (adh_trace_paged_mode == ADH_QTRACE_MODE_EDGE && adh_trace_paged_edges) {
            const struct QEdge *e = &adh_trace_paged_edges[i];
            int rn = snprintf(row, sizeof(row), "%s{\"seq\":%d,\"execSeq\":%llu,\"from\":\"0x%llx\",\"to\":\"0x%llx\",\"addr\":\"0x%llx\",\"text\":\"\"}",
                              i == offset ? "" : ",", i, (unsigned long long)e->seq,
                              (unsigned long long)e->from_pc, (unsigned long long)e->to_pc,
                              (unsigned long long)e->to_pc);
            if (rn < 0 || (size_t)rn >= sizeof(row)) break;
            roff = (size_t)rn;
        } else if (adh_trace_paged_mode == ADH_QTRACE_MODE_HEATMAP && adh_trace_paged_heatmap) {
            const struct QHeatmapEntry *h = &adh_trace_paged_heatmap[i];
            int rn = snprintf(row, sizeof(row),
                              "%s{\"seq\":%llu,\"edgeIndex\":%d,\"from\":\"0x%llx\",\"to\":\"0x%llx\",\"addr\":\"0x%llx\",\"hits\":%llu,\"firstSeq\":%llu,\"lastSeq\":%llu,\"text\":\"\"}",
                              i == offset ? "" : ",",
                              (unsigned long long)h->first_seq, i,
                              (unsigned long long)h->from_pc, (unsigned long long)h->to_pc,
                              (unsigned long long)h->to_pc, (unsigned long long)h->hits,
                              (unsigned long long)h->first_seq, (unsigned long long)h->last_seq);
            if (rn < 0 || (size_t)rn >= sizeof(row)) break;
            roff = (size_t)rn;
        } else if (adh_trace_paged_records) {
            const struct QInsn *rec=&adh_trace_paged_records[i];
            char text[337];json_escape(rec->text,text,sizeof(text));
            int rn=snprintf(row,sizeof(row),"%s{\"seq\":%d,\"addr\":\"0x%llx\",\"text\":\"%s\"",
                            i==offset?"":",",i,rec->addr,text);
            if(rn<0||(size_t)rn>=sizeof(row)-32) break;
            roff=(size_t)rn;
            if(rec->mem_n>0) {
                int mn=snprintf(row+roff,sizeof(row)-roff,",\"mem\":[");
                if(mn<0||(size_t)mn>=sizeof(row)-roff) break;
                roff+=(size_t)mn;
                uint8_t cnt=rec->mem_n>ADH_QINSN_MAX_MEM?ADH_QINSN_MAX_MEM:rec->mem_n;
                for(uint8_t m=0;m<cnt;m++) {
                    const char *op_s=rec->mem[m].op==3?"rw":(rec->mem[m].op==2?"w":"r");
                    if (rec->mem[m].size > 8 && rec->mem[m].val_hi != 0) {
                        mn=snprintf(row+roff,sizeof(row)-roff,"%s{\"op\":\"%s\",\"addr\":\"0x%llx\",\"size\":%u,\"val\":\"0x%llx\",\"valHi\":\"0x%llx\"}",
                                    m?",":"",op_s,(unsigned long long)rec->mem[m].addr,(unsigned)rec->mem[m].size,
                                    (unsigned long long)rec->mem[m].val,(unsigned long long)rec->mem[m].val_hi);
                    } else {
                        mn=snprintf(row+roff,sizeof(row)-roff,"%s{\"op\":\"%s\",\"addr\":\"0x%llx\",\"size\":%u,\"val\":\"0x%llx\"}",
                                    m?",":"",op_s,(unsigned long long)rec->mem[m].addr,(unsigned)rec->mem[m].size,
                                    (unsigned long long)rec->mem[m].val);
                    }
                    if(mn<0||(size_t)mn>=sizeof(row)-roff) { roff=sizeof(row); break; }
                    roff+=(size_t)mn;
                }
                if(roff>=sizeof(row)-4) break;
                row[roff++]=']';
                row[roff]=0;
            }
            if(rec->has_regs&&adh_trace_paged_regs) {
                const struct QRegs *rg=&adh_trace_paged_regs[i];
                int rgn=snprintf(row+roff,sizeof(row)-roff,",\"sp\":\"0x%llx\",\"nzcv\":\"0x%llx\",\"regs\":[",
                                 (unsigned long long)rg->sp,(unsigned long long)rg->nzcv);
                if(rgn<0||(size_t)rgn>=sizeof(row)-roff) break;
                roff+=(size_t)rgn;
                for(int r=0;r<31;r++) {
                    rgn=snprintf(row+roff,sizeof(row)-roff,"%s\"0x%llx\"",r?",":"",(unsigned long long)rg->x[r]);
                    if(rgn<0||(size_t)rgn>=sizeof(row)-roff) { roff=sizeof(row); break; }
                    roff+=(size_t)rgn;
                }
                if(roff>=sizeof(row)-4) break;
                row[roff++]=']';
                row[roff]=0;
            }
            if(roff+2>=sizeof(row)) break;
            row[roff++]='}';
            row[roff]=0;
        } else {
            break;
        }
        if(ioff+roff+2>=items_cap) {
            if(actual_end==offset) { free(items); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\""); goto done; }
            break;
        }
        memcpy(items+ioff,row,roff);
        ioff+=roff;
        actual_end=i+1;
    }
    items[ioff]=0;
    int o=snprintf(out,outsz,"\"ok\":true,\"traceId\":%llu,\"mode\":\"%s\",\"offset\":%d,\"nextOffset\":%d,\"total\":%d,\"insns\":[",
                   trace_id,trace_mode_name(adh_trace_paged_mode),offset,actual_end,adh_trace_paged_count);
    if(o<0||(size_t)o+ioff+2>=(size_t)outsz) {
        free(items); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\""); goto done;
    }
    memcpy(out+o,items,ioff);
    o+=(int)ioff;
    free(items);
    result=o+snprintf(out+o,(size_t)(outsz-o),"]");
done:pthread_mutex_unlock(&paged_lock);return result;
}

int adh_qbdi_read(unsigned long long trace_id,int offset,int limit,int release,char*out,int outsz) {
    return adh_qbdi_read_ex(trace_id,offset,limit,release,0,out,outsz);
}
