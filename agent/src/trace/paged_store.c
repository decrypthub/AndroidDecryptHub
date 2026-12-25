#include "paged_store.h"
#include "qbdi_trace.h"
#include "../bootstrap/agent_internal.h"
#include "../bootstrap/runtime_control.h"
#include <limits.h>
#include <pthread.h>
struct QInsn *adh_trace_paged_records;
struct QRegs *adh_trace_paged_regs;
int adh_trace_paged_count;
unsigned long long adh_trace_paged_id;
static pthread_mutex_t paged_lock=PTHREAD_MUTEX_INITIALIZER;
static unsigned long long paged_epoch;
int adh_trace_paged_begin_ex(int capacity,int record_regs,char *out,int outsz) {
    if(capacity<1||capacity>65536||(record_regs&&capacity>32768)||!adh_controller_install_permitted(adh_controller_current_epoch())||
       !adh_controller_resource_allowed("trace",NULL,adh_controller_current_epoch())){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_NOT_OWNED\"");return -1;}
    if(pthread_mutex_trylock(&paged_lock)){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    if(adh_trace_paged_id==ULLONG_MAX){pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_ID_EXHAUSTED\"");return -1;}
    struct QInsn *next=calloc((size_t)capacity,sizeof(*next));
    struct QRegs *next_regs=record_regs?calloc((size_t)capacity,sizeof(*next_regs)):NULL;
    if(!next||(record_regs&&!next_regs)){free(next);free(next_regs);pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"trace allocation failed\"");return -1;}
    if(adh_trace_paged_records){char previous[32];snprintf(previous,sizeof(previous),"%llu",adh_trace_paged_id);adh_controller_resource_done("trace",previous,paged_epoch,1);}
    free(adh_trace_paged_records);free(adh_trace_paged_regs);
    adh_trace_paged_records=next;adh_trace_paged_regs=next_regs;adh_trace_paged_count=0;adh_trace_paged_id++;paged_epoch=adh_controller_current_epoch();
    char id[32];snprintf(id,sizeof(id),"%llu",adh_trace_paged_id);adh_controller_resource("trace",id,paged_epoch);return 0;
}
int adh_trace_paged_begin(int capacity,char *out,int outsz) {
    return adh_trace_paged_begin_ex(capacity,0,out,outsz);
}
void adh_trace_paged_end(int success) {
    if(!success){free(adh_trace_paged_records);adh_trace_paged_records=NULL;free(adh_trace_paged_regs);adh_trace_paged_regs=NULL;adh_trace_paged_count=0;char id[32];snprintf(id,sizeof(id),"%llu",adh_trace_paged_id);adh_controller_resource_done("trace",id,paged_epoch,1);}
    pthread_mutex_unlock(&paged_lock);
}
int adh_qbdi_read(unsigned long long trace_id,int offset,int limit,int release,char*out,int outsz) {
    char id[32];snprintf(id,sizeof(id),"%llu",trace_id);
    if(!adh_controller_resource_allowed("trace",id,adh_controller_current_epoch())){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_NOT_OWNED\"");return -1;}
    if(pthread_mutex_trylock(&paged_lock)){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    int result=-1;
    if(!adh_trace_paged_records||!trace_id||trace_id!=adh_trace_paged_id||paged_epoch!=adh_controller_current_epoch()){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace expired, released, replaced or not owned; do not join runs\"");goto done;}
    if(release){free(adh_trace_paged_records);adh_trace_paged_records=NULL;free(adh_trace_paged_regs);adh_trace_paged_regs=NULL;adh_trace_paged_count=0;adh_controller_resource_done("trace",id,paged_epoch,1);result=snprintf(out,outsz,"\"ok\":true,\"released\":true,\"traceId\":%llu",trace_id);goto done;}
    if(offset<0||offset>adh_trace_paged_count||limit<1||limit>128){snprintf(out,outsz,"\"ok\":false,\"error\":\"offset outside recording or limit outside 1..128\"");goto done;}
    int max_end=offset+limit;if(max_end>adh_trace_paged_count)max_end=adh_trace_paged_count;
    // Reserve header headroom so adaptive page truncation can report the exact nextOffset.
    const int header_reserve=160;
    if(outsz<=header_reserve+64){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\"");goto done;}
    size_t items_cap=(size_t)(outsz-header_reserve);
    char *items=malloc(items_cap);
    if(!items){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page allocation failed\"");goto done;}
    size_t ioff=0;
    int actual_end=offset;
    for(int i=offset;i<max_end;i++) {
        const struct QInsn *rec=&adh_trace_paged_records[i];
        char text[337];json_escape(rec->text,text,sizeof(text));
        char row[1536];
        int rn=snprintf(row,sizeof(row),"%s{\"seq\":%d,\"addr\":\"0x%llx\",\"text\":\"%s\"",
                        i==offset?"":",",i,rec->addr,text);
        if(rn<0||(size_t)rn>=sizeof(row)-32) break;
        size_t roff=(size_t)rn;
        if(rec->mem_n>0) {
            int mn=snprintf(row+roff,sizeof(row)-roff,",\"mem\":[");
            if(mn<0||(size_t)mn>=sizeof(row)-roff) break;
            roff+=(size_t)mn;
            uint8_t cnt=rec->mem_n>ADH_QINSN_MAX_MEM?ADH_QINSN_MAX_MEM:rec->mem_n;
            for(uint8_t m=0;m<cnt;m++) {
                const char *op_s=rec->mem[m].op==3?"rw":(rec->mem[m].op==2?"w":"r");
                mn=snprintf(row+roff,sizeof(row)-roff,"%s{\"op\":\"%s\",\"addr\":\"0x%llx\",\"size\":%u,\"val\":\"0x%llx\"}",
                            m?",":"",op_s,(unsigned long long)rec->mem[m].addr,(unsigned)rec->mem[m].size,
                            (unsigned long long)rec->mem[m].val);
                if(mn<0||(size_t)mn>=sizeof(row)-roff) { roff=sizeof(row); break; }
                roff+=(size_t)mn;
            }
            if(roff>=sizeof(row)-4) break;
            row[roff++]=']';
            row[roff]=0;
        }
        if(rec->has_regs&&adh_trace_paged_regs) {
            const struct QRegs *rg=&adh_trace_paged_regs[i];
            int rgn=snprintf(row+roff,sizeof(row)-roff,",\"sp\":\"0x%llx\",\"regs\":[",(unsigned long long)rg->sp);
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
        if(ioff+roff+2>=items_cap) {
            if(actual_end==offset) { free(items); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\""); goto done; }
            break;
        }
        memcpy(items+ioff,row,roff);
        ioff+=roff;
        actual_end=i+1;
    }
    items[ioff]=0;
    int o=snprintf(out,outsz,"\"ok\":true,\"traceId\":%llu,\"offset\":%d,\"nextOffset\":%d,\"total\":%d,\"insns\":[",
                   trace_id,offset,actual_end,adh_trace_paged_count);
    if(o<0||(size_t)o+ioff+2>=(size_t)outsz) {
        free(items); snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\""); goto done;
    }
    memcpy(out+o,items,ioff);
    o+=(int)ioff;
    free(items);
    result=o+snprintf(out+o,(size_t)(outsz-o),"]");
done:pthread_mutex_unlock(&paged_lock);return result;
}
