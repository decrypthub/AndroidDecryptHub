#include "paged_store.h"
#include "qbdi_trace.h"
#include "../bootstrap/agent_internal.h"
#include "../bootstrap/runtime_control.h"
#include <limits.h>
#include <pthread.h>
struct QInsn *adh_trace_paged_records;
int adh_trace_paged_count;
unsigned long long adh_trace_paged_id;
static pthread_mutex_t paged_lock=PTHREAD_MUTEX_INITIALIZER;
static unsigned long long paged_epoch;
int adh_trace_paged_begin(int capacity,char *out,int outsz) {
    if(capacity<1||capacity>65536||!adh_controller_install_permitted(adh_controller_current_epoch())||
       !adh_controller_resource_allowed("trace",NULL,adh_controller_current_epoch())){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_NOT_OWNED\"");return -1;}
    if(pthread_mutex_trylock(&paged_lock)){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    if(adh_trace_paged_id==ULLONG_MAX){pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_ID_EXHAUSTED\"");return -1;}
    struct QInsn *next=calloc((size_t)capacity,sizeof(*next));
    if(!next){pthread_mutex_unlock(&paged_lock);snprintf(out,outsz,"\"ok\":false,\"error\":\"trace allocation failed\"");return -1;}
    if(adh_trace_paged_records){char previous[32];snprintf(previous,sizeof(previous),"%llu",adh_trace_paged_id);adh_controller_resource_done("trace",previous,paged_epoch,1);}
    free(adh_trace_paged_records);adh_trace_paged_records=next;adh_trace_paged_count=0;adh_trace_paged_id++;paged_epoch=adh_controller_current_epoch();
    char id[32];snprintf(id,sizeof(id),"%llu",adh_trace_paged_id);adh_controller_resource("trace",id,paged_epoch);return 0;
}
void adh_trace_paged_end(int success) {
    if(!success){free(adh_trace_paged_records);adh_trace_paged_records=NULL;adh_trace_paged_count=0;char id[32];snprintf(id,sizeof(id),"%llu",adh_trace_paged_id);adh_controller_resource_done("trace",id,paged_epoch,1);}
    pthread_mutex_unlock(&paged_lock);
}
int adh_qbdi_read(unsigned long long trace_id,int offset,int limit,int release,char*out,int outsz) {
    char id[32];snprintf(id,sizeof(id),"%llu",trace_id);
    if(!adh_controller_resource_allowed("trace",id,adh_controller_current_epoch())){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_NOT_OWNED\"");return -1;}
    if(pthread_mutex_trylock(&paged_lock)){snprintf(out,outsz,"\"ok\":false,\"error\":\"TRACE_BUSY\"");return -1;}
    int result=-1;
    if(!adh_trace_paged_records||!trace_id||trace_id!=adh_trace_paged_id||paged_epoch!=adh_controller_current_epoch()){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace expired, released, replaced or not owned; do not join runs\"");goto done;}
    if(release){free(adh_trace_paged_records);adh_trace_paged_records=NULL;adh_trace_paged_count=0;adh_controller_resource_done("trace",id,paged_epoch,1);result=snprintf(out,outsz,"\"ok\":true,\"released\":true,\"traceId\":%llu",trace_id);goto done;}
    if(offset<0||offset>adh_trace_paged_count||limit<1||limit>128){snprintf(out,outsz,"\"ok\":false,\"error\":\"offset outside recording or limit outside 1..128\"");goto done;}
    int end=offset+limit;if(end>adh_trace_paged_count)end=adh_trace_paged_count;
    int o=snprintf(out,outsz,"\"ok\":true,\"traceId\":%llu,\"offset\":%d,\"nextOffset\":%d,\"total\":%d,\"insns\":[",trace_id,offset,end,adh_trace_paged_count);
    for(int i=offset;i<end;i++) {
        char text[337];json_escape(adh_trace_paged_records[i].text,text,sizeof(text));
        int n=snprintf(out+o,(size_t)(outsz-o),"%s{\"seq\":%d,\"addr\":\"0x%llx\",\"text\":\"%s\"}",i==offset?"":",",i,adh_trace_paged_records[i].addr,text);
        if(n<0||n>=outsz-o-2){snprintf(out,outsz,"\"ok\":false,\"error\":\"trace page does not fit\"");goto done;}o+=n;
    }
    result=o+snprintf(out+o,(size_t)(outsz-o),"]");
done:pthread_mutex_unlock(&paged_lock);return result;
}
