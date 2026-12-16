/* The shipping capture.c/controller/UDS/parser are separate production TUs.
 * Only the external GOT slots and their callable original functions are fake. */
#define ADH_CONTROLLER_NATIVE_NO_MAIN 1
#define adh_capture_got_restore fixture_unused_empty_restore
#define adh_capture_got_pending fixture_unused_empty_pending
#define __wrap_pthread_mutex_trylock fixture_unused_wrap_trylock
#include "runtime_controller_native_fixture.c"
#undef adh_capture_got_restore
#undef adh_capture_got_pending
#undef __wrap_pthread_mutex_trylock
#include "capture/capture_methods.h"
#include "hook/capture_slots.h"

static pthread_mutex_t original_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t original_cond=PTHREAD_COND_INITIALIZER;
static int original_wait,original_entered,poison_callback,forwarded;
static int publication_wait,publication_entered;
static unsigned original_calls;
int __wrap_pthread_mutex_trylock(pthread_mutex_t*lock){
    pthread_mutex_lock(&original_lock);
    if(publication_wait){publication_entered=1;pthread_cond_broadcast(&original_cond);while(publication_wait)pthread_cond_wait(&original_cond,&original_lock);}
    pthread_mutex_unlock(&original_lock);return fixture_unused_wrap_trylock(lock);
}
typedef void (*PropertyCallback)(void*,const char*,const char*,uint32_t);
static void original_barrier(void){
    pthread_mutex_lock(&original_lock);original_entered=1;pthread_cond_broadcast(&original_cond);
    while(original_wait)pthread_cond_wait(&original_cond,&original_lock);
    pthread_mutex_unlock(&original_lock);
}
static int original_ssl_write(void*s,void*b,int n){(void)s;(void)b;original_calls++;return n;}
static int original_ssl_read(void*s,void*b,int n){(void)s;(void)b;original_calls++;original_barrier();return n;}
static int original_open(const char*p,int f,mode_t m){(void)p;(void)f;(void)m;original_calls++;return 37;}
static int original_openat(int d,const char*p,int f,mode_t m){(void)d;(void)p;(void)f;(void)m;original_calls++;return 38;}
static ssize_t original_rw(int fd,void*b,size_t n){(void)fd;(void)b;original_calls++;return (ssize_t)n;}
static ssize_t original_read(int fd,void*b,size_t n){return original_rw(fd,b,n);}
static ssize_t original_write(int fd,void*b,size_t n){return original_rw(fd,b,n);}
static ssize_t original_read_chk(int fd,void*b,size_t n,size_t cap){(void)cap;return original_rw(fd,b,n);}
static ssize_t original_write_chk(int fd,void*b,size_t n,size_t cap){(void)cap;return original_rw(fd,b,n);}
static long original_syscall(long nr,long a1,long a2,long a3,long a4,long a5,long a6){
    (void)a1;(void)a2;(void)a4;(void)a5;(void)a6;original_calls++;return nr==56?39:a3;
}
static long original_ptrace(int q,void*p,void*a,void*d){(void)q;(void)p;(void)a;(void)d;original_calls++;return 17;}
static int original_access(const char*p,int m){(void)p;(void)m;original_calls++;return 7;}
static int original_faccessat(int d,const char*p,int m,int f){(void)d;(void)p;(void)m;(void)f;original_calls++;return 9;}
static int original_prop(const char*n,char*v){(void)n;(void)v;original_calls++;return 3;}
struct CallbackWork{PropertyCallback cb;void*cookie;};
static void* callback_work(void*v){struct CallbackWork*w=v;w->cb(w->cookie,poison_callback?(const char*)1:"fixture.name",poison_callback?(const char*)2:"fixture.value",11);return NULL;}
static void original_prop_read(const void*pi,PropertyCallback cb,void*cookie){
    (void)pi;original_calls++;original_barrier();struct CallbackWork w={cb,cookie};pthread_t thread;
    assert(!pthread_create(&thread,NULL,callback_work,&w));pthread_join(thread,NULL);
}
static void forwarded_cb(void*cookie,const char*n,const char*v,uint32_t serial){
    assert(cookie==(void*)23&&serial==11);
    assert(n==(poison_callback?(const char*)1:n)&&v==(poison_callback?(const char*)2:v));forwarded++;
}
static void* originals[ADH_CM_COUNT]={
    original_ssl_write,original_ssl_read,original_open,original_openat,original_read,original_write,
    original_syscall,original_read_chk,original_write_chk,original_ptrace,original_access,original_faccessat,original_prop,original_prop_read
};
static void* slots[ADH_CM_COUNT];
static void* wrappers[ADH_CM_COUNT];
static struct AdhCaptureSlots ledger;
static int slot_read(void**slot,void**value){*value=*slot;return 1;}
static int slot_swap(void**slot,void*expected,void*value){if(*slot!=expected)return -1;*slot=value;return 1;}
static int symbol_index(const char*s){for(int i=0;i<ADH_CM_COUNT;i++)if(!strcmp(s,adh_capture_methods[i].symbol))return i;return -1;}
void*adh_resolve_sym(const char*m,const char*s){(void)m;int i=symbol_index(s);return i<0?NULL:originals[i];}
int adh_capture_got_replace(const char*m,void*o,void*w){
    (void)m;int n=0;for(int i=0;i<ADH_CM_COUNT;i++)if(slots[i]==o){wrappers[i]=w;n+=adh_capture_slot_publish(&ledger,&slots[i],o,w,0,slot_read,slot_swap)==1;}return n;
}
int adh_capture_got_replace_by_name_ex(const char*m,const char*s,void*w,void**slot,void**old,char*p,size_t cap){
    (void)m;(void)p;(void)cap;int i=symbol_index(s);if(i<0)return 0;void*previous=slots[i];wrappers[i]=w;
    if(adh_capture_slot_publish(&ledger,&slots[i],previous,w,0,slot_read,slot_swap)!=1)return 0;
    if(slot)*slot=&slots[i];if(old)*old=previous;return 1;
}
int adh_capture_got_replace_by_name(const char*m,const char*s,void*w){return adh_capture_got_replace_by_name_ex(m,s,w,NULL,NULL,NULL,0);}
// Single deterministic GOT relocation, with the same expected-value fence as production.
int adh_got_unique_slot(const char*m,const char*s,void**slot,void**old){
    if(slot)*slot=NULL;if(old)*old=NULL;int i=symbol_index(s);
    if(!m||!m[0]||i<0)return 0;if(slot)*slot=&slots[i];if(old)*old=slots[i];return 1;
}
int adh_capture_got_replace_prepared(const char*m,const char*s,void*w,void*expected){
    void*slot=NULL,*old=NULL;int i=symbol_index(s);
    if(!expected||adh_got_unique_slot(m,s,&slot,&old)!=1||old!=expected)return -1;
    wrappers[i]=w;return adh_capture_slot_publish(&ledger,(void**)slot,expected,w,0,slot_read,slot_swap);
}
int adh_capture_got_restore(void*w){return adh_capture_slot_restore(&ledger,w,slot_read,slot_swap);}
void adh_capture_got_state(void*w,struct AdhCaptureSlotState*out){adh_capture_slot_state(&ledger,w,slot_read,out);}
unsigned adh_capture_got_pending(void){return adh_capture_slots_pending(&ledger);}
static unsigned next_operation=1;
static void start_capture(int fd){
    char id[48];snprintf(id,sizeof(id),"capture-start-%u",next_operation);
    dispatch(fd,"{\"op\":\"capture_start\",\"args\":{\"cryptoModule\":\"fixture-tls\",\"fileModule\":\"fixture-file\",\"sysModule\":\"fixture-sys\"}}",next_operation++,id,"\"on\":true");
    for(int i=0;i<ADH_CM_COUNT;i++)assert(wrappers[i]&&slots[i]==wrappers[i]);
}
static void read_status(int fd){char p[512],fields[1024];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"command\":{\"op\":\"capture_methods\",\"args\":{\"action\":\"status\"}}",p);control_request(fd,"controller_dispatch",fields,"native-capture/3");}
static unsigned long long journal_head(int fd){
    char*response=events_response(fd,"0",8),value[24];assert(json_get_str(response,"headSeq",value,sizeof(value)));free(response);return strtoull(value,NULL,10);
}
static void no_new_events(int fd,unsigned long long before){unsigned long long after=journal_head(fd);printf("journal head before=%llu after=%llu originalCalls=%u forwardedCallbacks=%d\n",before,after,original_calls,forwarded);fflush(stdout);assert(before==after);}
static void all_wrappers(int poison){
    char bytes[]="abc",path[]="fixture.path";void*b=poison?(void*)1:bytes;const char*p=poison?(const char*)1:path;unsigned before=original_calls;
    assert(((int(*)(void*,void*,int))wrappers[ADH_CM_SSL_WRITE])((void*)5,b,3)==3);
    assert(((int(*)(void*,void*,int))wrappers[ADH_CM_SSL_READ])((void*)5,b,3)==3);
    assert(((int(*)(const char*,int,...))wrappers[ADH_CM_OPEN])(p,0,0)==37);
    assert(((int(*)(int,const char*,int,...))wrappers[ADH_CM_OPENAT])(-1,p,0,0)==38);
    assert(((ssize_t(*)(int,void*,size_t))wrappers[ADH_CM_READ])(-1,b,3)==3);
    assert(((ssize_t(*)(int,void*,size_t))wrappers[ADH_CM_WRITE])(-1,b,3)==3);
    long(*sc)(long,...)=wrappers[ADH_CM_SYSCALL];assert(sc(56,(long)-1,(long)p,(long)3,0L,0L,0L)==39);assert(sc(63,(long)-1,(long)b,3L,0L,0L,0L)==3);assert(sc(64,(long)-1,(long)b,3L,0L,0L,0L)==3);
    assert(((ssize_t(*)(int,void*,size_t,size_t))wrappers[ADH_CM_READ_CHK])(-1,b,3,3)==3);
    assert(((ssize_t(*)(int,void*,size_t,size_t))wrappers[ADH_CM_WRITE_CHK])(-1,b,3,3)==3);
    assert(((long(*)(int,void*,void*,void*))wrappers[ADH_CM_PTRACE])(0,(void*)2,NULL,NULL)==17);
    assert(((int(*)(const char*,int))wrappers[ADH_CM_ACCESS])(p,0)==7);
    assert(((int(*)(int,const char*,int,int))wrappers[ADH_CM_FACCESSAT])(-1,p,0,0)==9);
    assert(((int(*)(const char*,char*))wrappers[ADH_CM_PROP_GET])(p,b)==3);
    poison_callback=poison;((void(*)(const void*,PropertyCallback,void*))wrappers[ADH_CM_PROP_READ])(NULL,forwarded_cb,(void*)23);
    assert(original_calls-before==16);
}
static void observe_inert(int fd,unsigned long long before){
    all_wrappers(0);no_new_events(fd,before);
    all_wrappers(1);no_new_events(fd,before); /* denied sampling must not dereference input */
    read_status(fd);assert(strstr(answer,"\"authorized\":false")&&strstr(answer,"\"active\":false")&&strstr(answer,"inactive-retained"));
}
static void recover_owner(int fd,const char*disposition){
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"ok\":true");
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version))&&json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
    char fields[1024];snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"operationId\":\"explicit-recover\",\"expectedControllerVersion\":\"%s\",\"expectedResourceVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"%s\"",version,resource_version,disposition);
    control_request(fd,"controller_recover",fields,"\"leaseToken\":");save_lease();next_operation=1;
}
static void revoke_owner(int fd){
    char p[512],fields[1024];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"operationId\":\"explicit-release\",\"cleanup\":\"owned-only\",\"expectedControllerVersion\":\"%s\"",p,version);
    control_request(fd,"controller_revoke",fields,"\"ok\":true");
}
static void expiry_case(void){int fd=control_open();claim(fd,1000);start_capture(fd);all_wrappers(0);unsigned long long before=journal_head(fd);assert(before>0);usleep(1100000);
    assert(!adh_controller_epoch_active(strtoull(epoch,NULL,10))); /* no state poll */
    all_wrappers(0);no_new_events(fd,before);all_wrappers(1);no_new_events(fd,before);
    recover_owner(fd,"retain");observe_inert(fd,before);close(fd);puts("PASS production capture expiry before status: all 14 wrappers inert, no buffer/path dereference, originals/callback preserved, history retained");}
static void retain_case(void){int fd=control_open();claim(fd,60000);start_capture(fd);all_wrappers(0);unsigned long long before=journal_head(fd);recover_owner(fd,"retain");observe_inert(fd,before);
    dispatch(fd,"{\"op\":\"capture_start\",\"args\":{}}",1,"retained-start","RESOURCE_OWNERSHIP");close(fd);puts("PASS production explicit retain leaves owned slots inactive-retained; new epoch cannot adopt old wrappers");}
static void release_case(void){int fd=control_open();claim(fd,60000);start_capture(fd);all_wrappers(0);unsigned long long before=journal_head(fd);static char foreign;slots[ADH_CM_ACCESS]=&foreign;revoke_owner(fd);
    for(int i=0;i<ADH_CM_COUNT;i++)assert(slots[i]==(i==ADH_CM_ACCESS?(void*)&foreign:originals[i]));all_wrappers(1);no_new_events(fd,before);
    close(fd);puts("PASS production release makes cached wrappers inert and restores only own exact-prior GOT slots, never foreign replacement");}
static void* delayed_read(void*v){(void)v;char bytes[]="old";assert(((int(*)(void*,void*,int))wrappers[ADH_CM_SSL_READ])((void*)5,bytes,3)==3);return NULL;}
static void* delayed_prop(void*v){(void)v;((void(*)(const void*,PropertyCallback,void*))wrappers[ADH_CM_PROP_READ])(NULL,forwarded_cb,(void*)23);return NULL;}
static void inflight_case(int same_epoch,int property){
    int fd=control_open();claim(fd,60000);uint64_t old_epoch=strtoull(epoch,NULL,10);start_capture(fd);all_wrappers(0);unsigned long long before=journal_head(fd);original_wait=1;original_entered=0;pthread_t thread;
    assert(!pthread_create(&thread,NULL,property?delayed_prop:delayed_read,NULL));pthread_mutex_lock(&original_lock);while(!original_entered)pthread_cond_wait(&original_cond,&original_lock);pthread_mutex_unlock(&original_lock);
    if(same_epoch){dispatch(fd,"{\"op\":\"capture_stop\",\"args\":{}}",next_operation++,"stop-old","\"ok\":true");start_capture(fd);}else{revoke_owner(fd);claim(fd,60000);next_operation=1;start_capture(fd);}
    poison_callback=property;int prior_forwarded=forwarded;pthread_mutex_lock(&original_lock);original_wait=0;pthread_cond_broadcast(&original_cond);pthread_mutex_unlock(&original_lock);pthread_join(thread,NULL);
    no_new_events(fd,before);if(property)assert(forwarded==prior_forwarded+1);
    if(!same_epoch)assert(!adh_controller_cleanup_resource("capture","native",old_epoch)); /* stale cleanup must not touch B */
    for(int i=0;i<ADH_CM_COUNT;i++)assert(slots[i]==wrappers[i]);
    all_wrappers(0);assert(journal_head(fd)>before);read_status(fd);assert(strstr(answer,"\"authorized\":true")&&strstr(answer,"\"active\":true"));
    close(fd);printf("PASS production in-flight %s preserves immutable entry epoch+generation across %s, forwards original, fresh install still emits\n",property?"cross-thread property callback":"SSL_read",same_epoch?"same-owner stop/start":"release/new owner");
}
static void* delayed_write(void*v){char*bytes=v;assert(((int(*)(void*,void*,int))wrappers[ADH_CM_SSL_WRITE])((void*)5,bytes,3)==3);return NULL;}
static void publication_case(void){
    int fd=control_open();claim(fd,1000);start_capture(fd);all_wrappers(0);unsigned long long before=journal_head(fd);
    // TLS now safely copies before the publication lock. An unreadable pointer
    // correctly exits before this barrier; use readable bytes to reach it and
    // still require expiry to prevent the event from being published.
    char bytes[]="old";publication_wait=1;pthread_t thread;assert(!pthread_create(&thread,NULL,delayed_write,bytes));
    pthread_mutex_lock(&original_lock);while(!publication_entered)pthread_cond_wait(&original_cond,&original_lock);pthread_mutex_unlock(&original_lock);
    usleep(1100000);assert(!adh_controller_epoch_active(strtoull(epoch,NULL,10)));
    pthread_mutex_lock(&original_lock);publication_wait=0;pthread_cond_broadcast(&original_cond);pthread_mutex_unlock(&original_lock);pthread_join(thread,NULL);
    no_new_events(fd,before);recover_owner(fd,"retain");read_status(fd);assert(strstr(answer,"\"authorized\":false"));close(fd);
    puts("PASS production publication recheck rejects once-authorized entry after lease expiry, before journal/legacy target memcpy");
}
static void epoch_zero_case(void){
    adh_cmd_capture_start(-7,"fixture-unowned","fixture-tls","fixture-file","fixture-sys");
    for(int i=0;i<ADH_CM_COUNT;i++)assert(wrappers[i]);
    // Wave 1 intentionally permits local early-plan bootstrap before any claim.
    // The first controller claim must irrevocably fence those cached epoch-zero
    // wrappers; they cannot inherit that controller's otherwise valid authority.
    assert(adh_controller_epoch_active(0));all_wrappers(0);
    int fd=control_open();unsigned long long before=journal_head(fd);assert(before>0);
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"ok\":true");
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));
    char fields[512];snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"leaseMs\":60000,\"expectedControllerVersion\":\"%s\",\"operationId\":\"no-adopt-bootstrap\"",version);
    control_request(fd,"controller_acquire",fields,"CONTROLLER_BUSY");
    recover_owner(fd,"retain");assert(!adh_controller_epoch_active(0));
    all_wrappers(1);no_new_events(fd,before);read_status(fd);assert(strstr(answer,"\"authorized\":false"));
    revoke_owner(fd);assert(!adh_controller_epoch_active(0));all_wrappers(1);no_new_events(fd,before);close(fd);
    puts("PASS production local bootstrap emits before first claim; claim/revoke permanently fence cached epoch-zero wrappers without adopting or replaying them");
}
int main(int argc,char**argv){
    assert(argc==2);signal(SIGPIPE,SIG_IGN);assert(getuid()==0);for(int i=0;i<ADH_CM_COUNT;i++)slots[i]=originals[i];adh_capture_set_families(1,1,1,1,1,1,1);
    assert(!adh_runtime_local_start());assert(!adh_runtime_local_socket_name(listener_name,sizeof(listener_name)));
    if(!strcmp(argv[1],"capture-auth-expiry"))expiry_case();else if(!strcmp(argv[1],"capture-auth-retain"))retain_case();else if(!strcmp(argv[1],"capture-auth-release"))release_case();
    else if(!strcmp(argv[1],"capture-auth-inflight-owner"))inflight_case(0,0);else if(!strcmp(argv[1],"capture-auth-inflight-generation"))inflight_case(1,0);else if(!strcmp(argv[1],"capture-auth-property"))inflight_case(0,1);
    else if(!strcmp(argv[1],"capture-auth-publication"))publication_case();else if(!strcmp(argv[1],"capture-auth-epoch-zero"))epoch_zero_case();else assert(0);return 0;
}
