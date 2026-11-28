/* Actual /proc argv transition and complete shipping Runtime startup/UDS code.
 * Only fatal urandom availability is fault-injected; no identity reader is mocked. */
#define main prior_runtime_fixture_main
#include "runtime_local_native_fixture.c"
#undef main
#include "bootstrap/process_identity.h"
static int refuse_random,random_opens;
extern int __real_open(const char*,int,...);
int __wrap_open(const char*path,int flags,...) {
    mode_t mode=0;if(flags&O_CREAT){va_list args;va_start(args,flags);mode=(mode_t)va_arg(args,int);va_end(args);}
    if(!strcmp(path,"/dev/urandom")){random_opens++;if(refuse_random){errno=EACCES;return -1;}}
    return __real_open(path,flags,mode);
}
static long long monotonic_ms(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (long long)t.tv_sec*1000+t.tv_nsec/1000000;}
static void kernel_name(char*out,size_t cap){int fd=open("/proc/self/cmdline",O_RDONLY);assert(fd>=0);ssize_t n=read(fd,out,cap);close(fd);assert(n>0&&memchr(out,0,(size_t)n));}
static size_t argv_capacity;
static char*kernel_argv;
static void rename_argv(const char*name){assert(strlen(name)<=argv_capacity);memset(kernel_argv,0,argv_capacity);memcpy(kernel_argv,name,strlen(name));char actual[512];kernel_name(actual,sizeof(actual));assert(!strcmp(actual,name));}
static void source_names(char*control,char*bulk){char ticks[24];assert(adh_self_starttime_ticks(ticks,sizeof(ticks)));snprintf(control,108,"adh.runtime.%d.%s",getpid(),ticks);snprintf(bulk,108,"adh.bulk.%d.%s",getpid(),ticks);}
static int abstract_connect(const char*name){int fd=socket(AF_UNIX,SOCK_STREAM,0);assert(fd>=0);struct timeval timeout={.tv_sec=3};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));struct sockaddr_un a={.sun_family=AF_UNIX};memcpy(a.sun_path+1,name,strlen(name));if(connect(fd,(struct sockaddr*)&a,offsetof(struct sockaddr_un,sun_path)+1+strlen(name))){close(fd);return -1;}return fd;}
static void no_listeners(void){char control[108],bulk[108];source_names(control,bulk);int fd=abstract_connect(control);assert(fd<0);fd=abstract_connect(bulk);assert(fd<0);}
static struct AdhRuntimeLocalStartup state(void){struct AdhRuntimeLocalStartup s;assert(!adh_runtime_local_startup_status(&s));return s;}
static struct AdhRuntimeLocalStartup settled(int desired,int milliseconds){long long until=monotonic_ms()+milliseconds;for(;;){struct AdhRuntimeLocalStartup s=state();if(s.state==desired&&!s.worker_active)return s;if(monotonic_ms()>=until){fprintf(stderr,"startup stage=%s error=%d state=%d active=%d attempts=%u\n",s.stage,s.error,s.state,s.worker_active,s.attempts);assert(0);}usleep(10000);}}
static void startup_recovery(void){
    rename_argv("zygote64");adh_capture_push_text("EARLY","preserved-before-start");
    long long begin=monotonic_ms();assert(!adh_runtime_local_bootstrap());assert(monotonic_ms()-begin<500);
    long long until=monotonic_ms()+2000;struct AdhRuntimeLocalStartup s;
    do{s=state();if(!strcmp(s.stage,"identity-handover"))break;assert(monotonic_ms()<until);usleep(1000);}while(1);
    assert(s.state==ADH_RUNTIME_START_WAITING&&s.error==EAGAIN&&s.worker_active&&s.workers_created==1&&random_opens==0);no_listeners();
    for(int i=0;i<16;i++)assert(!adh_runtime_local_bootstrap());assert(state().workers_created==1);
    rename_argv("com.adh.fixture");s=settled(ADH_RUNTIME_START_READY,3000);assert(!strcmp(s.stage,"ready")&&!s.error&&s.workers_created==1&&s.attempts>=2&&random_opens==1);
    source_names(listener_name,(char[108]){0});int control=session();char first[8192];local_exchange(control,"ping","","\"ok\":true");close(control);
    char control_name[108],bulk_name[108];source_names(control_name,bulk_name);int bulk=abstract_connect(bulk_name);assert(bulk>=0);receive_json(bulk,first,sizeof(first));assert(strstr(first,"\"protocol\":\"adh.bulk/1\"")&&strstr(first,"\"process\":\"com.adh.fixture\""));char instance[64];assert(json_get_str(first,"agentInstanceId",instance,sizeof(instance)));
    adh_capture_push_text("READY","preserved-after-start");char*r=events_response(bulk,"0",8);assert(strstr(r,"7072657365727665642d6265666f72652d7374617274")&&strstr(r,"7072657365727665642d61667465722d7374617274")&&strstr(r,"\"headSeq\":\"2\""));free(r);close(bulk);
    assert(!adh_runtime_local_start()&&!adh_runtime_local_bootstrap()&&random_opens==1);bulk=abstract_connect(bulk_name);assert(bulk>=0);receive_json(bulk,first,sizeof(first));assert(strstr(first,instance));close(bulk);
    puts("PASS production early kernel argv mismatch has no listener/randomness; one nonblocking bootstrap worker observes actual /proc rename then publishes control+bulk with one stable instance and preserved source");
}
static void startup_timeout(void){
    rename_argv("com.attacker");long long begin=monotonic_ms();assert(!adh_runtime_local_bootstrap());no_listeners();struct AdhRuntimeLocalStartup s=settled(ADH_RUNTIME_START_TIMEOUT,11500);
    long long elapsed=monotonic_ms()-begin;assert(elapsed>=9900&&elapsed<11000&&s.error==ETIMEDOUT&&!strcmp(s.stage,"identity-timeout")&&s.workers_created==1&&s.attempts<=101&&random_opens==0);no_listeners();
    rename_argv("com.adh.fixture");assert(adh_runtime_local_bootstrap()==-1&&adh_runtime_local_start()==-1);no_listeners();
    puts("PASS production malicious kernel argv never inherits handover identity; ten-second bootstrap timeout is terminal, one worker, no listener or random/source reset");
}
static void startup_bind(int bulk_collision){
    char control[108],bulk[108];source_names(control,bulk);const char*name=bulk_collision?bulk:control;int blocker=socket(AF_UNIX,SOCK_STREAM,0);assert(blocker>=0);struct sockaddr_un a={.sun_family=AF_UNIX};memcpy(a.sun_path+1,name,strlen(name));assert(!bind(blocker,(struct sockaddr*)&a,offsetof(struct sockaddr_un,sun_path)+1+strlen(name)));
    assert(!adh_runtime_local_bootstrap());struct AdhRuntimeLocalStartup s=settled(ADH_RUNTIME_START_FATAL,2000);assert(s.error==EADDRINUSE&&!strcmp(s.stage,bulk_collision?"bulk-bind":"control-bind")&&s.attempts==1&&s.workers_created==1);close(blocker);no_listeners();assert(adh_runtime_local_bootstrap()==-1&&adh_runtime_local_start()==-1);assert(random_opens==1);no_listeners();
    puts("PASS production real abstract-UDS bind collision is fatal not identity retry; both unpublished listeners close and no second instance is randomized");
}
static void startup_random(void){refuse_random=1;assert(!adh_runtime_local_bootstrap());struct AdhRuntimeLocalStartup s=settled(ADH_RUNTIME_START_FATAL,2000);assert(s.error==EACCES&&!strcmp(s.stage,"random-open")&&s.attempts==1&&s.workers_created==1&&random_opens==1);no_listeners();refuse_random=0;assert(adh_runtime_local_bootstrap()==-1);no_listeners();puts("PASS production entropy-open failure is diagnosed fatal with literal errno and is never retried or mistaken for process rename");}
int main(int argc,char**argv){assert(argc==2&&getuid()==0);signal(SIGPIPE,SIG_IGN);kernel_argv=argv[0];argv_capacity=strlen(argv[0]);assert(argv_capacity>=strlen("com.adh.fixture"));
    if(!strcmp(argv[1],"startup-recovery"))startup_recovery();else if(!strcmp(argv[1],"startup-timeout"))startup_timeout();else if(!strcmp(argv[1],"startup-bind"))startup_bind(0);else if(!strcmp(argv[1],"startup-bulk-bind"))startup_bind(1);else if(!strcmp(argv[1],"startup-random"))startup_random();else assert(0);return 0;
}
