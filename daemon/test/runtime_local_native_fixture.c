#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "bootstrap/agent_internal.h"
#include "bootstrap/agent_cmds_internal.h"
#include "capture/capture.h"
#ifdef ADH_TEST_LOCAL_RUNTIME
#include "bootstrap/runtime_local.h"
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
#include "bootstrap/runtime_control.h"
#endif
#endif

char g_entry[16] = "fixture";
char g_package[512] = "com.adh.fixture";
char g_policy[64] = "";
const char *adh_early_status_json(void) { return "{}"; }
// No Hook is installed by this fixture. The actual stop/reset code sees an
// empty ownership backend; all other unexercised backends still abort on use.
int adh_capture_got_restore(void *wrapper) { (void)wrapper; return 0; }
unsigned adh_capture_got_pending(void) { return 0; }
static pthread_mutex_t *first_trylock;
static pthread_mutex_t *second_trylock;
static pthread_mutex_t dispatch_pause_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t dispatch_pause_cond=PTHREAD_COND_INITIALIZER;
static int pause_effect_dispatch, effect_dispatch_paused;
static int lose_effect_reply;
extern int __real_adh_command_dispatch(int,const char*,int);
int __wrap_adh_command_dispatch(int fd,const char*line,int nonblocking) {
    int rc=__real_adh_command_dispatch(fd,line,nonblocking);
    if(nonblocking&&strstr(line,"\"op\":\"write\"")) {
        if(lose_effect_reply){char*bytes=NULL;size_t size=0;lose_effect_reply=0;adh_frame_capture_end(&bytes,&size);free(bytes);adh_frame_capture_begin(fd,0);}
        pthread_mutex_lock(&dispatch_pause_lock);
        if(pause_effect_dispatch){effect_dispatch_paused=1;pthread_cond_broadcast(&dispatch_pause_cond);while(pause_effect_dispatch)pthread_cond_wait(&dispatch_pause_cond,&dispatch_pause_lock);}
        pthread_mutex_unlock(&dispatch_pause_lock);
    }
    return rc;
}
extern int __real_pthread_mutex_trylock(pthread_mutex_t *lock);
int __wrap_pthread_mutex_trylock(pthread_mutex_t *lock) {
    pthread_mutex_t *expected=NULL;
    if (!__atomic_load_n(&first_trylock,__ATOMIC_RELAXED)) __atomic_compare_exchange_n(&first_trylock,&expected,lock,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
    if(lock!=__atomic_load_n(&first_trylock,__ATOMIC_RELAXED)&&!__atomic_load_n(&second_trylock,__ATOMIC_RELAXED)) {
        expected=NULL;__atomic_compare_exchange_n(&second_trylock,&expected,lock,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
    }
    return __real_pthread_mutex_trylock(lock);
}
int __android_log_print(int priority, const char *tag, const char *format, ...) {
    (void)priority; (void)tag; (void)format; return 0;
}
int __system_property_get(const char *name, char *value) { (void)name; value[0] = 0; return 0; }

static void *run_commands(void *arg) {
    int fd = *(int *)arg;
    command_loop(fd);
    close(fd);
    return NULL;
}
static void receive_json(int fd, char *out, size_t cap) {
    unsigned char h[5];
    assert(read_full(fd, h, sizeof(h)) == 0);
    size_t n = ((size_t)h[0] << 24) | ((size_t)h[1] << 16) | ((size_t)h[2] << 8) | h[3];
    assert(h[4] == FRAME_JSON && n < cap);
    assert(read_full(fd, (unsigned char *)out, n) == 0);
    out[n] = 0;
}
static void request_frame(int fd, unsigned char type, const char *payload, size_t n) {
    unsigned char h[] = {(unsigned char)(n>>24),(unsigned char)(n>>16),(unsigned char)(n>>8),(unsigned char)n,type};
    assert(send(fd,h,sizeof(h),MSG_NOSIGNAL) == sizeof(h));
    size_t off = 0;
    while (off < n) { ssize_t w = send(fd,payload+off,n-off,MSG_NOSIGNAL); assert(w > 0); off += (size_t)w; }
}
static void exchange(int fd, const char *request, const char *expected) {
    char response[65536];
    request_frame(fd,FRAME_JSON,request,strlen(request));
    receive_json(fd, response, sizeof(response));
    if (!strstr(response, expected)) fprintf(stderr, "response: %s; expected: %s\n", response, expected);
    assert(strstr(response, expected) != NULL);
}
static void smoke(void) {
    int s[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    pthread_t t; assert(pthread_create(&t, NULL, run_commands, &s[1]) == 0);
    exchange(s[0], "{\"t\":\"cmd\",\"id\":\"p\",\"op\":\"ping\"}", "\"ok\":true");
    exchange(s[0], "{\"t\":\"cmd\",\"id\":\"e\",\"op\":\"frame_echo\",\"tail\":\"sentinel\",\"padLen\":19}", "\"tail\":\"sentinel\"");
    unsigned char bytes[] = {0x52, 0x54, 0x4d, 0x31};
    char request[256];
    snprintf(request, sizeof(request), "{\"t\":\"cmd\",\"id\":\"r\",\"op\":\"read\",\"addr\":\"%p\",\"size\":4}", (void *)bytes);
    exchange(s[0], request, "UlRNMQ==");
    exchange(s[0], "{\"t\":\"cmd\",\"id\":\"f\",\"op\":\"jni_env_hook\",\"setValue\":\"bad-number\"}", "setValue must be a number");
    close(s[0]); pthread_join(t, NULL);
    puts("PASS production command_loop ping/frame_echo/read/invalid-number");
}
#ifdef ADH_TEST_LOCAL_RUNTIME
static char target[2048];
static char listener_name[108];
static int connect_local(void) {
    int fd = socket(AF_UNIX,SOCK_STREAM,0); assert(fd >= 0);
    struct timeval timeout = {.tv_sec=2};
    assert(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) == 0);
    struct sockaddr_un a = {.sun_family=AF_UNIX};
    memcpy(a.sun_path+1,listener_name,strlen(listener_name));
    assert(connect(fd,(struct sockaddr *)&a,offsetof(struct sockaddr_un,sun_path)+1+strlen(listener_name)) == 0);
    return fd;
}
static void closed(int fd) {
    unsigned char byte; ssize_t n = recv(fd,&byte,1,0);
    assert(n == 0 || (n < 0 && errno == ECONNRESET)); close(fd);
}
static int session(void) {
    int fd = connect_local();
    char h[8192], ticks[24], instance[64], process[512], package[512], actual[512]; receive_json(fd,h,sizeof(h));
    assert(strstr(h,"\"t\":\"runtimeHello\"") && strstr(h,"\"protocol\":\"adh.runtime/1\""));
    assert(strstr(h,"\"maxRequestBytes\":65536") && strstr(h,"\"maxResponseBytes\":786432"));
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
    assert(strstr(h,"\"maxControlConnections\":4")&&strstr(h,"\"protocol\":\"adh.controller/1\""));
#else
    assert(!strstr(h,"compat_probe") && !strstr(h,"capture_") && !strstr(h,"native_hook"));
#endif
#ifdef ADH_LOCAL_FS_MAX_BYTES
    assert(strstr(h,"\"readOps\":[\"ping\",\"maps\",\"read\",\"list_dir\",\"read_file\"]"));
#endif
#ifdef ADH_LOCAL_EVENTS_CAPACITY
    assert(strstr(h,"\"events\":{\"protocol\":\"adh.events/1\",\"mode\":\"stateless-cursor\",\"capacity\":16,\"maxPage\":8,\"op\":\"events_read\"}"));
#endif
    assert(json_get_num(h,"pid") == getpid() && json_get_num(h,"uid") == getuid());
    assert(json_get_str(h,"starttimeTicks",ticks,sizeof(ticks)));
    assert(json_get_str(h,"agentInstanceId",instance,sizeof(instance)) && strlen(instance) == 32);
    for (int i=0;i<32;i++) assert((instance[i]>='0'&&instance[i]<='9')||(instance[i]>='a'&&instance[i]<='f'));
    read_cmdline(actual,sizeof(actual));
    assert(json_get_str(h,"process",process,sizeof(process)) && !strcmp(process,actual));
    snprintf(package,sizeof(package),"%s",actual); char *colon=strchr(package,':'); if(colon)*colon=0;
    assert(json_get_str(h,"package",process,sizeof(process)) && !strcmp(process,package));
    snprintf(target,sizeof(target),"{\"package\":\"%s\",\"process\":\"%s\",\"pid\":%d,\"uid\":%u,\"starttimeTicks\":\"%s\",\"agentInstanceId\":\"%s\"}",package,actual,getpid(),getuid(),ticks,instance);
    return fd;
}
static void local_exchange(int fd, const char *op, const char *args, const char *expected) {
    char line[8192];
    snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"local\",\"op\":\"%s\",\"target\":%s%s}",op,target,args);
    exchange(fd,line,expected);
}
static void events_probe(void) {
    int fd=session();
#ifdef ADH_LOCAL_EVENTS_CAPACITY
    local_exchange(fd,"events_read",",\"afterSeq\":\"0\",\"limit\":1","\"schema\":\"adh.events/1\"");
    puts("PASS production local events extension answers empty stateless cursor page");
#else
    local_exchange(fd,"events_read",",\"afterSeq\":\"0\",\"limit\":1","READ_ONLY");
    puts("PASS production prior local runtime has no events extension and rejects events_read");
#endif
    close(fd);
}
static void reads(void) {
    int fd = session();
    local_exchange(fd,"ping","","\"ok\":true");
    unsigned char bytes[] = {0x52,0x54,0x4d,0x31};
    char args[1024]; snprintf(args,sizeof(args),",\"addr\":\"%p\",\"size\":4",(void *)bytes);
    local_exchange(fd,"read",args,"UlRNMQ==");
    local_exchange(fd,"read",",\"addr\":\"bad-addr\",\"size\":4","bad addr");
    local_exchange(fd,"read",",\"addr\":\"0\",\"size\":0","bad size");
    local_exchange(fd,"maps","","\"regions\":[");
    const char *tmp = getenv("TMPDIR"); assert(tmp);
    char file[1024]; snprintf(file,sizeof(file),"%s/local-read-XXXXXX",tmp);
    int f = mkstemp(file); assert(f >= 0 && write(f,"fixture-read",12) == 12); close(f);
    snprintf(args,sizeof(args),",\"path\":\"%s\"",file);
    local_exchange(fd,"read_file",args,"Zml4dHVyZS1yZWFk"); unlink(file);
    snprintf(args,sizeof(args),",\"path\":\"%s\"",tmp);
    local_exchange(fd,"list_dir",args,"\"ok\":true");
    close(fd); puts("PASS production UDS hello/ping/maps/memory/file reads and read failures without Host");
}
static void denied(void) {
    int fd=session();
    const char *ops[]={"write","native_hook","qbdi_trace","qbdi_read","capture_start","capture_stop","capture_drain","capture_policy","capture_methods","java_capture","java_hook","mem_backend","compat_probe","unknown"};
    for(size_t i=0;i<sizeof(ops)/sizeof(ops[0]);i++) local_exchange(fd,ops[i],"","\"error\":\"READ_ONLY\"");
#ifdef ADH_LOCAL_FS_MAX_BYTES
    const char *unsupported[]={"got_enum","search","scan_magic","art_dexfiles"};
    for(size_t i=0;i<4;i++) local_exchange(fd,unsupported[i],"","\"error\":\"UNSUPPORTED_OPERATION\"");
#endif
    // The old production dispatcher searches substrings. A nested op placed
    // BEFORE the top-level ping may not turn this authorized read into a write.
    char line[4096]; snprintf(line,sizeof(line),"{\"nested\":{\"op\":\"write\"},\"t\":\"cmd\",\"id\":\"smuggle\",\"op\":\"ping\",\"target\":%s}",target);
    exchange(fd,line,"\"op\":\"ping\",\"ok\":true");
    close(fd); puts("PASS production read allowlist rejects writes/Hook/trace/POP and nested-op bypass");
}
static void targets(void) {
    const char *keys[]={"package","process","pid","uid","starttimeTicks","agentInstanceId"};
    for(size_t i=0;i<6;i++) {
        int fd=session(); char bad[2048]; strcpy(bad,target);
        char needle[64]; snprintf(needle,sizeof(needle),"\"%s\":",keys[i]);
        char *v=strstr(bad,needle); assert(v); v+=strlen(needle); if(*v=='"')v++;
        *v=(*v=='9')?'8':'9';
        char line[4096]; snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"stale\",\"op\":\"ping\",\"target\":%s}",bad);
        exchange(fd,line,"TARGET_MISMATCH"); closed(fd);
    }
    puts("PASS production full-target fence rejects all six stale identity fields");
}
static void reserved(void) {
    const char *prefix[]={
        "{\"t\":\"cmd\",\"id\":\"x\",\"op\":\"write\",\"op\":\"ping\",\"target\":",
        "{\"t\":\"cmd\",\"id\":\"x\",\"op\":\"ping\",\"t\":\"cmd\",\"target\":",
        "{\"t\":\"cmd\",\"id\":\"x\",\"id\":\"y\",\"op\":\"ping\",\"target\":",
        "{\"t\":\"cmd\",\"id\":\"x\",\"op\":\"ping\",\"\\u0074arget\":"
    };
    for(size_t i=0;i<sizeof(prefix)/sizeof(prefix[0]);i++) {
        int fd=session(); char line[4096]; snprintf(line,sizeof(line),"%s%s}",prefix[i],target);
        exchange(fd,line,"INVALID_REQUEST"); closed(fd);
    }
    int fd=session(); exchange(fd,"{\"t\":\"cmd\",\"id\":\"missing\",\"op\":\"ping\"}","TARGET_MISMATCH"); closed(fd);
    puts("PASS production parser rejects duplicate/escaped reserved keys and missing target");
}
static void frames(void) {
    int fd=session(); unsigned char h[]={0,1,0,1,FRAME_JSON}; assert(write(fd,h,5)==5); closed(fd);
    fd=session(); request_frame(fd,FRAME_CAPTURE,"x",1); closed(fd);
    fd=session(); unsigned char truncated[]={0,0,0,9,FRAME_JSON,'{'}; assert(write(fd,truncated,sizeof(truncated))==sizeof(truncated)); shutdown(fd,SHUT_WR); closed(fd);
    fd=session(); request_frame(fd,FRAME_JSON,"{\0}",3); closed(fd);
    fd=session();
    char *line=malloc(ADH_RUNTIME_LOCAL_MAX_IN+1); assert(line);
    int n=snprintf(line,ADH_RUNTIME_LOCAL_MAX_IN+1,"{\"t\":\"cmd\",\"id\":\"boundary\",\"op\":\"ping\",\"target\":%s,\"pad\":\"",target);
    assert(n>0 && (unsigned)n<ADH_RUNTIME_LOCAL_MAX_IN-2);
    memset(line+n,'P',ADH_RUNTIME_LOCAL_MAX_IN-(size_t)n-2);
    line[ADH_RUNTIME_LOCAL_MAX_IN-2]='"'; line[ADH_RUNTIME_LOCAL_MAX_IN-1]='}'; line[ADH_RUNTIME_LOCAL_MAX_IN]=0;
    exchange(fd,line,"\"ok\":true"); free(line); close(fd);
    puts("PASS production frame cap/unknown type/truncation/NUL fail closed");
}
static void deadline(void) {
    int fd=session(); unsigned char partial=0; assert(write(fd,&partial,1)==1);
    usleep(5500000); closed(fd);
    fd=session(); local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    puts("PASS production absolute frame deadline releases incomplete root connection");
}
static void busy(void) {
    int fd=session(); adh_commands_lock(); long long start=now_ns();
    local_exchange(fd,"ping","","\"error\":\"BUSY\"");
    assert(now_ns()-start < 1500000000LL); adh_commands_unlock();
    local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    puts("PASS production shared dispatcher returns bounded BUSY then recovers");
}
static void one_connection(void) {
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
    int fds[ADH_RUNTIME_LOCAL_MAX_CONNECTIONS];
    for(int i=0;i<ADH_RUNTIME_LOCAL_MAX_CONNECTIONS;i++)fds[i]=session();
    int extra=connect_local();closed(extra);
    for(int i=0;i<ADH_RUNTIME_LOCAL_MAX_CONNECTIONS;i++)local_exchange(fds[i],"ping","","\"ok\":true");
    close(fds[0]);fds[0]=session();local_exchange(fds[0],"ping","","\"ok\":true");
    for(int i=0;i<ADH_RUNTIME_LOCAL_MAX_CONNECTIONS;i++)close(fds[i]);
    puts("PASS production four control slots reject fifth, keep active peers, release and hand off real slot");
#else
    int fd=session(); int extra=connect_local(); closed(extra);
    local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    puts("PASS production listener refuses second concurrent local connection");
#endif
}
static void handoff_fast(void) {
    int fd=session();close(fd);
    for(int i=0;i<300;i++) {
        fd=connect_local();char hello[4096];receive_json(fd,hello,sizeof(hello));assert(strstr(hello,"runtimeHello"));
        if(i%17==0)local_exchange(fd,"ping","","\"ok\":true");
        close(fd);
    }
    fd=connect_local();char hello[4096];receive_json(fd,hello,sizeof(hello));
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
    int held[ADH_RUNTIME_LOCAL_MAX_CONNECTIONS-1];for(int i=0;i<ADH_RUNTIME_LOCAL_MAX_CONNECTIONS-1;i++)held[i]=session();
#endif
    long long start=now_ns();int extra=connect_local();closed(extra);assert(now_ns()-start<1500000000LL);
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
    for(int i=0;i<ADH_RUNTIME_LOCAL_MAX_CONNECTIONS-1;i++)close(held[i]);
#endif
    local_exchange(fd,"ping","","\"ok\":true");close(fd);
    fd=connect_local();receive_json(fd,hello,sizeof(hello));local_exchange(fd,"ping","","\"ok\":true");close(fd);
    puts("PASS production 300 immediate root handshakes hand off without sleep; held-active peer still bounded-rejected");
}
static void peer(void) {
    pid_t child=fork(); assert(child>=0);
    if(!child) { assert(setgid(1000)==0 && setuid(1000)==0); int fd=connect_local(); closed(fd); _exit(0); }
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
    int fd=session(); local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    puts("PASS production SO_PEERCRED rejects real uid1000 peer and accepts root");
}
static void output_limit(void) {
    int fd=session(); char *bytes=malloc(600000); assert(bytes); memset(bytes,'R',600000);
    char line[4096]; snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"large\",\"op\":\"read\",\"addr\":\"%p\",\"size\":600000,\"target\":%s}",(void *)bytes,target);
    request_frame(fd,FRAME_JSON,line,strlen(line)); closed(fd); free(bytes);
    puts("PASS production oversized real memory-read result closes without truncated success");
}
static void *stall_sender(void *arg) {
    int fd=*(int *)arg; char *data=malloc(4u<<20); assert(data); memset(data,'S',4u<<20);
    send_frame(fd,FRAME_JSON,data,4u<<20); free(data); return NULL;
}
static void host_stall(void) {
    int s[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);
    int size=4096; assert(setsockopt(s[1],SOL_SOCKET,SO_SNDBUF,&size,sizeof(size))==0);
    pthread_t t; assert(pthread_create(&t,NULL,stall_sender,&s[1])==0); usleep(50000);
    int fd=session(); local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    shutdown(s[1],SHUT_RDWR); close(s[0]); pthread_join(t,NULL); close(s[1]);
    puts("PASS production local send remains live while legacy Host send lock is backpressured");
}
#ifdef ADH_LOCAL_FS_MAX_BYTES
static void legacy_ping(void) {
    int s[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);
    pthread_t t; assert(pthread_create(&t,NULL,run_commands,&s[1])==0);
    exchange(s[0],"{\"t\":\"cmd\",\"id\":\"legacy\",\"op\":\"ping\"}","\"ok\":true");
    close(s[0]); pthread_join(t,NULL);
}
static void persist_json(const char *response) {
    static int index; char file[2048];
    const char *out=getenv("ADH_NATIVE_EVIDENCE_DIR"); assert(out);
    snprintf(file,sizeof(file),"%s/parsed-%d-%d.json",out,getpid(),index++);
    FILE *f=fopen(file,"w"); assert(f && fputs(response,f)>=0 && fclose(f)==0);
    printf("JSON_FILE=%s\n",file);
}
static char *file_response(int fd, int local, const char *op, const char *path) {
    char pj[4096], line[8192]; json_escape(path,pj,sizeof(pj));
    snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"fs\",\"op\":\"%s\",\"path\":\"%s\"%s%s}",op,pj,local?",\"target\":":"",local?target:"");
    request_frame(fd,FRAME_JSON,line,strlen(line));
    char *response=malloc(ADH_RUNTIME_LOCAL_MAX_OUT+1); assert(response);
    receive_json(fd,response,ADH_RUNTIME_LOCAL_MAX_OUT+1);
    return response;
}
static void fs_safety(void) {
    const char *tmp=getenv("TMPDIR"); assert(tmp);
    char fifo[1024], args[2048]; snprintf(fifo,sizeof(fifo),"%s/blocked.fifo",tmp);
    assert(mkfifo(fifo,0600)==0);
    int fd=session(); long long start=now_ns();
    snprintf(args,sizeof(args),",\"path\":\"%s\"",fifo);
    local_exchange(fd,"read_file",args,"LOCAL_FS_UNSUPPORTED_TYPE");
    assert(now_ns()-start<1500000000LL);
    // The former FIFO-open hang and the separate FIFO-read hang are both real
    // production requests. No timeout/cancel wrapper is used to fake completion.
    int writer=open(fifo,O_RDWR|O_NONBLOCK); assert(writer>=0);
    local_exchange(fd,"read_file",args,"LOCAL_FS_UNSUPPORTED_TYPE"); close(writer);
    local_exchange(fd,"list_dir",args,"LOCAL_FS_UNSUPPORTED_TYPE");
    for (int i=0;i<3;i++) {
        const char *devices[]={"/dev/zero","/dev/random","/dev/null"};
        snprintf(args,sizeof(args),",\"path\":\"%s\"",devices[i]);
        local_exchange(fd,"read_file",args,"LOCAL_FS_UNSUPPORTED_TYPE");
    }
    local_exchange(fd,"read_file",",\"path\":\"/proc/self/stat\"","LOCAL_FS_UNSUPPORTED_FILESYSTEM");
    local_exchange(fd,"list_dir",",\"path\":\"/sys\"","LOCAL_FS_UNSUPPORTED_FILESYSTEM");
    // The FS handlers are stateless. Holding another command's global lock must
    // not prevent ordinary local file/directory replies; TLS stays per-thread.
    char file[1024]; snprintf(file,sizeof(file),"%s/ordinary",tmp);
    int f=open(file,O_CREAT|O_TRUNC|O_WRONLY,0600); assert(f>=0 && write(f,"ordinary",8)==8); close(f);
    snprintf(args,sizeof(args),",\"path\":\"%s\"",file);
    adh_commands_lock();
    for(int i=0;i<4;i++) local_exchange(fd,"read_file",args,"b3JkaW5hcnk=");
    snprintf(args,sizeof(args),",\"path\":\"%s\"",tmp);
    local_exchange(fd,"list_dir",args,"\"ok\":true");
    local_exchange(fd,"ping","","\"error\":\"BUSY\"");
    adh_commands_unlock();
    local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    legacy_ping(); unlink(file); unlink(fifo);
    fd=session(); local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    puts("PASS production FIFO/device/pseudo-FS rejection preserves subsequent local and legacy Host ping");
}
static void fs_limits(void) {
    const char *tmp=getenv("TMPDIR"); assert(tmp);
    char file[1024], dir[1024], entry[1200];
    snprintf(file,sizeof(file),"%s/large",tmp);
    int f=open(file,O_CREAT|O_TRUNC|O_WRONLY,0600); assert(f>=0);
    assert(ftruncate(f,ADH_LOCAL_FS_MAX_BYTES+1000)==0); close(f);
    int fd=session(); char *r=file_response(fd,1,"read_file",file);
    assert(json_get_num(r,"size")==ADH_LOCAL_FS_MAX_BYTES && strstr(r,"\"truncated\":true")); persist_json(r); free(r);
    snprintf(dir,sizeof(dir),"%s/many",tmp); assert(mkdir(dir,0700)==0);
    for(int i=0;i<260;i++) { snprintf(entry,sizeof(entry),"%s/e%03d",dir,i); f=open(entry,O_CREAT|O_WRONLY,0600); assert(f>=0); close(f); }
    r=file_response(fd,1,"list_dir",dir);
    assert(json_get_num(r,"count")==ADH_LOCAL_FS_MAX_ENTRIES && strstr(r,"\"truncated\":true")); persist_json(r); free(r);
    local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    int s[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0); pthread_t t; assert(pthread_create(&t,NULL,run_commands,&s[1])==0);
    r=file_response(s[0],0,"read_file",file);
    assert(json_get_num(r,"size")==ADH_LOCAL_FS_MAX_BYTES+1000 && strstr(r,"\"truncated\":false")); free(r);
    r=file_response(s[0],0,"list_dir",dir);
    assert(json_get_num(r,"count")==260 && strstr(r,"\"truncated\":false")); free(r);
    close(s[0]); pthread_join(t,NULL);
    // A scope whose cooperative budget already expired refuses before lookup.
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);
    adh_fs_local_scope_begin(); usleep(275000);
    char line[2048]; snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"expired\",\"op\":\"read_file\",\"path\":\"%s\"}",file);
    assert(adh_command_dispatch(s[1],line,1)==0); adh_fs_local_scope_end();
    char response[4096]; receive_json(s[0],response,sizeof(response)); assert(strstr(response,"LOCAL_FS_BUDGET_EXCEEDED")); close(s[0]); close(s[1]);
    legacy_ping();
    for(int i=0;i<260;i++) { snprintf(entry,sizeof(entry),"%s/e%03d",dir,i); unlink(entry); }
    rmdir(dir); unlink(file);
    puts("PASS production local byte/entry/cooperative-time limits keep legacy FS limits unchanged");
}
static void long_path(void) {
    const char *tmp=getenv("TMPDIR"); assert(tmp);
    char dir[2048], file[2048]; snprintf(dir,sizeof(dir),"%s/deep",tmp); assert(mkdir(dir,0700)==0);
    for(int i=0;i<7;i++) { strcat(dir,"/abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"); assert(mkdir(dir,0700)==0); }
    assert(strlen(dir)>400);
    snprintf(file,sizeof(file),"%s/payload.bin",dir);
    int f=open(file,O_CREAT|O_TRUNC|O_WRONLY,0600); assert(f>=0 && write(f,"fixture-read",12)==12); close(f);
    int fd=session(); char *r=file_response(fd,1,"list_dir",dir); assert(strstr(r,"\"ok\":true") && strstr(r,dir)); persist_json(r); free(r);
    r=file_response(fd,1,"read_file",file); assert(strstr(r,"Zml4dHVyZS1yZWFk") && strstr(r,file)); persist_json(r); free(r);
    local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    int s[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0); pthread_t t; assert(pthread_create(&t,NULL,run_commands,&s[1])==0);
    r=file_response(s[0],0,"list_dir",dir); assert(strstr(r,"\"ok\":true") && strstr(r,dir)); persist_json(r); free(r);
    r=file_response(s[0],0,"read_file",file); assert(strstr(r,"Zml4dHVyZS1yZWFk") && strstr(r,file)); persist_json(r); free(r);
    exchange(s[0],"{\"t\":\"cmd\",\"id\":\"after-long\",\"op\":\"ping\"}","\"ok\":true"); close(s[0]); pthread_join(t,NULL);
    unlink(file); for(int i=0;i<8;i++) { assert(rmdir(dir)==0); *strrchr(dir,'/')=0; }
    puts("PASS production long-path local and legacy directory/file results parse as complete bounded JSON");
}
static void identity_success(void) {
    int fd=session(); local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    char actual[512]; read_cmdline(actual,sizeof(actual));
    printf("PASS production actual /proc cmdline identity: process=%s; handover=%s\n",actual,g_package[0]?g_package:"<none>");
}
#endif
#ifdef ADH_LOCAL_EVENTS_CAPACITY
struct JavaBytes { int n; unsigned char bytes[2048]; };
static jsize java_len(JNIEnv *env,jarray array) { (void)env; return ((struct JavaBytes *)array)->n; }
static void java_region(JNIEnv *env,jbyteArray array,jsize off,jsize n,jbyte *out) {
    (void)env; struct JavaBytes *b=(struct JavaBytes *)array; assert(off>=0 && n>=0 && off+n<=b->n); memcpy(out,b->bytes+off,(size_t)n);
}
static const char *java_chars(JNIEnv *env,jstring s,jboolean *copy) { (void)env;(void)copy;return (const char *)s; }
static void java_release(JNIEnv *env,jstring s,const char *p) { (void)env;(void)s;(void)p; }
static const struct JNINativeInterface java_table={.GetArrayLength=java_len,.GetByteArrayRegion=java_region,.GetStringUTFChars=java_chars,.ReleaseStringUTFChars=java_release};
static void java_event(void) {
    JNIEnv env=&java_table;
    struct JavaBytes key={1,{1}},iv={2,{2,3}},in={3,{4,5,6}},out={4,{7,8,9,10}};
    adh_capture_java_origin(&env,(jstring)"AES\"quote",(jstring)"op\\quoted",(jbyteArray)&key,(jbyteArray)&iv,(jbyteArray)&in,(jbyteArray)&out,"class\"x.method([B)",7,0);
}
static char *events_response(int fd,const char *after,int limit) {
    char line[4096]; snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"events\",\"op\":\"events_read\",\"target\":%s,\"afterSeq\":\"%s\",\"limit\":%d}",target,after,limit);
    request_frame(fd,FRAME_JSON,line,strlen(line));
    char *r=malloc(ADH_RUNTIME_LOCAL_MAX_OUT+1); assert(r); receive_json(fd,r,ADH_RUNTIME_LOCAL_MAX_OUT+1); return r;
}
static void seq_equal(const char *json,const char *key,const char *expected) {
    char value[32]; assert(json_get_str(json,key,value,sizeof(value)) && !strcmp(value,expected));
}
static void *run_legacy_drain(void *arg) { adh_cmd_capture_drain(*(int *)arg,"legacy-drain");return NULL; }
static char *legacy_drain(void) {
    int s[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);
    pthread_t thread;assert(pthread_create(&thread,NULL,run_legacy_drain,&s[1])==0);
    // Legacy drain has its original bulk budget, not the new local frame cap.
    // 128 full TLS records alone legitimately exceed 4MiB.
    size_t cap=(16u<<20)+1;char *r=malloc(cap);assert(r);receive_json(s[0],r,cap);pthread_join(thread,NULL);close(s[0]);close(s[1]);return r;
}
static void events_sources(void) {
    int fd=session();
    // First event was really produced before local startup/any Host connection.
    char *pre=events_response(fd,"0",8); seq_equal(pre,"headSeq","1"); free(pre);
    adh_capture_push_text("NATIVE\"quoted","{\"value\":\"quoted\"}"); java_event();
    char *a=events_response(fd,"0",8),*b=events_response(fd,"0",8);
    assert(!strcmp(a,b) && strstr(a,"java-rich/2") && strstr(a,"EARLY")); seq_equal(a,"headSeq","3"); persist_json(a);free(b);
    char *d=legacy_drain(); assert(json_get_num(d,"count")==2 && json_get_num(d,"jcount")==1 && json_get_num(d,"seq")==2 && json_get_num(d,"backlog")==0); free(d);
    b=events_response(fd,"0",8); assert(!strcmp(a,b));free(a);free(b);
    adh_capture_push_text("AFTER_DRAIN","fourth");
    int s[2];assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);adh_cmd_capture_stop(s[1],"stop");char response[4096];receive_json(s[0],response,sizeof(response));assert(strstr(response,"\"ok\":true"));close(s[0]);close(s[1]);
    a=events_response(fd,"0",8);seq_equal(a,"headSeq","4");persist_json(a);free(a);
    adh_capture_push_text("AFTER_STOP","fifth");
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
    uint64_t legacy=adh_controller_legacy_begin(s[1]);assert(adh_controller_legacy_authorize(s[1],"sender-owner","capture_start","",0));
#endif
    adh_capture_sender_start(s[1]);receive_json(s[0],response,sizeof(response));assert(strstr(response,"\"t\":\"captureBatch\""));adh_capture_sender_stop(1);
#ifdef ADH_RUNTIME_LOCAL_MAX_CONNECTIONS
    adh_controller_legacy_end(s[1],legacy);
#endif
    close(s[0]);close(s[1]);
    a=events_response(fd,"0",8);seq_equal(a,"headSeq","5");persist_json(a);close(fd);
    fd=session();b=events_response(fd,"0",8);assert(!strcmp(a,b));free(a);free(b);close(fd);
    puts("PASS production native/Java-rich mirror before Host and independent cursor/drain/stop/reset/sender lifetimes");
}
static void events_overflow(void) {
    for(int i=0;i<200;i++){char text[32];snprintf(text,sizeof(text),"event-%d",i);adh_capture_push_text("NATIVE",text);}
    int fd=session();char *a=events_response(fd,"0",8),*b=events_response(fd,"0",8);
    assert(!strcmp(a,b));seq_equal(a,"headSeq","200");seq_equal(a,"oldestSeq","185");seq_equal(a,"nextSeq","192");assert(strstr(a,"\"more\":true") && strstr(a,"\"toSeq\":\"184\""));persist_json(a);free(a);free(b);
    a=events_response(fd,"192",8);seq_equal(a,"nextSeq","200");assert(strstr(a,"\"more\":false"));persist_json(a);free(a);
    for(int i=0;i<1100;i++)java_event();
    a=events_response(fd,"0",8);seq_equal(a,"headSeq","1300");seq_equal(a,"oldestSeq","1285");assert(strstr(a,"\"kind\":\"java\""));persist_json(a);free(a);close(fd);
    char *d=legacy_drain();assert(json_get_num(d,"count")==128 && json_get_num(d,"jcount")==1024 && json_get_num(d,"dropped")==72 && json_get_num(d,"jdropped")==76 && json_get_num(d,"seq")==200);free(d);
    puts("PASS production mirror continues beyond full native/Java legacy queues with exact retained-gap pagination");
}
static void events_busy(void) {
    adh_capture_push_text("SEED","one");pthread_mutex_t *lock=__atomic_load_n(&first_trylock,__ATOMIC_RELAXED);assert(lock);
    assert(pthread_mutex_lock(lock)==0);
    adh_capture_push_text("BUSY","two-only-legacy");
    int fd=session();char *a=events_response(fd,"0",8);assert(strstr(a,"\"error\":\"BUSY\""));free(a);
    assert(pthread_mutex_unlock(lock)==0);
    a=events_response(fd,"0",8);seq_equal(a,"headSeq","2");assert(strstr(a,"\"fromSeq\":\"2\",\"toSeq\":\"2\"") && strstr(a,"\"busy\":\"1\""));persist_json(a);free(a);
    adh_capture_push_text("AFTER_BUSY","three");
    a=events_response(fd,"0",8);seq_equal(a,"headSeq","3");persist_json(a);free(a);close(fd);
    char *d=legacy_drain();assert(json_get_num(d,"count")==3 && json_get_num(d,"dropped")==0);free(d);
    puts("PASS production actual mirror mutex contention emits BUSY and a real seq gap without stealing legacy capture");
}
static void events_invalid(void) {
    int fd=session();char *a=events_response(fd,"0",1);seq_equal(a,"headSeq","0");persist_json(a);free(a);
    const char *bad[]={"","00","01","-1","+1"," 1","1x","18446744073709551616","999999999999999999999"};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++){a=events_response(fd,bad[i],8);assert(strstr(a,"INVALID_REQUEST"));free(a);}
    a=events_response(fd,"18446744073709551615",8);assert(strstr(a,"FUTURE_CURSOR"));free(a);
    a=events_response(fd,"1",8);assert(strstr(a,"FUTURE_CURSOR"));free(a);
    a=events_response(fd,"0",0);assert(strstr(a,"INVALID_REQUEST"));free(a);
    a=events_response(fd,"0",9);assert(strstr(a,"INVALID_REQUEST"));free(a);
    char line[4096];snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"invalid\",\"op\":\"events_read\",\"target\":%s,\"afterSeq\":0,\"limit\":8}",target);exchange(fd,line,"INVALID_REQUEST");
    snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"invalid\",\"op\":\"events_read\",\"target\":%s,\"afterSeq\":\"0\",\"limit\":1.0}",target);exchange(fd,line,"INVALID_REQUEST");
    snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"invalid\",\"op\":\"events_read\",\"target\":%s,\"afterSeq\":\"0\",\"limit\":8,\"extra\":0}",target);exchange(fd,line,"INVALID_REQUEST");
    char *nonce=strstr(target,"\"agentInstanceId\":\"");assert(nonce);nonce+=strlen("\"agentInstanceId\":\"");*nonce=*nonce=='0'?'1':'0';
    a=events_response(fd,"0",8);assert(strstr(a,"TARGET_MISMATCH"));free(a);closed(fd);
    puts("PASS production event cursor/limit/uint64/future/extra-field and target-instance fences");
}
static void events_frame(void) {
    char *text=malloc(26001);assert(text);memset(text,'Q',26000);text[26000]=0;
    for(int i=0;i<8;i++)adh_capture_push_text("TLS\"quote",text);free(text);
    int fd=session();adh_commands_lock();char *a=events_response(fd,"0",8);adh_commands_unlock();
    assert(strlen(a)<ADH_RUNTIME_LOCAL_MAX_OUT && strlen(a)>200000 && strstr(a,"\"inl\":26000"));persist_json(a);free(a);
    local_exchange(fd,"ping","","\"ok\":true");close(fd);legacy_ping();
    puts("PASS production eight maximum bounded native payloads serialize valid quoted JSON under frame cap without global command lock");
}
static pthread_barrier_t events_barrier;
static void *events_race_producer(void *unused) {
    (void)unused; char text[16385]; memset(text,'R',sizeof(text)-1);text[sizeof(text)-1]=0;
    pthread_barrier_wait(&events_barrier);
    for(int i=0;i<5000;i++)adh_capture_push_text("RACE",text);
    return NULL;
}
static void events_race(void) {
    int fd=session();pthread_t threads[4];assert(pthread_barrier_init(&events_barrier,NULL,5)==0);
    for(int i=0;i<4;i++)assert(pthread_create(&threads[i],NULL,events_race_producer,NULL)==0);
    pthread_barrier_wait(&events_barrier);char cursor[32]="0";int saved=0;
    for(int i=0;i<24;i++) {
        char *r=events_response(fd,cursor,3);
        if(strstr(r,"\"ok\":true")) {
            if(saved++<4)persist_json(r);
            char next[32];assert(json_get_str(r,"nextSeq",next,sizeof(next)));assert(strtoull(next,NULL,10)>=strtoull(cursor,NULL,10));strcpy(cursor,next);
        } else assert(strstr(r,"BUSY"));
        free(r);usleep(1000);
    }
    for(int i=0;i<4;i++)pthread_join(threads[i],NULL);pthread_barrier_destroy(&events_barrier);
    char *r=events_response(fd,"0",8);seq_equal(r,"headSeq","20000");persist_json(r);free(r);close(fd);
    char *d=legacy_drain();assert(json_get_num(d,"seq")==20000 && json_get_num(d,"count")==128 && json_get_num(d,"dropped")==19872);free(d);
    puts("PASS production concurrent producers preserve all 20000 attempt seq decisions and cursor-gap partitions");
}
static void events_utf8(void) {
    JNIEnv env=&java_table;char algorithm[61];for(int i=0;i<20;i++)memcpy(algorithm+i*3,"\xe4\xb8\xad",3);algorithm[60]=0;
    struct JavaBytes in={1,{65}},out={1,{66}};
    adh_capture_java_origin(&env,(jstring)algorithm,(jstring)"encrypt",NULL,NULL,(jbyteArray)&in,(jbyteArray)&out,"UnicodeName.method([B)",7,0);
    int fd=session();char *r=events_response(fd,"0",8);persist_json(r);free(r);close(fd);
    r=legacy_drain();persist_json(r);free(r);
    puts("PASS production Chinese20 UTF8 source captured through both shared serializers");
}
#ifdef ADH_CAPTURE_TEXT_UTF8
static void text_java_event(const char *algo,const char *op,const char *origin) {
    JNIEnv env=&java_table;struct JavaBytes in={1,{65}},out={1,{66}};
    adh_capture_java_origin(&env,(jstring)algo,(jstring)op,NULL,NULL,(jbyteArray)&in,(jbyteArray)&out,origin,7,0);
}
static void events_text(void) {
    char chinese[301];for(int i=0;i<100;i++)memcpy(chinese+i*3,"\xe4\xb8\xad",3);chinese[300]=0;
    char algorithm[61],op[25];memcpy(algorithm,chinese,60);algorithm[60]=0;memcpy(op,chinese,24);op[24]=0;
    adh_capture_push_text(algorithm,"native-chinese");
    adh_capture_push_text("N\xff\xc0\xafX","native-invalid");
    text_java_event("\xed\xa0\xbd\xed\xb8\x80\xc0\x80X","line\n\"\\end","\xed\xa0\xbd\xed\xb8\x80.emoji");
    text_java_event(algorithm,op,chinese);
    text_java_event("\xed\xa0\xbdZ","\xf0\x28\x8c\x28","\xed\xb8\x80.origin");
    int fd=session();char *r=events_response(fd,"0",8);persist_json(r);free(r);close(fd);r=legacy_drain();persist_json(r);free(r);
    struct {char out[240];char guard[16];} bounded;memset(&bounded,0,sizeof(bounded));memset(bounded.guard,'G',16);
    int truncated,invalid;int n=adh_capture_text_copy(bounded.out,sizeof(bounded.out),chinese,0,&truncated,&invalid);
    assert(n==237 && truncated && !invalid && !memcmp(bounded.out,chinese,237));for(int i=0;i<16;i++)assert(bounded.guard[i]=='G');
    char escaped[1441];assert(adh_capture_text_json(escaped,sizeof(escaped),bounded.out,(size_t)n)==237);
    char result[2048];snprintf(result,sizeof(result),"{\"t\":\"cmdResult\",\"id\":\"text-helper\",\"op\":\"capture_text\",\"ok\":true,\"path\":\"%s\",\"pathTruncated\":true,\"pathEncodingInvalid\":false}",escaped);persist_json(result);
    n=adh_capture_text_copy(bounded.out,sizeof(bounded.out),"\xf0\x9f\x98\x80\n\"\\",0,&truncated,&invalid);
    assert(n==7 && !truncated && !invalid && !memcmp(bounded.out,"\xf0\x9f\x98\x80\n\"\\",7));assert(adh_capture_text_json(escaped,sizeof(escaped),bounded.out,(size_t)n)>0);
    n=adh_capture_text_copy(bounded.out,sizeof(bounded.out),"\xed\xa0\xbd\xed\xb8\x80\xc0\x80X",1,&truncated,&invalid);
    assert(n==6 && !truncated && !invalid && !memcmp(bounded.out,"\xf0\x9f\x98\x80\0X",6));
    n=adh_capture_text_copy(bounded.out,3,"\xe4\xb8\xad",0,&truncated,&invalid);assert(n==0 && truncated && !invalid);
    n=adh_capture_text_copy(bounded.out,sizeof(bounded.out),"\xe4\xb8",0,&truncated,&invalid);assert(n==3 && !truncated && invalid && !memcmp(bounded.out,"\xef\xbf\xbd",3));
    assert(adh_capture_text_json(escaped,2,"\n",1)==-1 && escaped[0]==0);
    puts("PASS production UTF8 boundary and MUTF8 emoji/NUL/control/invalid text metadata; strict scalar JSON through local and legacy");
}
#endif
#endif
#endif
int main(int argc, char **argv) {
    assert(argc == 2);
    signal(SIGPIPE,SIG_IGN);
    if (!strcmp(argv[1], "smoke")) { smoke(); return 0; }
#ifdef ADH_TEST_LOCAL_RUNTIME
#ifdef ADH_LOCAL_EVENTS_CAPACITY
    if(!strcmp(argv[1],"events-sources"))adh_capture_push_text("EARLY","before-local-start");
#endif
#ifdef ADH_LOCAL_FS_MAX_BYTES
    if(!strcmp(argv[1],"identity-inferred"))g_package[0]=0;
    if(!strcmp(argv[1],"identity-remote-nice"))strcpy(g_package,"com.adh.fixture:remote");
    if(!strcmp(argv[1],"identity-mismatch") || !strcmp(argv[1],"identity-suffix-mismatch") || !strcmp(argv[1],"identity-long-process")) {
        strcpy(g_package,!strcmp(argv[1],"identity-suffix-mismatch")?"com.adh.fixture:other":
                         !strcmp(argv[1],"identity-long-process")?"com.adh.fixture":"com.wrong");
        assert(adh_runtime_local_start()==-1);
        char name[108]; assert(adh_runtime_local_socket_name(name,sizeof(name))==0);
        int f=socket(AF_UNIX,SOCK_STREAM,0); assert(f>=0); struct sockaddr_un a={.sun_family=AF_UNIX}; memcpy(a.sun_path+1,name,strlen(name));
        assert(connect(f,(struct sockaddr *)&a,offsetof(struct sockaddr_un,sun_path)+1+strlen(name))==-1); close(f);
        puts("PASS production inconsistent/truncated process identity refuses listener startup"); return 0;
    }
#endif
    assert(getuid()==0 && adh_runtime_local_start()==0);
    assert(adh_runtime_local_socket_name(listener_name,sizeof(listener_name))==0);
    if(!strcmp(argv[1],"reads"))reads();
    else if(!strcmp(argv[1],"denied"))denied();
    else if(!strcmp(argv[1],"targets"))targets();
    else if(!strcmp(argv[1],"reserved"))reserved();
    else if(!strcmp(argv[1],"frames"))frames();
    else if(!strcmp(argv[1],"deadline"))deadline();
    else if(!strcmp(argv[1],"busy"))busy();
    else if(!strcmp(argv[1],"one-connection"))one_connection();
    else if(!strcmp(argv[1],"handoff-fast"))handoff_fast();
    else if(!strcmp(argv[1],"peer"))peer();
    else if(!strcmp(argv[1],"output-limit"))output_limit();
    else if(!strcmp(argv[1],"host-stall"))host_stall();
    else if(!strcmp(argv[1],"events-probe"))events_probe();
#ifdef ADH_LOCAL_FS_MAX_BYTES
    else if(!strcmp(argv[1],"fs-safety"))fs_safety();
    else if(!strcmp(argv[1],"fs-limits"))fs_limits();
    else if(!strcmp(argv[1],"long-path"))long_path();
    else if(!strcmp(argv[1],"identity-main") || !strcmp(argv[1],"identity-remote-base") || !strcmp(argv[1],"identity-remote-nice") || !strcmp(argv[1],"identity-inferred"))identity_success();
#endif
#ifdef ADH_LOCAL_EVENTS_CAPACITY
    else if(!strcmp(argv[1],"events-sources"))events_sources();
    else if(!strcmp(argv[1],"events-overflow"))events_overflow();
    else if(!strcmp(argv[1],"events-busy"))events_busy();
    else if(!strcmp(argv[1],"events-invalid"))events_invalid();
    else if(!strcmp(argv[1],"events-frame"))events_frame();
    else if(!strcmp(argv[1],"events-race"))events_race();
    else if(!strcmp(argv[1],"events-utf8"))events_utf8();
#ifdef ADH_CAPTURE_TEXT_UTF8
    else if(!strcmp(argv[1],"events-text"))events_text();
#endif
#endif
    else {fprintf(stderr,"unknown fixture mode: %s\n",argv[1]);return 2;}
    return 0;
#endif
    fprintf(stderr, "unknown fixture mode: %s\n", argv[1]); return 2;
}
