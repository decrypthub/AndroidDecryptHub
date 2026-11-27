#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "bootstrap/agent_internal.h"
#include "bootstrap/agent_cmds_internal.h"
#ifdef ADH_TEST_LOCAL_RUNTIME
#include "bootstrap/runtime_local.h"
#endif

char g_entry[16] = "fixture";
char g_package[512] = "com.adh.fixture";
char g_policy[64] = "";
const char *adh_early_status_json(void) { return "{}"; }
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
    // Give the prior worker time to release the one-connection claim.
    usleep(15000);
    int fd = connect_local();
    char h[4096], ticks[24], instance[64]; receive_json(fd,h,sizeof(h));
    assert(strstr(h,"\"t\":\"runtimeHello\"") && strstr(h,"\"protocol\":\"adh.runtime/1\""));
    assert(strstr(h,"\"maxRequestBytes\":65536") && strstr(h,"\"maxResponseBytes\":786432"));
    assert(!strstr(h,"compat_probe") && !strstr(h,"capture_") && !strstr(h,"native_hook"));
    assert(json_get_num(h,"pid") == getpid() && json_get_num(h,"uid") == getuid());
    assert(json_get_str(h,"starttimeTicks",ticks,sizeof(ticks)));
    assert(json_get_str(h,"agentInstanceId",instance,sizeof(instance)) && strlen(instance) == 32);
    for (int i=0;i<32;i++) assert((instance[i]>='0'&&instance[i]<='9')||(instance[i]>='a'&&instance[i]<='f'));
    snprintf(target,sizeof(target),"{\"package\":\"com.adh.fixture\",\"process\":\"com.adh.fixture\",\"pid\":%d,\"uid\":%u,\"starttimeTicks\":\"%s\",\"agentInstanceId\":\"%s\"}",getpid(),getuid(),ticks,instance);
    return fd;
}
static void local_exchange(int fd, const char *op, const char *args, const char *expected) {
    char line[8192];
    snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"local\",\"op\":\"%s\",\"target\":%s%s}",op,target,args);
    exchange(fd,line,expected);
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
    int fd=session(); int extra=connect_local(); closed(extra);
    local_exchange(fd,"ping","","\"ok\":true"); close(fd);
    puts("PASS production listener refuses second concurrent local connection");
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
#endif
int main(int argc, char **argv) {
    assert(argc == 2);
    signal(SIGPIPE,SIG_IGN);
    if (!strcmp(argv[1], "smoke")) { smoke(); return 0; }
#ifdef ADH_TEST_LOCAL_RUNTIME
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
    else if(!strcmp(argv[1],"peer"))peer();
    else if(!strcmp(argv[1],"output-limit"))output_limit();
    else if(!strcmp(argv[1],"host-stall"))host_stall();
    else {fprintf(stderr,"unknown fixture mode: %s\n",argv[1]);return 2;}
    return 0;
#endif
    fprintf(stderr, "unknown fixture mode: %s\n", argv[1]); return 2;
}
