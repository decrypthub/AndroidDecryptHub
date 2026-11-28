/* Transport helpers and deterministic JNI fixture only. The state machine,
 * parser, memory writer, dispatcher and response sink are shipping TUs. */
#define main prior_runtime_fixture_main
#include "runtime_local_native_fixture.c"
#undef main
#include "bootstrap/runtime_control.h"

static char cid[65],epoch[21],token[65],version[21];
static char broker_identity[32];
static char answer[786432];
static int control_open(void) {
    int fd=connect_local();char hello[8192],ticks[24],instance[64],process[512],package[512];
    receive_json(fd,hello,sizeof(hello));assert(strstr(hello,"\"protocol\":\"adh.controller/1\""));
    assert(json_get_str(hello,"brokerIdentity",broker_identity,sizeof(broker_identity)));
    assert(json_get_str(hello,"starttimeTicks",ticks,sizeof(ticks)));
    assert(json_get_str(hello,"agentInstanceId",instance,sizeof(instance)));
    assert(json_get_str(hello,"process",process,sizeof(process)));
    assert(json_get_str(hello,"package",package,sizeof(package)));
    snprintf(target,sizeof(target),"{\"package\":\"%s\",\"process\":\"%s\",\"pid\":%lld,\"uid\":%lld,\"starttimeTicks\":\"%s\",\"agentInstanceId\":\"%s\"}",package,process,json_get_num(hello,"pid"),json_get_num(hello,"uid"),ticks,instance);
    return fd;
}
static void control_request(int fd,const char*op,const char*fields,const char*expected) {
    char line[8192];int n=snprintf(line,sizeof(line),"{\"t\":\"cmd\",\"id\":\"controller-fixture\",\"op\":\"%s\",\"target\":%s%s}",op,target,fields);
    assert(n>0&&(size_t)n<sizeof(line));request_frame(fd,FRAME_JSON,line,(size_t)n);
    receive_json(fd,answer,sizeof(answer));
    if(!strstr(answer,expected))fprintf(stderr,"response=%s expected=%s\n",answer,expected);
    assert(strstr(answer,expected));
}
static void save_lease(void) {
    assert(json_get_str(answer,"controllerId",cid,sizeof(cid))&&cid[0]);
    assert(json_get_str(answer,"epoch",epoch,sizeof(epoch)));
    assert(json_get_str(answer,"leaseToken",token,sizeof(token))&&strlen(token)==64);
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));
}
static void claim(int fd,int lease) {
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"ok\":true");
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));
    char fields[512];snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"leaseMs\":%d,\"expectedControllerVersion\":\"%s\",\"operationId\":\"claim-A\"",lease,version);
    control_request(fd,"controller_acquire",fields,"\"leaseToken\":");save_lease();
}
static void proof(char *out,size_t cap) {
    snprintf(out,cap,",\"principalId\":\"principal-A\",\"controllerId\":\"%s\",\"epoch\":\"%s\",\"leaseToken\":\"%s\"",cid,epoch,token);
}
static void dispatch(int fd,const char *command,unsigned seq,const char*operation,const char*expected) {
    char fields[4096],p[512],hash[65];proof(p,sizeof(p));adh_controller_hash(command,strlen(command),hash);
    snprintf(fields,sizeof(fields),"%s,\"operationId\":\"%s\",\"operationSeq\":\"%u\",\"intentFingerprint\":\"%s\",\"command\":%s",p,operation,seq,hash,command);
    control_request(fd,"controller_dispatch",fields,expected);
}
static void controller_core(void) {
    int fd=control_open();claim(fd,60000);
    char fields[2048];snprintf(fields,sizeof(fields),",\"principalId\":\"principal-B\",\"expectedControllerVersion\":\"%s\",\"operationId\":\"claim-B\"",version);
    control_request(fd,"controller_acquire",fields,"CONTROLLER_BUSY");
    unsigned char byte=0x10;char command[512];snprintf(command,sizeof(command),"{\"op\":\"write\",\"args\":{\"addr\":\"%p\",\"hex\":\"42\"}}",(void*)&byte);
    dispatch(fd,command,1,"effect-A","\"state\":\"succeeded\"");assert(byte==0x42);
    byte=0x43;dispatch(fd,command,1,"effect-A","\"deduplicated\":true");assert(byte==0x43);
    dispatch(fd,"{\"op\":\"write\",\"args\":{\"addr\":\"0\",\"hex\":\"01\"}}",1,"effect-A","OPERATION_CONFLICT");assert(byte==0x43);
    char p[512];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"command\":{\"op\":\"frame_echo\",\"args\":{\"tail\":\"owned-read\"}}",p);
    control_request(fd,"controller_dispatch",fields,"owned-read");
    snprintf(fields,sizeof(fields),"%s,\"command\":%s",p,command);
    control_request(fd,"controller_dispatch",fields,"INVALID_OPERATION_INTENT");
    snprintf(fields,sizeof(fields),"%s,\"command\":{\"op\":\"capture_drain\",\"args\":{}}",p);
    control_request(fd,"controller_dispatch",fields,"USE_BULK_EVENTS");
    /* An actual old command_loop is unable to bypass the new owner. */
    int s[2];assert(socketpair(AF_UNIX,SOCK_STREAM,0,s)==0);pthread_t th;assert(!pthread_create(&th,NULL,run_commands,&s[1]));
    char legacy[1024];snprintf(legacy,sizeof(legacy),"{\"t\":\"cmd\",\"id\":\"legacy\",\"op\":\"write\",\"addr\":\"%p\",\"hex\":\"ff\"}",(void*)&byte);
    exchange(s[0],legacy,"CONTROLLER_REQUIRED");assert(byte==0x43);close(s[0]);pthread_join(th,NULL);
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"state\":\"active\"");assert(!strstr(answer,"leaseToken"));
    /* Same root UID, different kernel PID is not the controller broker. */
    close(fd);pid_t child=fork();assert(child>=0);
    if(!child){int f=control_open();char p2[512],f2[2048];proof(p2,sizeof(p2));snprintf(f2,sizeof(f2),"%s,\"command\":{\"op\":\"frame_echo\",\"args\":{}}",p2);control_request(f,"controller_dispatch",f2,"CONTROLLER_PROOF_INVALID");close(f);_exit(0);}
    int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    fd=control_open();snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"epoch\":\"%s\",\"operationSeq\":\"1\",\"operationId\":\"effect-A\"",epoch);
    control_request(fd,"operation_get",fields,"\"state\":\"succeeded\"");close(fd);
    puts("PASS production controller real-write/dedupe/conflict/owned-read/legacy-fence/kernel-peer/reconnect operation lookup");
}
static void controller_expiry(void) {
    int fd=control_open();claim(fd,1000);usleep(1100*1000);
    char p[512],fields[2048];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"command\":{\"op\":\"frame_echo\",\"args\":{}}",p);
    control_request(fd,"controller_dispatch",fields,"LEASE_EXPIRED");
    snprintf(fields,sizeof(fields),"%s,\"operationId\":\"renew\",\"operationSeq\":\"1\",\"leaseMs\":60000",p);
    control_request(fd,"controller_renew",fields,"LEASE_EXPIRED");
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"state\":\"expired\"");assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"operationId\":\"recover\",\"expectedControllerVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"retain\"",version);
    control_request(fd,"controller_recover",fields,"retainedPreviousEffects");char old_token[65];strcpy(old_token,token);save_lease();assert(strcmp(old_token,token));
    proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"operationId\":\"renew-1\",\"operationSeq\":\"1\",\"leaseMs\":60000",p);
    control_request(fd,"controller_renew",fields,"renewedUntilMonoMs");char deadline[32];assert(json_get_str(answer,"renewedUntilMonoMs",deadline,sizeof(deadline)));
    usleep(1000);control_request(fd,"controller_renew",fields,deadline);
    close(fd);puts("PASS production lease expiry invalidates proof; explicit observed recovery; duplicate renewal never extends twice");
}
static void controller_capacity(void) {
    int fd=control_open();claim(fd,60000);unsigned char byte=0;char command[512],op[64];
    snprintf(command,sizeof(command),"{\"op\":\"write\",\"args\":{\"addr\":\"%p\",\"hex\":\"42\"}}",(void*)&byte);
    for(unsigned n=1;n<=260;n++){snprintf(op,sizeof(op),"effect-%u",n);dispatch(fd,command,n,op,"\"state\":\"succeeded\"");}
    byte=0x55;dispatch(fd,command,1,"effect-1","RESULT_EXPIRED");assert(byte==0x55);
    close(fd);puts("PASS production bounded operation cache/high-water eviction cannot re-execute expired real writes");
}
static void controller_unknown(void) {
    int fd=control_open();claim(fd,60000);uint64_t e=strtoull(epoch,NULL,10);assert(adh_controller_async_begin(e));
    char p[512],fields[2048];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"expectedControllerVersion\":\"%s\",\"cleanup\":\"owned-only\",\"operationId\":\"release\"",p,version);
    control_request(fd,"controller_revoke",fields,"INFLIGHT_UNRESOLVED");assert(!adh_controller_install_permitted(e));
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"unknown\":true");assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"operationId\":\"recover\",\"expectedControllerVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"retain\"",version);
    control_request(fd,"controller_recover",fields,"INFLIGHT_UNRESOLVED");adh_controller_async_end(e);
    control_request(fd,"controller_recover",fields,"\"unknown\":true");save_lease();assert(strtoull(epoch,NULL,10)>e);
    assert(!adh_controller_install_permitted(e));close(fd);
    puts("PASS production async publication fence/unknown quarantine; takeover waits actual completion and retains unknown evidence");
}
static void controller_peer_death(void) {
    int pipefd[2];assert(!pipe(pipefd));pid_t child=fork();assert(child>=0);
    if(!child){close(pipefd[0]);int fd=control_open();claim(fd,60000);assert(write(pipefd[1],broker_identity,sizeof(broker_identity))==sizeof(broker_identity));close(fd);close(pipefd[1]);_exit(0);}
    close(pipefd[1]);char mode[32];assert(read_full(pipefd[0],(unsigned char*)mode,sizeof(mode))==0);close(pipefd[0]);int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    int fd=control_open();control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","broker-disconnected");close(fd);
    assert(!strcmp(mode,"pidfd")||!strcmp(mode,"proc-starttime"));
    printf("PASS production %s kernel broker-death fence before lease expiry; no PID-only authorization\n",mode);
}
int main(int argc,char**argv) {
    assert(argc==2);signal(SIGPIPE,SIG_IGN);assert(getuid()==0);
    assert(adh_runtime_local_start()==0);assert(!adh_runtime_local_socket_name(listener_name,sizeof(listener_name)));
    if(!strcmp(argv[1],"controller-core"))controller_core();
    else if(!strcmp(argv[1],"controller-expiry"))controller_expiry();
    else if(!strcmp(argv[1],"controller-capacity"))controller_capacity();
    else if(!strcmp(argv[1],"controller-unknown"))controller_unknown();
    else if(!strcmp(argv[1],"controller-peer-death"))controller_peer_death();
    else assert(0);
    return 0;
}
