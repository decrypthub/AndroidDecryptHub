/* Transport helpers and deterministic JNI fixture only. The state machine,
 * parser, memory writer, dispatcher and response sink are shipping TUs. */
#define main prior_runtime_fixture_main
#include "runtime_local_native_fixture.c"
#undef main
#include "bootstrap/runtime_control.h"
#include <poll.h>

#include "../../agent/src/hook/got.h"
#ifndef ADH_CONTROLLER_NATIVE_NO_MAIN
void adh_capture_got_state(void *wrapper,struct AdhCaptureSlotState *out){(void)wrapper;memset(out,0,sizeof(*out));}
#endif
static char cid[65],epoch[21],token[65],version[21],resource_version[21];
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
    assert(json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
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
    control_request(fd,"controller_dispatch",fields,"UNSUPPORTED_OPERATION");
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
    assert(!adh_controller_epoch_active(strtoull(epoch,NULL,10))); /* no status poll needed */
    char p[512],fields[2048];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"command\":{\"op\":\"frame_echo\",\"args\":{}}",p);
    control_request(fd,"controller_dispatch",fields,"LEASE_EXPIRED");
    snprintf(fields,sizeof(fields),"%s,\"operationId\":\"renew\",\"operationSeq\":\"1\",\"leaseMs\":60000",p);
    control_request(fd,"controller_renew",fields,"LEASE_EXPIRED");
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"state\":\"expired\"");assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));
    assert(json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"operationId\":\"recover\",\"expectedControllerVersion\":\"%s\",\"expectedResourceVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"retain\"",version,resource_version);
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
    assert(json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"operationId\":\"recover\",\"expectedControllerVersion\":\"%s\",\"expectedResourceVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"retain\"",version,resource_version);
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
static void controller_peer_liveness(void) {
    int pipefd[2];assert(!pipe(pipefd));pid_t broker=fork();assert(broker>=0);
    if(!broker){close(pipefd[0]);int fd=control_open();claim(fd,60000);uint64_t e=strtoull(epoch,NULL,10);assert(write(pipefd[1],&e,sizeof(e))==sizeof(e));close(fd);close(pipefd[1]);_exit(0);}
    close(pipefd[1]);uint64_t e=0;assert(read_full(pipefd[0],(unsigned char*)&e,sizeof(e))==0&&e>0);close(pipefd[0]);
    int status;assert(waitpid(broker,&status,0)==broker&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    /* No status/proof/read/controller call after peer exit: only actual hit gate. */
    usleep(150000);
    assert(!adh_controller_epoch_active(e));
    int fd=control_open();control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"state\":\"broker-disconnected\"");
    assert(strstr(answer,"\"expiresInMs\":0"));close(fd);
    puts("PASS production broker death fences lock-free hit gate without subsequent control/status traffic");
}
static void recover_fields(char*fields,size_t cap,const char*disposition) {
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version))&&json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
    snprintf(fields,cap,",\"principalId\":\"principal-A\",\"operationId\":\"recover-observed\",\"expectedControllerVersion\":\"%s\",\"expectedResourceVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"%s\"",version,resource_version,disposition);
}
static void controller_resource_cas(void) {
    int fd=control_open();claim(fd,60000);uint64_t e=strtoull(epoch,NULL,10);char fields[2048];recover_fields(fields,sizeof(fields),"retain");
    adh_controller_resource("unprovable","fixture-resource",e);
    control_request(fd,"controller_recover",fields,"STALE_RESOURCE_VERSION");assert(adh_controller_epoch_active(e));
    recover_fields(fields,sizeof(fields),"cleanup");control_request(fd,"controller_recover",fields,"RESIDUAL_REMAINS");assert(!strstr(answer,"leaseToken")&&!adh_controller_epoch_active(e));
    recover_fields(fields,sizeof(fields),"retain");control_request(fd,"controller_recover",fields,"leaseToken");save_lease();assert(strtoull(epoch,NULL,10)>e);assert(!adh_controller_resource_allowed("unprovable","fixture-resource",strtoull(epoch,NULL,10)));
    close(fd);puts("PASS production resource-version CAS rejects stale observation; unproven cleanup grants no owner; explicit retain preserves exact old resource epoch");
}
static void controller_cleanup_exact(void) {
    int fd=control_open();claim(fd,60000);uint64_t old_epoch=strtoull(epoch,NULL,10);char file[1024],command[2048],first[65],second[65],fields[2048];
    snprintf(file,sizeof(file),"%s/controller-owned-file",getenv("TMPDIR"));int handle=open(file,O_CREAT|O_TRUNC|O_WRONLY,0600);assert(handle>=0&&write(handle,"fixture",7)==7);close(handle);
    snprintf(command,sizeof(command),"{\"op\":\"bulk_prepare\",\"args\":{\"source\":\"file\",\"path\":\"%s\"}}",file);dispatch(fd,command,1,"file-old","transferId");assert(json_get_str(answer,"transferId",first,sizeof(first)));
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"ok\":true");recover_fields(fields,sizeof(fields),"retain");control_request(fd,"controller_recover",fields,"leaseToken");save_lease();uint64_t current_epoch=strtoull(epoch,NULL,10);
    dispatch(fd,command,1,"file-current","transferId");assert(json_get_str(answer,"transferId",second,sizeof(second)));char p[512];proof(p,sizeof(p));
    snprintf(fields,sizeof(fields),"%s,\"operationId\":\"release-current\",\"expectedControllerVersion\":\"%s\",\"cleanup\":\"owned-only\"",p,version);control_request(fd,"controller_revoke",fields,"\"cleanupComplete\":true");
    assert(!adh_bulk_release_owned(second,current_epoch));assert(!adh_bulk_release_owned(first,current_epoch));assert(strstr(answer,"\"residuals\":1"));
    recover_fields(fields,sizeof(fields),"cleanup");control_request(fd,"controller_recover",fields,"leaseToken");assert(!adh_bulk_release_owned(first,old_epoch));assert(strstr(answer,"\"residuals\":0"));
    close(fd);unlink(file);puts("PASS production owned release closes only its epoch file FD; observed manage cleanup closes prior retained epoch before granting fresh owner");
}
struct BlockingEffect {int fd;char command[512];};
static void*blocked_effect(void*arg){struct BlockingEffect*j=arg;dispatch(j->fd,j->command,1,"blocked-write","\"state\":\"succeeded\"");return NULL;}
static void controller_blocked_effect(void) {
    int write_fd=control_open();claim(write_fd,60000);int inspect=control_open();unsigned char byte=0x10;struct BlockingEffect job={.fd=write_fd};snprintf(job.command,sizeof(job.command),"{\"op\":\"write\",\"args\":{\"addr\":\"%p\",\"hex\":\"42\"}}",(void*)&byte);
    pthread_mutex_lock(&dispatch_pause_lock);pause_effect_dispatch=1;effect_dispatch_paused=0;pthread_mutex_unlock(&dispatch_pause_lock);pthread_t worker;assert(!pthread_create(&worker,NULL,blocked_effect,&job));
    pthread_mutex_lock(&dispatch_pause_lock);struct timespec until;clock_gettime(CLOCK_REALTIME,&until);until.tv_sec+=5;while(!effect_dispatch_paused)assert(!pthread_cond_timedwait(&dispatch_pause_cond,&dispatch_pause_lock,&until));pthread_mutex_unlock(&dispatch_pause_lock);assert(byte==0x42);
    control_request(inspect,"controller_status",",\"principalId\":\"principal-A\"","\"inflight\":1");char p[512],fields[2048];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"operationId\":\"revoke-during-real-write\",\"expectedControllerVersion\":\"%s\",\"cleanup\":\"owned-only\"",p,version);control_request(inspect,"controller_revoke",fields,"INFLIGHT_UNRESOLVED");assert(byte==0x42);
    pthread_mutex_lock(&dispatch_pause_lock);pause_effect_dispatch=0;pthread_cond_broadcast(&dispatch_pause_cond);pthread_mutex_unlock(&dispatch_pause_lock);pthread_join(worker,NULL);
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"epoch\":\"%s\",\"operationSeq\":\"1\",\"operationId\":\"blocked-write\"",epoch);control_request(inspect,"operation_get",fields,"\"state\":\"succeeded\"");assert(byte==0x42);close(write_fd);close(inspect);
    puts("PASS production actual write precedes blocked ACK; another control connection observes inflight and fences without undo/replay; original result remains queryable");
}

static void controller_refusal_sequence(void) {
    int fd=control_open();claim(fd,60000);unsigned char byte=0x10;char command[512],fields[2048];
    const char*unsupported="{\"op\":\"not_supported\",\"args\":{}}";
    dispatch(fd,unsupported,1,"rejected-unsupported","\"state\":\"failed-before-dispatch\"");assert(strstr(answer,"UNSUPPORTED_OPERATION")&&strstr(answer,"\"mayHaveExecuted\":false"));
    snprintf(command,sizeof(command),"{\"op\":\"write\",\"args\":{\"addr\":\"%p\",\"hex\":\"42\"}}",(void*)&byte);
    dispatch(fd,command,2,"write-after-unsupported","\"state\":\"succeeded\"");assert(byte==0x42);
    byte=0x43;dispatch(fd,unsupported,1,"rejected-unsupported","\"deduplicated\":true");assert(byte==0x43&&strstr(answer,"UNSUPPORTED_OPERATION"));
    dispatch(fd,"{\"op\":\"capture_drain\",\"args\":{}}",3,"rejected-pop","UNSUPPORTED_OPERATION");assert(strstr(answer,"\"mayHaveExecuted\":false"));
    dispatch(fd,"{\"op\":\"frame_echo\",\"args\":{\"tail\":\"must-not-dispatch\"}}",4,"rejected-pure","PURE_READ_REQUIRES_READ_ROUTE");assert(strstr(answer,"\"state\":\"failed-before-dispatch\""));
    dispatch(fd,command,5,"write-after-pure","\"state\":\"succeeded\"");assert(byte==0x42);
    dispatch(fd,command,4,"rejected-pure","OPERATION_CONFLICT");assert(byte==0x42);
    /* The real write changes bytes, then the transport adapter loses its result.
     * Neither the same unknown sequence nor its operation ID may execute again. */
    lose_effect_reply=1;dispatch(fd,command,6,"unknown-write","\"state\":\"unknown\"");assert(byte==0x42);
    byte=0x66;dispatch(fd,command,6,"unknown-write","\"deduplicated\":true");assert(byte==0x66&&strstr(answer,"\"state\":\"unknown\""));
    dispatch(fd,command,7,"unknown-write","OPERATION_CONFLICT");assert(byte==0x66);
    /* A malformed/unreserved request can burn 7 in the broker. Accept the next
     * greater sequence, and permanently refuse the missing hole afterwards. */
    dispatch(fd,command,8,"write-after-hole","\"state\":\"succeeded\"");assert(byte==0x42);
    byte=0x77;dispatch(fd,command,7,"old-hole","RESULT_EXPIRED");assert(byte==0x77&&strstr(answer,"\"doNotReplay\":true"));
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-A\",\"epoch\":\"%s\",\"operationSeq\":\"1\",\"operationId\":\"rejected-unsupported\"",epoch);control_request(fd,"operation_get",fields,"\"state\":\"failed-before-dispatch\"");assert(strstr(answer,"UNSUPPORTED_OPERATION"));
    close(fd);puts("PASS production rejected intent tombstones advance high-water; unsupported/POP/misrouted pure read then real write; rejected dedupe; unknown ID/sequence and burned holes never replay");
}


static void controller_observation_handoff(void) {
    struct timespec real;assert(!__real_clock_gettime(CLOCK_MONOTONIC,&real));
    long long start=(long long)real.tv_sec*1000+real.tv_nsec/1000000;
    __atomic_store_n(&fixture_mono_ms,start,__ATOMIC_RELEASE);
    int a=control_open();claim(a,1000);unsigned char byte=0x11;
    char command[512],hash[65],p[512],delayed[2048],fields[2048];proof(p,sizeof(p));
    snprintf(command,sizeof(command),"{\"op\":\"write\",\"args\":{\"addr\":\"%p\",\"hex\":\"42\"}}",(void*)&byte);
    adh_controller_hash(command,strlen(command),hash);
    snprintf(delayed,sizeof(delayed),"%s,\"operationId\":\"delayed-A\",\"operationSeq\":\"1\",\"intentFingerprint\":\"%s\",\"command\":%s",p,hash,command);
    __atomic_store_n(&fixture_mono_ms,start+2000,__ATOMIC_RELEASE);
    control_request(a,"capture_snapshot","","\"state\":\"expired\"");
    assert(!strstr(answer,"leaseToken")&&!strstr(answer,"operationId")&&!strstr(answer,"methods"));
    int b=control_open();control_request(b,"controller_status",",\"principalId\":\"principal-B\"","\"ok\":true");
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));assert(json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
    snprintf(fields,sizeof(fields),",\"principalId\":\"principal-B\",\"operationId\":\"recover-B\",\"expectedControllerVersion\":\"%s\",\"expectedResourceVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"retain\",\"leaseMs\":60000",version,resource_version);
    control_request(b,"controller_recover",fields,"retainedPreviousEffects");
    control_request(a,"controller_dispatch",delayed,"CONTROLLER_PROOF_INVALID");assert(byte==0x11);
    for(int n=0;n<10;n++)control_request(a,"capture_snapshot","","\"state\":\"held\"");
    assert(!strstr(answer,"leaseToken"));close(a);close(b);
    puts("PASS production fake-clock expiry/B takeover/A read-only reconnect; delayed old write rejected at actual Runtime dispatch; no effect replay or observer lease");
}
static void controller_before_effect_barrier(void) {
    int a=control_open();claim(a,60000);int b=control_open();unsigned char byte=0x11;struct BlockingEffect job={.fd=a};
    snprintf(job.command,sizeof(job.command),"{\"op\":\"write\",\"args\":{\"addr\":\"%p\",\"hex\":\"42\"}}",(void*)&byte);
    pthread_mutex_lock(&dispatch_pause_lock);pause_before_effect=1;before_effect_paused=0;pthread_mutex_unlock(&dispatch_pause_lock);
    pthread_t worker;assert(!pthread_create(&worker,NULL,blocked_effect,&job));
    pthread_mutex_lock(&dispatch_pause_lock);struct timespec until;clock_gettime(CLOCK_REALTIME,&until);until.tv_sec+=5;
    while(!before_effect_paused)assert(!pthread_cond_timedwait(&dispatch_pause_cond,&dispatch_pause_lock,&until));pthread_mutex_unlock(&dispatch_pause_lock);
    assert(byte==0x11);control_request(b,"capture_snapshot","","\"changing\":true");
    control_request(b,"controller_status",",\"principalId\":\"principal-B\"","\"inflight\":1");
    assert(json_get_str(answer,"controllerVersion",version,sizeof(version)));assert(json_get_str(answer,"resourceVersion",resource_version,sizeof(resource_version)));
    char fields[2048];snprintf(fields,sizeof(fields),",\"principalId\":\"principal-B\",\"operationId\":\"blocked-recover-B\",\"expectedControllerVersion\":\"%s\",\"expectedResourceVersion\":\"%s\",\"acknowledge\":true,\"disposition\":\"retain\",\"leaseMs\":60000",version,resource_version);
    control_request(b,"controller_recover",fields,"INFLIGHT_UNRESOLVED");assert(byte==0x11);
    pthread_mutex_lock(&dispatch_pause_lock);pause_before_effect=0;pthread_cond_broadcast(&dispatch_pause_cond);pthread_mutex_unlock(&dispatch_pause_lock);pthread_join(worker,NULL);
    assert(byte==0x42);close(a);close(b);puts("PASS production pre-effect barrier exposes changing snapshot and refuses conflicting takeover until original effect receipt settles");
}
#ifndef ADH_CONTROLLER_NATIVE_NO_MAIN
int main(int argc,char**argv) {
    assert(argc==2);signal(SIGPIPE,SIG_IGN);assert(getuid()==0);
    assert(adh_runtime_local_start()==0);assert(!adh_runtime_local_socket_name(listener_name,sizeof(listener_name)));
    if(!strcmp(argv[1],"controller-observation"))controller_observation_handoff();
    else if(!strcmp(argv[1],"controller-before-effect"))controller_before_effect_barrier();
    else if(!strcmp(argv[1],"controller-core"))controller_core();
    else if(!strcmp(argv[1],"controller-expiry"))controller_expiry();
    else if(!strcmp(argv[1],"controller-capacity"))controller_capacity();
    else if(!strcmp(argv[1],"controller-unknown"))controller_unknown();
    else if(!strcmp(argv[1],"controller-peer-death"))controller_peer_death();
    else if(!strcmp(argv[1],"controller-peer-liveness"))controller_peer_liveness();
    else if(!strcmp(argv[1],"controller-resource-cas"))controller_resource_cas();
    else if(!strcmp(argv[1],"controller-cleanup-exact"))controller_cleanup_exact();
    else if(!strcmp(argv[1],"controller-blocked-effect"))controller_blocked_effect();
    
    else if(!strcmp(argv[1],"controller-refusal-sequence"))controller_refusal_sequence();
    else assert(0);
    return 0;
}
#endif
