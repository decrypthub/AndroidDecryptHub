#define main prior_runtime_fixture_main
#include "runtime_local_native_fixture.c"
#undef main
#include "bootstrap/process_identity.h"
#include "trace/paged_store.h"
static char bulk_name[108];
static char owner_proof[512],owner_epoch[21],wire_response[98305];
static void round_trip(int fd,const char*op,const char*fields,const char*expected) {
    char request[8192];snprintf(request,sizeof(request),"{\"t\":\"cmd\",\"id\":\"source-fixture\",\"op\":\"%s\",\"target\":%s%s}",op,target,fields);
    request_frame(fd,FRAME_JSON,request,strlen(request));receive_json(fd,wire_response,sizeof(wire_response));
    if(!strstr(wire_response,expected))fprintf(stderr,"reply=%s expected=%s\n",wire_response,expected);assert(strstr(wire_response,expected));
}
static int source_claim(void) {
    int fd=session();round_trip(fd,"controller_status",",\"principalId\":\"source-owner\"","\"ok\":true");char version[21],fields[512];assert(json_get_str(wire_response,"controllerVersion",version,sizeof(version)));
    snprintf(fields,sizeof(fields),",\"principalId\":\"source-owner\",\"operationId\":\"claim-source\",\"expectedControllerVersion\":\"%s\"",version);round_trip(fd,"controller_acquire",fields,"leaseToken");
    char cid[65],token[65];assert(json_get_str(wire_response,"controllerId",cid,sizeof(cid))&&json_get_str(wire_response,"leaseToken",token,sizeof(token))&&json_get_str(wire_response,"epoch",owner_epoch,sizeof(owner_epoch)));
    snprintf(owner_proof,sizeof(owner_proof),",\"principalId\":\"source-owner\",\"controllerId\":\"%s\",\"epoch\":\"%s\",\"leaseToken\":\"%s\"",cid,owner_epoch,token);return fd;
}
static void source_effect(int fd,const char*command,unsigned seq,const char*expected) {
    char fields[4096],hash[65];adh_controller_hash(command,strlen(command),hash);
    snprintf(fields,sizeof(fields),"%s,\"operationId\":\"source-%u\",\"operationSeq\":\"%u\",\"intentFingerprint\":\"%s\",\"command\":%s",owner_proof,seq,seq,hash,command);round_trip(fd,"controller_dispatch",fields,expected);
}
static int bulk_open(void) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0);assert(fd>=0);struct timeval timeout={.tv_sec=3};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    struct sockaddr_un address={.sun_family=AF_UNIX};memcpy(address.sun_path+1,bulk_name,strlen(bulk_name));
    assert(!connect(fd,(struct sockaddr*)&address,offsetof(struct sockaddr_un,sun_path)+1+strlen(bulk_name)));
    char hello[4096];receive_json(fd,hello,sizeof(hello));assert(strstr(hello,"\"protocol\":\"adh.bulk/1\""));assert(strstr(hello,"\"maxChunkBytes\":65536"));return fd;
}
static void bulk_setup(void) {
    assert(adh_runtime_local_start()==0&&!adh_runtime_local_socket_name(listener_name,sizeof(listener_name)));
    int c=session();close(c);char ticks[24];assert(adh_self_starttime_ticks(ticks,sizeof(ticks)));
    snprintf(bulk_name,sizeof(bulk_name),"adh.bulk.%d.%s",getpid(),ticks);
}
static void bulk_events(void) {
    for(int i=0;i<200;i++){char value[64];snprintf(value,sizeof(value),"event-%d",i);adh_capture_push_text("BULK",value);}
    int a=bulk_open(),b=bulk_open();char *first=events_response(a,"0",8),*second=events_response(b,"0",8);
    assert(!strcmp(first,second));seq_equal(first,"headSeq","200");seq_equal(first,"oldestSeq","73");seq_equal(first,"nextSeq","80");assert(strstr(first,"\"capacity\":128")&&strstr(first,"\"streamId\":"));persist_json(first);
    char *old=legacy_drain();assert(json_get_num(old,"count")==128);free(old);free(second);second=events_response(b,"0",8);assert(!strcmp(first,second));free(second);
    int c=session();second=events_response(c,"0",8);seq_equal(second,"oldestSeq","185");persist_json(second);free(second);close(c);
    close(a);a=bulk_open();second=events_response(a,"0",8);assert(!strcmp(first,second));free(first);free(second);close(a);close(b);
    puts("PASS production 128-slot bulk journal/two independent cursors/legacy POP isolation/M1 last16 projection/reconnect exact same page");
}
static void bulk_memory(void) {
    unsigned char *bytes=malloc(65536);assert(bytes);memset(bytes,'A',65536);int fd=bulk_open();
    char request[4096];snprintf(request,sizeof(request),"{\"t\":\"cmd\",\"id\":\"bulk-memory\",\"op\":\"bulk_read\",\"target\":%s,\"source\":\"memory\",\"addr\":\"%p\",\"size\":65536}",target,(void*)bytes);
    adh_commands_lock();request_frame(fd,FRAME_JSON,request,strlen(request));char *result=malloc(98305);assert(result);receive_json(fd,result,98305);adh_commands_unlock();
    assert(strstr(result,"\"complete\":true")&&strstr(result,"\"consistency\":\"live-nonatomic\""));assert(json_get_num(result,"read")==65536);assert(strlen(result)<98304);persist_json(result);
    char *b64=malloc(90000);assert(b64&&json_get_str(result,"b64",b64,90000));assert(strlen(b64)==87384&&!strncmp(b64,"QUFBQUFB",8));free(b64);free(result);
    snprintf(request,sizeof(request),"{\"t\":\"cmd\",\"id\":\"bulk-memory\",\"op\":\"bulk_read\",\"target\":%s,\"source\":\"memory\",\"addr\":\"%p\",\"size\":65537}",target,(void*)bytes);exchange(fd,request,"INVALID_MEMORY_RANGE");
    free(bytes);close(fd);puts("PASS production independent 64KiB checked-memory bulk/non-atomic consistency/base64/frame budget/control-lock isolation/over-budget refusal");
}
static void bulk_budget(void) {
    char text[16385];memset(text,'B',16384);text[16384]=0;for(int i=0;i<10;i++)adh_capture_push_text("TLS",text);
    int fd=bulk_open();char *r=events_response(fd,"0",8);assert(strlen(r)<=65536);seq_equal(r,"nextSeq","1");assert(strstr(r,"\"more\":true"));persist_json(r);free(r);r=events_response(fd,"1",8);seq_equal(r,"nextSeq","2");persist_json(r);free(r);close(fd);
    puts("PASS production bulk pages adapt to retained 16KiB records and never exceed 64KiB JSON budget");
}
static void bulk_isolation(void) {
    int controls[4],bulk[4];for(int i=0;i<4;i++)controls[i]=session();for(int i=0;i<4;i++)bulk[i]=bulk_open();
    int rejected=connect_local();closed(rejected);
    adh_capture_push_text("ISOLATED","event");char *r=events_response(bulk[0],"0",8);assert(strstr(r,"ISOLATED"));free(r);
    for(int i=0;i<4;i++)local_exchange(controls[i],"ping","","\"ok\":true");
    for(int i=0;i<4;i++){close(controls[i]);close(bulk[i]);}
    puts("PASS production four control and four bulk slots are independent and remain mutually usable at capacity");
}
static void bulk_file(void) {
    const char*tmp=getenv("TMPDIR");assert(tmp);char path[1024];snprintf(path,sizeof(path),"%s/source-file",tmp);
    int file=open(path,O_CREAT|O_TRUNC|O_RDWR,0600);assert(file>=0);char bytes[65536];memset(bytes,'F',sizeof(bytes));assert(write(file,bytes,sizeof(bytes))==sizeof(bytes)&&write(file,bytes,sizeof(bytes))==sizeof(bytes));
    int c=source_claim(),data=bulk_open();char command[2048],ticket[65],fields[2048];snprintf(command,sizeof(command),"{\"op\":\"bulk_prepare\",\"args\":{\"source\":\"file\",\"path\":\"%s\"}}",path);source_effect(c,command,1,"fixed-inode-live-version-checked");assert(json_get_str(wire_response,"transferId",ticket,sizeof(ticket)));
    snprintf(fields,sizeof(fields),"%s,\"source\":\"file\",\"transferId\":\"%s\",\"offset\":\"0\",\"size\":65536",owner_proof,ticket);round_trip(data,"bulk_read",fields,"\"read\":65536");assert(strstr(wire_response,"\"nextOffset\":\"65536\"")&&strstr(wire_response,"\"eof\":false"));persist_json(wire_response);
    char *first=strdup(wire_response);assert(first);round_trip(data,"bulk_read",fields,"\"complete\":true");assert(!strcmp(first,wire_response));free(first);
    assert(pwrite(file,"X",1,0)==1);round_trip(data,"bulk_read",fields,"SOURCE_CHANGED");
    snprintf(command,sizeof(command),"{\"op\":\"bulk_release\",\"args\":{\"transferId\":\"%s\"}}",ticket);source_effect(c,command,2,"\"released\":true");round_trip(data,"bulk_read",fields,"TRANSFER_NOT_OWNED");
    char fifo[1024];snprintf(fifo,sizeof(fifo),"%s/source-fifo",tmp);assert(!mkfifo(fifo,0600));snprintf(command,sizeof(command),"{\"op\":\"bulk_prepare\",\"args\":{\"source\":\"file\",\"path\":\"%s\"}}",fifo);source_effect(c,command,3,"LOCAL_FS_UNSUPPORTED_TYPE");unlink(fifo);
    source_effect(c,"{\"op\":\"bulk_prepare\",\"args\":{\"source\":\"file\",\"path\":\"/proc/self/stat\"}}",4,"LOCAL_FS_UNSUPPORTED_FILESYSTEM");close(file);unlink(path);close(c);close(data);
    puts("PASS production fixed-FD/inode file transfer/version-change refusal/repeatable chunks/owned release/FIFO-proc rejection");
}
static void bulk_trace(void) {
    int c=source_claim(),data=bulk_open();uint64_t e=strtoull(owner_epoch,NULL,10),previous=adh_controller_context_enter(e);char error[512];assert(!adh_trace_paged_begin(3,error,sizeof(error)));
    char fields[2048];snprintf(fields,sizeof(fields),"%s,\"source\":\"trace\",\"traceId\":\"%llu\",\"offset\":\"0\",\"limit\":2",owner_proof,adh_trace_paged_id);round_trip(data,"bulk_read",fields,"TRACE_BUSY");
    for(int i=0;i<3;i++){adh_trace_paged_records[i].addr=0x1000+(unsigned)i*4;snprintf(adh_trace_paged_records[i].text,sizeof(adh_trace_paged_records[i].text),"instruction-%d \"quoted\"",i);}adh_trace_paged_count=3;adh_trace_paged_end(1);adh_controller_context_leave(previous);
    round_trip(data,"bulk_read",fields,"\"nextOffset\":2");persist_json(wire_response);char*first=strdup(wire_response);round_trip(data,"bulk_read",fields,"\"total\":3");assert(!strcmp(first,wire_response));free(first);
    char command[256];snprintf(command,sizeof(command),"{\"op\":\"qbdi_read\",\"args\":{\"traceId\":%llu,\"release\":\"true\"}}",adh_trace_paged_id);source_effect(c,command,1,"\"released\":true");round_trip(data,"bulk_read",fields,"trace expired");close(c);close(data);
    puts("PASS production shared paged trace store/busy during recording/repeatable nonPOP bulk/JSON escaping/exact owned effect release");
}
static void bulk_default(void) {
    for(int i=0;i<1000;i++){adh_capture_push_text("DEFAULT","journal-only");java_event();}
    char *legacy=legacy_drain();assert(strstr(legacy,"LEGACY_TCP_DISABLED")&&strstr(legacy,"\"legacyBacklog\":0"));free(legacy);
    int fd=bulk_open();char *page=events_response(fd,"0",8);assert(strstr(page,"\"headSeq\":\"2000\"")&&strstr(page,"\"capacity\":128"));persist_json(page);free(page);close(fd);
    puts("PASS production default retained-journal-only source; no legacy POP copies/backlog/drop and independent bulk remains live");
}
int main(int argc,char**argv) {
    assert(argc==2);signal(SIGPIPE,SIG_IGN);bulk_setup();
    if(!strcmp(argv[1],"bulk-events"))bulk_events();else if(!strcmp(argv[1],"bulk-memory"))bulk_memory();
    else if(!strcmp(argv[1],"bulk-budget"))bulk_budget();else if(!strcmp(argv[1],"bulk-isolation"))bulk_isolation();
    else if(!strcmp(argv[1],"bulk-file"))bulk_file();else if(!strcmp(argv[1],"bulk-trace"))bulk_trace();
    else if(!strcmp(argv[1],"bulk-default"))bulk_default();else assert(0);return 0;
}
