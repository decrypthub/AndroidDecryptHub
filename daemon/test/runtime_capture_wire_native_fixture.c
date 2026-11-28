/* Complete real UDS parser -> controller -> dispatcher -> native/Java capture
 * handlers. All command fingerprints cover the original Android JSON bytes. */
#define ADH_CONTROLLER_NATIVE_NO_MAIN 1
#include "runtime_controller_native_fixture.c"
#include "capture/capture_methods.h"
#include "hook/capture_slots.h"
extern void adh_fixture_java_catalog(void);
void adh_capture_got_state(void*w,struct AdhCaptureSlotState*out){(void)w;memset(out,0,sizeof(*out));}
static void read_owned(int fd,const char*op){char p[512],fields[2048];proof(p,sizeof(p));snprintf(fields,sizeof(fields),"%s,\"command\":{\"op\":\"%s\",\"args\":{\"action\":\"status\"}}",p,op);control_request(fd,"controller_dispatch",fields,"\"ok\":true");}
static void escaped_catalog(const char*catalog,char*out,size_t cap){size_t n=0;for(const char*p=catalog;*p;p++){assert(n+3<cap);if(*p=='/')out[n++]='\\';out[n++]=*p;}out[n]=0;}
static void wire_m2(const char*op){
    int fd=control_open();claim(fd,60000);dispatch(fd,"{\"op\":\"capture_stop\",\"args\":{}}",1,"wire-stop","\"ok\":true");
    read_owned(fd,op);char catalog[128],revision[24],encoded[256],command[1024];assert(json_get_str(answer,"catalog",catalog,sizeof(catalog))&&json_get_str(answer,"revision",revision,sizeof(revision)));escaped_catalog(catalog,encoded,sizeof(encoded));
    const char*bits=!strcmp(op,"capture_methods")?"00000000000000":"00";
    snprintf(command,sizeof(command),"{\"op\":\"%s\",\"args\":{\"action\":\"set\",\"catalog\":\"%s\",\"revision\":\"%s\",\"selection\":\"%s\"}}",op,encoded,revision,bits);
    dispatch(fd,command,2,"android-solidus","\"state\":\"succeeded\"");assert(!strstr(answer,"INVALID_REQUEST"));char after[24];assert(json_get_str(answer,"revision",after,sizeof(after))&&strtoull(after,NULL,10)==strtoull(revision,NULL,10)+1);
    dispatch(fd,command,2,"android-solidus","\"deduplicated\":true");assert(strstr(answer,after));
    char equivalent[1024];size_t e=0;for(size_t i=0;command[i];i++){if(command[i]=='\\'&&command[i+1]=='/')i++;equivalent[e++]=command[i];}equivalent[e]=0;dispatch(fd,equivalent,2,"android-solidus","OPERATION_CONFLICT");
    read_owned(fd,op);assert(strstr(answer,catalog)&&strstr(answer,"\"requested\":false"));
    control_request(fd,"controller_status",",\"principalId\":\"principal-A\"","\"highWater\":\"2\"");
    char p[512],fields[2048],zero[65];proof(p,sizeof(p));memset(zero,'0',64);zero[64]=0;
    snprintf(fields,sizeof(fields),"%s,\"operationId\":\"wrong-hash\",\"operationSeq\":\"3\",\"intentFingerprint\":\"%s\",\"command\":%s",p,zero,command);control_request(fd,"controller_dispatch",fields,"INVALID_OPERATION_INTENT");
    snprintf(command,sizeof(command),"{\"op\":\"%s\",\"args\":{\"action\":\"set\",\"catalog\":\"%s\",\"revision\":\"%s\",\"selection\":\"%s\"}}",op,catalog,after,bits);dispatch(fd,command,4,"literal-solidus","\"state\":\"succeeded\"");
    read_owned(fd,op);char stable[24];assert(json_get_str(answer,"revision",stable,sizeof(stable))&&!strcmp(stable,after));
    /* JSON unicode/quote/control/backslash encodings remain deliberately outside
     * this flat literal-label protocol. Nested values and duplicate keys remain
     * rejected by the original strict parser, not silently repaired. */
    char field[64];const char*bad[]={"{\"catalog\":\"native-capture\\u002f3\"}","{\"catalog\":\"native-capture\\\\/3\"}","{\"catalog\":\"native-capture\\n3\"}","{\"catalog\":{\"catalog\":\"native-capture/3\"}}","{\"catalog\":\"native-capture/3\",\"catalog\":\"native-capture/3\"}"};
    for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++)assert(!adh_capture_string_field(bad[i],"catalog",field,sizeof(field)));
    const char*slash=strchr(catalog,'/');assert(slash);char unicode_catalog[256];snprintf(unicode_catalog,sizeof(unicode_catalog),"%.*s\\u002f%s",(int)(slash-catalog),catalog,slash+1);
    snprintf(command,sizeof(command),"{\"op\":\"%s\",\"args\":{\"action\":\"set\",\"catalog\":\"%s\",\"revision\":\"%s\",\"selection\":\"%s\"}}",op,unicode_catalog,after,bits);dispatch(fd,command,5,"reject-unicode-solidus","INVALID_REQUEST");
    snprintf(command,sizeof(command),"{\"op\":\"%s\",\"args\":{\"action\":\"set\",\"catalog\":\"%s\",\"revision\":\"%s\",\"selection\":\"%s\",\"extra\":{\"action\":\"status\"}}}",op,catalog,after,bits);dispatch(fd,command,6,"reject-nested-selector","INVALID_REQUEST");
    read_owned(fd,op);assert(json_get_str(answer,"revision",stable,sizeof(stable))&&!strcmp(stable,after));
    snprintf(command,sizeof(command),"{\"op\":\"%s\",\"args\":{\"action\":\"set\",\"catalog\":\"%s\",\"catalog\":\"%s\",\"revision\":\"%s\",\"selection\":\"%s\"}}",op,catalog,catalog,after,bits);snprintf(fields,sizeof(fields),"%s,\"command\":%s",p,command);control_request(fd,"controller_dispatch",fields,"INVALID_REQUEST");close(fd);fd=control_open();
    read_owned(fd,op);assert(json_get_str(answer,"revision",stable,sizeof(stable))&&!strcmp(stable,after));
    struct{char value[4],guard[16];}bounded;memset(&bounded,'G',sizeof(bounded));assert(adh_capture_string_field("{\"catalog\":\"a\\/b\"}","catalog",bounded.value,sizeof(bounded.value))&&!strcmp(bounded.value,"a/b"));assert(!adh_capture_string_field("{\"catalog\":\"a\\/bc\"}","catalog",bounded.value,sizeof(bounded.value)));for(size_t i=0;i<sizeof(bounded.guard);i++)assert(bounded.guard[i]=='G');
    close(fd);printf("PASS production %s M2 Android escaped-solidus+literal selection, original-byte fingerprint, duplicate dedupe, pure status/no-ledger, wronghash/nested/duplicate/control rejection\n",op);
}
static void wire_legacy(void){
    int sockets[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,sockets));pthread_t thread;assert(!pthread_create(&thread,NULL,run_commands,&sockets[1]));
    exchange(sockets[0],"{\"t\":\"cmd\",\"id\":\"legacy-native\",\"op\":\"capture_methods\",\"action\":\"set\",\"catalog\":\"native-capture\\/3\",\"revision\":\"2\",\"selection\":\"00000000000000\"}","\"ok\":true");
    // Obtain the real Java catalog/revision through the same legacy dispatcher.
    exchange(sockets[0],"{\"t\":\"cmd\",\"id\":\"legacy-java-status\",\"op\":\"java_capture\",\"action\":\"status\"}","\"ok\":true");
    char status[8192]; /* exchange owns a local result; request an explicit second read. */
    const char*read="{\"t\":\"cmd\",\"id\":\"legacy-java-read\",\"op\":\"java_capture\",\"action\":\"status\"}";request_frame(sockets[0],FRAME_JSON,read,strlen(read));receive_json(sockets[0],status,sizeof(status));
    char catalog[128],revision[24],encoded[256],request[1024];assert(json_get_str(status,"catalog",catalog,sizeof(catalog))&&json_get_str(status,"revision",revision,sizeof(revision)));escaped_catalog(catalog,encoded,sizeof(encoded));snprintf(request,sizeof(request),"{\"t\":\"cmd\",\"id\":\"legacy-java-set\",\"op\":\"java_capture\",\"action\":\"set\",\"catalog\":\"%s\",\"revision\":\"%s\",\"selection\":\"00\"}",encoded,revision);exchange(sockets[0],request,"\"ok\":true");close(sockets[0]);pthread_join(thread,NULL);
    puts("PASS production explicit legacy command_loop native+Java selection uses the same solidus-compatible strict handlers");
}
int main(int argc,char**argv){assert(argc==2);signal(SIGPIPE,SIG_IGN);adh_fixture_java_catalog();adh_capture_set_families(0,0,0,0,0,0,0);assert(!adh_runtime_local_start());assert(!adh_runtime_local_socket_name(listener_name,sizeof(listener_name)));
    if(!strcmp(argv[1],"capture-wire-native"))wire_m2("capture_methods");else if(!strcmp(argv[1],"capture-wire-java"))wire_m2("java_capture");else if(!strcmp(argv[1],"capture-wire-legacy"))wire_legacy();else assert(0);return 0;
}
