#define main prior_runtime_fixture_main
#include "runtime_local_native_fixture.c"
#undef main
/* JVM is the fixture boundary; the six-argument native reporter registration,
 * record producer, queues, bounds and serializer are shipping capture.c. */
static void (*legacy_reporter)(JNIEnv*,jclass,jstring,jstring,jbyteArray,jbyteArray,jbyteArray,jbyteArray);
jclass adh_jni_load_app_class(JNIEnv*env,const char*name){(void)env;assert(!strcmp(name,"FixtureReporter"));return(jclass)(uintptr_t)1;}
int adh_jni_exception_check(JNIEnv*env){(void)env;return 0;}
static jint rich_register(JNIEnv*env,jclass cls,const JNINativeMethod*m,jint count) {
    (void)env;assert(cls&&count==1&&!strcmp(m[0].name,"nReport"));
    assert(!strcmp(m[0].signature,"(Ljava/lang/String;Ljava/lang/String;[B[B[B[B)V"));
    legacy_reporter=(void(*)(JNIEnv*,jclass,jstring,jstring,jbyteArray,jbyteArray,jbyteArray,jbyteArray))m[0].fnPtr;return 0;
}
static const struct JNINativeInterface rich_table={.GetArrayLength=java_len,.GetByteArrayRegion=java_region,.GetStringUTFChars=java_chars,.ReleaseStringUTFChars=java_release,.RegisterNatives=rich_register};
int main(int argc,char**argv) {
    assert(argc==2);signal(SIGPIPE,SIG_IGN);JNIEnv env=&rich_table;
    struct JavaBytes input={2048,{0}},output={3072,{0}},empty={0,{0}},key={100,{0}},iv={70,{0}};
    memset(input.bytes,0x61,sizeof(input.bytes));memset(output.bytes,0x62,sizeof(output.bytes));
    const char*origin="java.security.MessageDigest.digest([B)";
    if(!strcmp(argv[1],"digest")){struct AdhJcaEvidence evidence={.object_id=19,.flow_id=23,.total=4096,.output_total=3072,.aad_total=2048,.updates=2,.aad_updates=1,.flags=2047,.key_total=100,.iv_total=70,.family=3,.key_present=1,.iv_present=1};adh_capture_java_chain(&env,(jstring)"AES/GCM/NoPadding",(jstring)"encrypt",(jbyteArray)&key,(jbyteArray)&iv,(jbyteArray)&input,(jbyteArray)&output,(jbyteArray)&input,origin,4,0,&evidence);}
    else if(!strcmp(argv[1],"legacy")){assert(adh_capture_register_reporter(&env,"FixtureReporter"));assert(legacy_reporter);legacy_reporter(&env,0,(jstring)"SHA-256",(jstring)"digest",0,0,(jbyteArray)&input,(jbyteArray)&output);}
    else if(!strcmp(argv[1],"null"))adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,0,(jbyteArray)&output,origin,4,0);
    else if(!strcmp(argv[1],"empty"))adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,(jbyteArray)&empty,(jbyteArray)&output,origin,4,0);
    else if(!strcmp(argv[1],"bounds")){char long_origin[800];memset(long_origin,'"',799);long_origin[799]=0;adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",(jbyteArray)&key,(jbyteArray)&iv,(jbyteArray)&input,(jbyteArray)&output,long_origin,4,0);}
    else if(!strcmp(argv[1],"drop")) {
        java_event();pthread_mutex_t*queue=__atomic_load_n(&first_trylock,__ATOMIC_RELAXED);assert(queue);
        assert(!pthread_mutex_lock(queue));adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,0,0,origin,4,0);assert(!pthread_mutex_unlock(queue));
        for(int i=0;i<1025;i++)adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,0,0,origin,4,0);
        char*body=NULL;size_t n=0;adh_frame_capture_begin(-7,786432);adh_cmd_events_read(-7,"origin","0",8);assert(!adh_frame_capture_end(&body,&n));assert(body&&strstr(body,"overwritten")&&strstr(body,"busy"));free(body);
        puts("PASS production rich retained journal busy/overwrite are explicit; ASAN checks shipping allocations");return 0;
    } else adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",(jbyteArray)&key,(jbyteArray)&iv,(jbyteArray)&input,(jbyteArray)&output,origin,4,0);
    char*r=NULL;size_t n=0;adh_frame_capture_begin(-7,786432);adh_cmd_events_read(-7,"origin","0",8);assert(!adh_frame_capture_end(&r,&n));assert(r&&strstr(r,!strcmp(argv[1],"digest")?"java-rich/4":"java-rich/2"));persist_json(r);free(r);
    puts("PASS production rich origin/legacy/null/empty/bounds record through complete shipping producer and serializer TU");return 0;
}
