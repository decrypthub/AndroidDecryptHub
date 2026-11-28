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
    if(!strcmp(argv[1],"legacy")){assert(adh_capture_register_reporter(&env,"FixtureReporter"));assert(legacy_reporter);legacy_reporter(&env,0,(jstring)"SHA-256",(jstring)"digest",0,0,(jbyteArray)&input,(jbyteArray)&output);}
    else if(!strcmp(argv[1],"null"))adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,0,(jbyteArray)&output,origin,4,0);
    else if(!strcmp(argv[1],"empty"))adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,(jbyteArray)&empty,(jbyteArray)&output,origin,4,0);
    else if(!strcmp(argv[1],"bounds")){char long_origin[800];memset(long_origin,'"',799);long_origin[799]=0;adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",(jbyteArray)&key,(jbyteArray)&iv,(jbyteArray)&input,(jbyteArray)&output,long_origin,4,0);}
    else if(!strcmp(argv[1],"drop")) {
        java_event();char*r=legacy_drain();free(r);pthread_mutex_t*queue=__atomic_load_n(&second_trylock,__ATOMIC_RELAXED);assert(queue);
        assert(!pthread_mutex_lock(queue));adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,0,0,origin,4,0);assert(!pthread_mutex_unlock(queue));
        r=legacy_drain();assert(json_get_num(r,"jcount")==0&&json_get_num(r,"jdropped")==1);free(r);
        for(int i=0;i<1025;i++)adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",0,0,0,0,origin,4,0);
        r=legacy_drain();assert(json_get_num(r,"jcount")==1024&&json_get_num(r,"jdropped")==2);free(r);
        puts("PASS production rich queue busy/full drops are explicit; ASAN checks full serializer allocations");return 0;
    } else adh_capture_java_origin(&env,(jstring)"SHA-256",(jstring)"digest",(jbyteArray)&key,(jbyteArray)&iv,(jbyteArray)&input,(jbyteArray)&output,origin,4,0);
    char *r=legacy_drain();assert(json_get_num(r,"jcount")==1);persist_json(r);free(r);
    puts("PASS production rich origin/legacy/null/empty/bounds record through complete shipping producer and serializer TU");return 0;
}
