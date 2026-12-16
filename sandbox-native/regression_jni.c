#include <jni.h>
#include <stdio.h>
#include <string.h>
#include "regression_targets.h"

JNIEXPORT jlong JNICALL Java_com_adh_sandbox_Detection_stackArgsProbe(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jlong)adh_stack_args_site_probe();
}
JNIEXPORT jlong JNICALL Java_com_adh_sandbox_Detection_stackArgsVtableProbe(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jlong)adh_stack_args_vtable_probe();
}
JNIEXPORT jlong JNICALL Java_com_adh_sandbox_Detection_stackArgsOutValue(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jlong)adh_stack_args_out_value();
}
JNIEXPORT jlong JNICALL Java_com_adh_sandbox_Detection_stackArgsOutAddr(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jlong)adh_stack_args_out_addr();
}
JNIEXPORT jlong JNICALL Java_com_adh_sandbox_Detection_stackArgsVtableAddr(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jlong)adh_stack_args_vtable_addr();
}
JNIEXPORT jlong JNICALL Java_com_adh_sandbox_Detection_allFfBufferAddr(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jlong)adh_all_ff_64k_addr();
}
JNIEXPORT jint JNICALL Java_com_adh_sandbox_Detection_allFfBufferChecksum(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return (jint)adh_all_ff_64k_checksum();
}
JNIEXPORT jdouble JNICALL Java_com_adh_sandbox_Detection_noargDoubleReturn(JNIEnv *env,jclass cls) {
    (void)env; (void)cls; return adh_noarg_double_return();
}
JNIEXPORT jstring JNICALL Java_com_adh_sandbox_Detection_efaultWriteProbe(JNIEnv *env,jclass cls) {
    (void)cls;
    struct adh_efault_result r;
    int bits=adh_efault_write_probe(&r);
    char json[256];
    snprintf(json,sizeof(json),"{\"ok\":%s,\"bits\":%d,\"writeResult\":%ld,\"writeErrno\":%d,"
             "\"accessResult\":%d,\"accessErrno\":%d,\"setupErrno\":%d}",
             bits==3?"true":"false",bits,r.write_result,r.write_errno,r.access_result,r.access_errno,r.setup_errno);
    return (*env)->NewStringUTF(env,json);
}

JNIEXPORT jint JNICALL Java_com_adh_sandbox_Detection_jniNarrowAFormProbe(JNIEnv *env,jclass cls) {
    (void)cls;
    jclass target=(*env)->FindClass(env,"com/adh/sandbox/RegressionTargets");
    if (!target) return -1;
    jmethodID ctor=(*env)->GetMethodID(env,target,"<init>","()V");
    if (!ctor) return -2;
    jobject instance=(*env)->NewObject(env,target,ctor);
    if (!instance) return -3;
    jmethodID sm=(*env)->GetStaticMethodID(env,target,"narrowStatic","(ZBSC)I");
    if (!sm) return -4;
    jmethodID im=(*env)->GetMethodID(env,target,"narrowInstance","(ZBSC)I");
    if (!im) return -5;
    jvalue args[4];
    memset(args,0xa5,sizeof(args));
    args[0].i=0x7f7f7f00; args[0].z=JNI_FALSE;
    args[1].i=0x5a5a00ff; args[1].b=-1;
    args[2].i=0x6b6bfffe; args[2].s=-2;
    args[3].i=0x7c7c1234; args[3].c=0x1234;
    jint a=(*env)->CallStaticIntMethodA(env,target,sm,args);
    if ((*env)->ExceptionCheck(env)) return -6;
    jint b=(*env)->CallIntMethodA(env,instance,im,args);
    if ((*env)->ExceptionCheck(env)) return -7;
    (*env)->DeleteLocalRef(env,instance);
    (*env)->DeleteLocalRef(env,target);
    return a==4540 && b==4540 ? a+b : -8;
}

JNIEXPORT jint JNICALL Java_com_adh_sandbox_Detection_jniNestedCriticalProbe(JNIEnv *env,jclass cls) {
    (void)cls;
    jbyteArray a=(*env)->NewByteArray(env,4);
    if (!a) return -1;
    jbyteArray b=(*env)->NewByteArray(env,4);
    if (!b) return -2;
    jboolean a_is_copy=JNI_FALSE;
    jbyte *pa=(*env)->GetPrimitiveArrayCritical(env,a,&a_is_copy);
    if (!pa) return -3;
    // Nested critical acquisition/release is permitted; no other JNI, I/O or blocking here.
    jbyte *pb=(*env)->GetPrimitiveArrayCritical(env,b,NULL);
    if (!pb) { (*env)->ReleasePrimitiveArrayCritical(env,a,pa,0); return -4; }
    for (int i=0;i<4;++i) { pa[i]=(jbyte)(0x11*(i+1)); pb[i]=(jbyte)(0x55+0x11*i); }
    // Commit only a copied buffer. Direct pins stay live until the single final release.
    // ART retains its critical depth on JNI_COMMIT even when isCopy is false; re-acquiring
    // a direct pin here leaves an unmatched critical section when the thread exits.
    if (a_is_copy) (*env)->ReleasePrimitiveArrayCritical(env,a,pa,JNI_COMMIT);
    pa[3]=0x44;
    (*env)->ReleasePrimitiveArrayCritical(env,b,pb,0);
    (*env)->ReleasePrimitiveArrayCritical(env,a,pa,0);
    jbyte ar[4],br[4];
    (*env)->GetByteArrayRegion(env,a,0,4,ar);
    if ((*env)->ExceptionCheck(env)) return -5;
    (*env)->GetByteArrayRegion(env,b,0,4,br);
    if ((*env)->ExceptionCheck(env)) return -6;
    const jbyte ae[4]={0x11,0x22,0x33,0x44},be[4]={0x55,0x66,0x77,(jbyte)0x88};
    int ok=memcmp(ar,ae,4)==0 && memcmp(br,be,4)==0;
    (*env)->DeleteLocalRef(env,a); (*env)->DeleteLocalRef(env,b);
    return ok ? 0x11223344 : -7;
}
