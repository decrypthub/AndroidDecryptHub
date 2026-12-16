#include <jni.h>

// Observation sink only; originals execute via the actual shipping Java bridge.
static void record(JNIEnv *env,jbyteArray key,jbyteArray input,jlong total,jint flags) {
    jclass cls=(*env)->FindClass(env,"RegressionHostProbe");
    if (!cls) return;
    jmethodID method=(*env)->GetStaticMethodID(env,cls,"record","([B[BJI)V");
    if (method) (*env)->CallStaticVoidMethod(env,cls,method,key,input,total,flags);
    (*env)->DeleteLocalRef(env,cls);
}
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeReport(JNIEnv *e,jclass c,jint id,jstring target,jstring arg,jstring ret,jstring error,jstring stack) {}
JNIEXPORT jboolean JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeControllerActive(JNIEnv *e,jclass c,jlong epoch) { return JNI_TRUE; }
JNIEXPORT jlong JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeJcaGeneration(JNIEnv *e,jclass c,jint family) { return 1; }
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeCrypto(JNIEnv *e,jclass c,jint id,jstring target,jstring algo,jstring op,jbyteArray key,jbyteArray iv,jbyteArray input,jbyteArray output) {
    record(e,key,input,input?(*e)->GetArrayLength(e,input):0,0);
}
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeJca(JNIEnv *e,jclass c,jint id,jstring target,jstring algo,jstring op,jbyteArray key,jbyteArray iv,jbyteArray input,jbyteArray output,jbyteArray aad,jlong object,jlong flow,jlong total,jlong outputTotal,jlong aadTotal,jint updates,jint aadUpdates,jint flags,jint keyTotal,jint ivTotal,jint family) {
    record(e,key,input,total,flags);
}
