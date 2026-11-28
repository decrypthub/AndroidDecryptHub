#include <jni.h>
#include <stdio.h>
#include <string.h>
static char input[4097],output[4097],meta[512];
static int count;
static void hex(JNIEnv*e,jbyteArray a,char*out){out[0]=0;if(!a){strcpy(out,"missing");return;}jsize n=(*e)->GetArrayLength(e,a);if(n>2048)n=2048;unsigned char bytes[2048];(*e)->GetByteArrayRegion(e,a,0,n,(jbyte*)bytes);static const char h[]="0123456789abcdef";for(int i=0;i<n;i++){out[2*i]=h[bytes[i]>>4];out[2*i+1]=h[bytes[i]&15];}out[2*n]=0;}
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeCrypto(JNIEnv*e,jclass c,jint id,jstring target,jstring algo,jstring op,jbyteArray key,jbyteArray iv,jbyteArray in,jbyteArray out){hex(e,in,input);hex(e,out,output);strcpy(meta,"untracked");count++;}
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeReport(JNIEnv*e,jclass c,jint id,jstring target,jstring arg,jstring ret,jstring error,jstring stack){}
JNIEXPORT jboolean JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeControllerActive(JNIEnv*e,jclass c,jlong epoch){return JNI_TRUE;}
JNIEXPORT jlong JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeDigestGeneration(JNIEnv*e,jclass c){return 1;}
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeDigest(JNIEnv*e,jclass c,jint id,jstring target,jstring algo,jbyteArray in,jbyteArray out,jlong object,jlong flow,jlong total,jint updates,jint flags,jint outTotal){hex(e,in,input);hex(e,out,output);snprintf(meta,sizeof(meta),"object=%lld flow=%lld total=%lld updates=%d complete=%d truncated=%d gap=%d outputTotal=%d",(long long)object,(long long)flow,(long long)total,updates,!!(flags&2),!!(flags&4),!!(flags&8),outTotal);count++;}
JNIEXPORT jstring JNICALL Java_DigestBridgeProbe_input(JNIEnv*e,jclass c){return(*e)->NewStringUTF(e,input);}
JNIEXPORT jstring JNICALL Java_DigestBridgeProbe_output(JNIEnv*e,jclass c){return(*e)->NewStringUTF(e,output);}
JNIEXPORT jstring JNICALL Java_DigestBridgeProbe_meta(JNIEnv*e,jclass c){return(*e)->NewStringUTF(e,meta);}
JNIEXPORT jint JNICALL Java_DigestBridgeProbe_count(JNIEnv*e,jclass c){return count;}
JNIEXPORT void JNICALL Java_DigestBridgeProbe_clear(JNIEnv*e,jclass c){count=0;input[0]=output[0]=meta[0]=0;}


JNIEXPORT jlong JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeJcaGeneration(JNIEnv*e,jclass c,jint family){return 1;}
JNIEXPORT void JNICALL Java_com_adh_agent_AdhJavaHookBridge_nativeJca(JNIEnv*e,jclass c,jint id,jstring target,jstring algo,jstring op,jbyteArray key,jbyteArray iv,jbyteArray in,jbyteArray out,jbyteArray aad,jlong object,jlong flow,jlong total,jlong outTotal,jlong aadTotal,jint updates,jint aadUpdates,jint flags,jint keyTotal,jint ivTotal,jint family){Java_com_adh_agent_AdhJavaHookBridge_nativeDigest(e,c,id,target,algo,in,out,object,flow,total,updates,flags,(jint)outTotal);}
