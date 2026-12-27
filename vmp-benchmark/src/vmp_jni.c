#include "vmp_bench.h"

#ifdef __ANDROID__
#include <jni.h>
#include <string.h>

typedef struct {
    JNIEnv *env;
} jni_salt_ctx_t;

static int jni_fetch_runtime_salt(void *ctx, char *buf, size_t cap) {
    jni_salt_ctx_t *jc = (jni_salt_ctx_t *)ctx;
    if (!jc || !jc->env || !buf || cap < 2) return -1;
    JNIEnv *env = jc->env;
    jclass cls = (*env)->FindClass(env, "com/adh/sandbox/VmpBenchHost");
    if (!cls || (*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return -2; }
    jmethodID mid = (*env)->GetStaticMethodID(env, cls, "getRuntimeSalt", "()Ljava/lang/String;");
    if (!mid || (*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); (*env)->DeleteLocalRef(env, cls); return -3; }
    jstring js = (jstring)(*env)->CallStaticObjectMethod(env, cls, mid);
    (*env)->DeleteLocalRef(env, cls);
    if (!js || (*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return -4; }
    const char *s = (*env)->GetStringUTFChars(env, js, NULL);
    int n = 0;
    if (s) {
        size_t sl = strlen(s);
        if (sl >= cap) sl = cap - 1;
        memcpy(buf, s, sl);
        buf[sl] = '\0';
        n = (int)sl;
        (*env)->ReleaseStringUTFChars(env, js, s);
    }
    (*env)->DeleteLocalRef(env, js);
    return n;
}

static jbyteArray invoke_level(JNIEnv *env, jint level, jbyteArray jpayload,
                               jlong ts_sec, jint nonce, jstring jdev) {
    if (!jpayload || !jdev) return NULL;
    jsize plen = (*env)->GetArrayLength(env, jpayload);
    jbyte *pbytes = (*env)->GetByteArrayElements(env, jpayload, NULL);
    const char *dev = (*env)->GetStringUTFChars(env, jdev, NULL);
    uint8_t out32[32];
    memset(out32, 0, sizeof(out32));

    int rc = -1;
    if (pbytes && dev) {
        if (level == 1) rc = vmp_l1_sign((const uint8_t *)pbytes, (size_t)plen, (uint64_t)ts_sec, (uint32_t)nonce, dev, out32);
        else if (level == 2) rc = vmp_l2_sign((const uint8_t *)pbytes, (size_t)plen, (uint64_t)ts_sec, (uint32_t)nonce, dev, out32);
        else if (level == 3) rc = vmp_l3_sign((const uint8_t *)pbytes, (size_t)plen, (uint64_t)ts_sec, (uint32_t)nonce, dev, out32);
        else if (level == 4) rc = vmp_l3_sign_threaded((const uint8_t *)pbytes, (size_t)plen, (uint64_t)ts_sec, (uint32_t)nonce, dev, out32);
    }

    if (dev) (*env)->ReleaseStringUTFChars(env, jdev, dev);
    if (pbytes) (*env)->ReleaseByteArrayElements(env, jpayload, pbytes, JNI_ABORT);
    if (rc != 32) return NULL;

    jbyteArray ret = (*env)->NewByteArray(env, 32);
    if (ret) (*env)->SetByteArrayRegion(env, ret, 0, 32, (const jbyte *)out32);
    return ret;
}

/* Dynamically registered via JNI_OnLoad -> RegisterNatives (NO Java_* export symbol!) */
static jbyteArray l4_sign_dynamic_impl(JNIEnv *env, jclass clazz, jbyteArray jpayload,
                                       jlong ts_sec, jint nonce, jstring jdev, jbyteArray jtoken) {
    (void)clazz;
    if (!jpayload || !jdev) return NULL;
    jsize plen = (*env)->GetArrayLength(env, jpayload);
    jbyte *pbytes = (*env)->GetByteArrayElements(env, jpayload, NULL);
    const char *dev = (*env)->GetStringUTFChars(env, jdev, NULL);
    uint8_t tok_buf[32];
    const uint8_t *tok_ptr = NULL;
    if (jtoken && (*env)->GetArrayLength(env, jtoken) == 32) {
        (*env)->GetByteArrayRegion(env, jtoken, 0, 32, (jbyte *)tok_buf);
        tok_ptr = tok_buf;
    }
    uint8_t out32[32];
    memset(out32, 0, sizeof(out32));
    jni_salt_ctx_t sctx = { env };
    int rc = -1;
    if (pbytes && dev) {
        rc = vmp_l4_sign((const uint8_t *)pbytes, (size_t)plen, (uint64_t)ts_sec,
                         (uint32_t)nonce, dev, tok_ptr, jni_fetch_runtime_salt, &sctx, out32);
    }
    if (dev) (*env)->ReleaseStringUTFChars(env, jdev, dev);
    if (pbytes) (*env)->ReleaseByteArrayElements(env, jpayload, pbytes, JNI_ABORT);
    if (rc != 32) return NULL;
    jbyteArray ret = (*env)->NewByteArray(env, 32);
    if (ret) (*env)->SetByteArrayRegion(env, ret, 0, 32, (const jbyte *)out32);
    return ret;
}

static jbyteArray l4_register_dynamic_impl(JNIEnv *env, jclass clazz, jbyteArray jseed) {
    (void)clazz;
    if (!jseed) return NULL;
    jsize slen = (*env)->GetArrayLength(env, jseed);
    jbyte *sbytes = (*env)->GetByteArrayElements(env, jseed, NULL);
    uint8_t tok[32];
    int rc = sbytes ? vmp_l4_register_session((const uint8_t *)sbytes, (size_t)slen, tok) : -1;
    if (sbytes) (*env)->ReleaseByteArrayElements(env, jseed, sbytes, JNI_ABORT);
    if (rc != 32) return NULL;
    jbyteArray ret = (*env)->NewByteArray(env, 32);
    if (ret) (*env)->SetByteArrayRegion(env, ret, 0, 32, (const jbyte *)tok);
    return ret;
}

JNIEXPORT jbyteArray JNICALL Java_com_adh_sandbox_VmpBenchmark_signNative(
        JNIEnv *env, jclass clazz, jint level, jbyteArray payload, jlong ts_sec, jint nonce, jstring dev) {
    (void)clazz;
    return invoke_level(env, level, payload, ts_sec, nonce, dev);
}

JNIEXPORT jint JNICALL Java_com_adh_sandbox_VmpBenchmark_tamperStatus(JNIEnv *env, jclass clazz) {
    (void)env; (void)clazz;
    return (jint)vmp_l3_tamper_status();
}

JNIEXPORT jint JNICALL Java_com_adh_sandbox_VmpBenchmark_setNoise(JNIEnv *env, jclass clazz, jboolean enable) {
    (void)env; (void)clazz;
    if (enable) return vmp_l3_noise_start();
    vmp_l3_noise_stop();
    return 0;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || !env) return JNI_ERR;
    jclass cls = (*env)->FindClass(env, "com/adh/sandbox/VmpBenchmark");
    if (cls) {
        static const JNINativeMethod methods[] = {
            { "registerL4Dynamic", "([B)[B", (void *)l4_register_dynamic_impl },
            { "signL4Dynamic", "([BJILjava/lang/String;[B)[B", (void *)l4_sign_dynamic_impl },
        };
        (*env)->RegisterNatives(env, cls, methods, (jint)(sizeof(methods) / sizeof(methods[0])));
        (*env)->DeleteLocalRef(env, cls);
    } else {
        (*env)->ExceptionClear(env);
    }
    return JNI_VERSION_1_6;
}
#endif
