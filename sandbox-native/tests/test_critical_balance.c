#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../regression_targets.h"

extern jint Java_com_adh_sandbox_Detection_jniNestedCriticalProbe(JNIEnv *, jclass);
static jbyte bytes[2][4];
static int next_array, depth, copied, violations;
static int index_of(jarray value) { return (int)(uintptr_t)value - 1; }
static jbyteArray JNICALL new_array(JNIEnv *env, jsize size) {
    (void)env; if (depth || size != 4 || next_array >= 2) ++violations;
    return (jbyteArray)(uintptr_t)(++next_array);
}
static void *JNICALL acquire(JNIEnv *env, jarray value, jboolean *is_copy) {
    (void)env; ++depth; if (is_copy) *is_copy = copied ? JNI_TRUE : JNI_FALSE;
    return bytes[index_of(value)];
}
static void JNICALL release(JNIEnv *env, jarray value, void *ptr, jint mode) {
    (void)env; if (ptr != bytes[index_of(value)] || depth <= 0) ++violations;
    // Model observed ART critical-depth behavior: COMMIT does not finish the acquisition.
    if (mode != JNI_COMMIT) --depth;
}
static void JNICALL region(JNIEnv *env, jbyteArray value, jsize start, jsize len, jbyte *out) {
    (void)env; if (depth) ++violations;
    memcpy(out, bytes[index_of(value)] + start, (size_t)len);
}
static jboolean JNICALL exception(JNIEnv *env) { (void)env; if (depth) ++violations; return JNI_FALSE; }
static void JNICALL delete_ref(JNIEnv *env, jobject value) { (void)env; (void)value; if (depth) ++violations; }
int main(void) {
    const struct JNINativeInterface table = {
        .NewByteArray = new_array, .GetPrimitiveArrayCritical = acquire,
        .ReleasePrimitiveArrayCritical = release, .GetByteArrayRegion = region,
        .ExceptionCheck = exception, .DeleteLocalRef = delete_ref
    };
    JNIEnv env = &table;
    int failed = 0;
    for (copied = 0; copied <= 1; ++copied) {
        next_array = depth = violations = 0; memset(bytes, 0, sizeof(bytes));
        jint result = Java_com_adh_sandbox_Detection_jniNestedCriticalProbe(&env, NULL);
        printf("CRITICAL copied=%d result=0x%08x depth=%d violations=%d\n", copied, result, depth, violations);
        failed |= result != 0x11223344 || depth != 0 || violations != 0;
    }
    const unsigned char *ff = (const unsigned char *)adh_all_ff_64k_addr();
    int all_ff = ff != NULL;
    if (ff) for (size_t i = 0; i < 65536; ++i) all_ff &= ff[i] == 0xff;
    int aligned = ((uintptr_t)ff % 65536) == 0;
    printf("ALL_FF bytes=65536 aligned_64k=%d all_ff=%d checksum=%u\n", aligned, all_ff, adh_all_ff_64k_checksum());
    failed |= !ff || !aligned || !all_ff || adh_all_ff_64k_checksum() != 16711680;
    return failed ? 1 : 0;
}
