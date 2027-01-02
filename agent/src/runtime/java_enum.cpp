// Lightweight live-class introspection for MCP: class metadata (methods, fields).
// Reflection-only; heavy analysis stays on the host. Active method invocation
// lives in java_call.cpp.

#include "java_enum_internal.h"
#include <android/api-level.h>
#include <dlfcn.h>

extern "C" ssize_t adh_mem_pread(void *dst, size_t n, unsigned long long addr);

// Safe read-only ART ArtMethod::data_ (entry_point_from_jni_) introspection for native methods.
// Uses the same Throwable constructor stride measurement as LSPlant, then cross-checks on a known
// bootstrap native method (System.currentTimeMillis) through adh_mem_pread before enabling.
struct ArtJniLayout {
    bool initialized = false;
    bool ready = false;
    jfieldID art_method_field = nullptr;
    size_t data_offset = 0;
};
static std::mutex g_art_jni_mu;
static ArtJniLayout g_art_jni;

static inline uint64_t untag_u64(uint64_t addr) {
#if UINTPTR_MAX > 0xffffffffULL
    return addr & 0x00FFFFFFFFFFFFFFULL;
#else
    return addr;
#endif
}

static bool init_art_jni_layout(JNIEnv *env) {
    std::lock_guard<std::mutex> lock(g_art_jni_mu);
    if (g_art_jni.initialized) return g_art_jni.ready;
    g_art_jni.initialized = true;
    g_art_jni.ready = false;
    if (!env) return false;
    int sdk = android_get_device_api_level();
    if (sdk < __ANDROID_API_M__) return false;

    jclass exec_cls = env->FindClass(sdk >= __ANDROID_API_O__
                                         ? "java/lang/reflect/Executable"
                                         : "java/lang/reflect/AbstractMethod");
    if (!exec_cls) {
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        LOGE("art_jni_layout: Executable class not found (sdk=%d)", sdk);
        return false;
    }
    jfieldID art_field = env->GetFieldID(exec_cls, "artMethod", "J");
    env->DeleteLocalRef(exec_cls);
    if (!art_field) {
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        LOGE("art_jni_layout: Executable.artMethod field not found (sdk=%d)", sdk);
        return false;
    }

    jclass throwable_cls = env->FindClass("java/lang/Throwable");
    jclass class_cls = env->FindClass("java/lang/Class");
    jmethodID get_ctors = class_cls ? env->GetMethodID(class_cls, "getDeclaredConstructors",
                                                       "()[Ljava/lang/reflect/Constructor;") : nullptr;
    jobjectArray ctors = (throwable_cls && get_ctors)
        ? (jobjectArray)env->CallObjectMethod(throwable_cls, get_ctors) : nullptr;
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    size_t method_size = 0;
    std::vector<uint64_t> ctor_addrs;
    if (ctors) {
        jsize n_ctors = env->GetArrayLength(ctors);
        ctor_addrs.reserve((size_t)n_ctors);
        for (jsize i = 0; i < n_ctors; i++) {
            jobject c = env->GetObjectArrayElement(ctors, i);
            if (!c) continue;
            uint64_t addr = untag_u64((uint64_t)env->GetLongField(c, art_field));
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
            if (addr >= 0x10000ULL) ctor_addrs.push_back(addr);
            env->DeleteLocalRef(c);
        }
        // Reflection does not guarantee ascending ArtMethod address order; find the smallest
        // valid positive stride across all Throwable constructors.
        uint64_t min_stride = 0;
        for (size_t i = 0; i < ctor_addrs.size(); i++) {
            for (size_t j = i + 1; j < ctor_addrs.size(); j++) {
                uint64_t d = ctor_addrs[i] > ctor_addrs[j]
                    ? (ctor_addrs[i] - ctor_addrs[j])
                    : (ctor_addrs[j] - ctor_addrs[i]);
                if (d >= 2 * sizeof(void *) && d <= 128 && (d % sizeof(void *)) == 0) {
                    if (min_stride == 0 || d < min_stride) min_stride = d;
                }
            }
        }
        method_size = (size_t)min_stride;
    }
    if (ctors) env->DeleteLocalRef(ctors);
    if (throwable_cls) env->DeleteLocalRef(throwable_cls);
    if (method_size < 2 * sizeof(void *) || method_size > 128 || (method_size % sizeof(void *)) != 0) {
        LOGE("art_jni_layout: invalid Throwable ctor stride=%zu (count=%zu, sdk=%d)",
             method_size, ctor_addrs.size(), sdk);
        if (class_cls) env->DeleteLocalRef(class_cls);
        return false;
    }
    size_t data_offset = method_size - 2 * sizeof(void *);

    // Sanity-verify data_offset on bootstrap native methods of java.lang.System.
    bool verified = false;
    uint64_t sample_art = 0, sample_fn = 0;
    jclass sys_cls = env->FindClass("java/lang/System");
    jmethodID get_methods = class_cls ? env->GetMethodID(class_cls, "getDeclaredMethods",
                                                         "()[Ljava/lang/reflect/Method;") : nullptr;
    jclass method_cls = env->FindClass("java/lang/reflect/Method");
    jmethodID m_get_name = method_cls ? env->GetMethodID(method_cls, "getName", "()Ljava/lang/String;") : nullptr;
    jmethodID m_get_mods = method_cls ? env->GetMethodID(method_cls, "getModifiers", "()I") : nullptr;
    jobjectArray sys_methods = (sys_cls && get_methods)
        ? (jobjectArray)env->CallObjectMethod(sys_cls, get_methods) : nullptr;
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    if (sys_methods && m_get_name && m_get_mods) {
        jsize n = env->GetArrayLength(sys_methods);
        for (jsize i = 0; i < n && !verified; i++) {
            jobject m = env->GetObjectArrayElement(sys_methods, i);
            if (!m) continue;
            jint mods = env->CallIntMethod(m, m_get_mods);
            if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); env->DeleteLocalRef(m); continue; }
            if ((mods & 0x0100) != 0) {
                jstring jn = (jstring)env->CallObjectMethod(m, m_get_name);
                std::string nm = jstring_to_utf(env, jn);
                if (jn) env->DeleteLocalRef(jn);
                if (nm == "currentTimeMillis" || nm == "nanoTime" || nm == "arraycopy" || nm == "identityHashCode") {
                    uint64_t art_ptr = untag_u64((uint64_t)env->GetLongField(m, art_field));
                    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
                    uintptr_t fn_ptr_raw = 0;
                    if (art_ptr >= 0x10000ULL &&
                        adh_mem_pread(&fn_ptr_raw, sizeof(fn_ptr_raw), (unsigned long long)(art_ptr + data_offset)) == (ssize_t)sizeof(fn_ptr_raw)) {
                        uint64_t fn_ptr = untag_u64((uint64_t)fn_ptr_raw);
                        sample_art = art_ptr;
                        sample_fn = fn_ptr;
                        if (fn_ptr >= 0x10000ULL) {
                            Dl_info dli{};
                            if (dladdr((void *)(uintptr_t)fn_ptr, &dli) && dli.dli_fname && dli.dli_fname[0]) {
                                verified = true;
                            }
                        }
                    }
                }
            }
            env->DeleteLocalRef(m);
        }
    }
    if (sys_methods) env->DeleteLocalRef(sys_methods);
    if (method_cls) env->DeleteLocalRef(method_cls);
    if (sys_cls) env->DeleteLocalRef(sys_cls);
    if (class_cls) env->DeleteLocalRef(class_cls);
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    if (!verified) {
        LOGE("art_jni_layout: System native verify failed (sdk=%d size=%zu data_off=%zu art=0x%llx fn=0x%llx)",
             sdk, method_size, data_offset, (unsigned long long)sample_art, (unsigned long long)sample_fn);
        return false;
    }

    g_art_jni.art_method_field = art_field;
    g_art_jni.data_offset = data_offset;
    g_art_jni.ready = true;
    LOGI("art_jni_layout: ready sdk=%d size=%zu data_off=%zu", sdk, method_size, data_offset);
    return true;
}

static void append_native_jni_entry(JNIEnv *env, jobject method, std::string &out) {
    if (!method || !init_art_jni_layout(env)) return;
    jlong art_raw = env->GetLongField(method, g_art_jni.art_method_field);
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return; }
    uint64_t art_ptr = untag_u64((uint64_t)art_raw);
    if (art_ptr < 0x10000ULL) return;
    uintptr_t fn_ptr_raw = 0;
    unsigned long long read_at = (unsigned long long)(art_ptr + g_art_jni.data_offset);
    if (adh_mem_pread(&fn_ptr_raw, sizeof(fn_ptr_raw), read_at) != (ssize_t)sizeof(fn_ptr_raw)) return;
    uint64_t fn_ptr = untag_u64((uint64_t)fn_ptr_raw);
    if (fn_ptr < 0x10000ULL) return;

    char hexbuf[32];
    snprintf(hexbuf, sizeof(hexbuf), "0x%llx", (unsigned long long)fn_ptr);
    out += ",\"jniEntry\":\"";
    out += hexbuf;
    out += "\"";

    Dl_info dli{};
    if (dladdr((void *)(uintptr_t)fn_ptr, &dli) && dli.dli_fname && dli.dli_fname[0]) {
        const char *slash = strrchr(dli.dli_fname, '/');
        const char *mod = slash ? slash + 1 : dli.dli_fname;
        bool is_art_shared =
            strcmp(mod, "libart.so") == 0 ||
            strcmp(mod, "boot.oat") == 0 ||
            strcmp(mod, "boot-framework.oat") == 0 ||
            (strncmp(mod, "boot-", 5) == 0 && strstr(mod, ".oat") != nullptr);
        bool is_stub = false;
        if (dli.dli_sname && (strstr(dli.dli_sname, "dlsym_lookup") ||
                              strstr(dli.dli_sname, "generic_jni") ||
                              strstr(dli.dli_sname, "jni_trampoline"))) {
            is_stub = true;
        } else if (strcmp(mod, "libart.so") == 0 && (!dli.dli_sname || strstr(dli.dli_sname, "art_jni_"))) {
            is_stub = true;
        }
        out += ",\"jniRegistered\":";
        out += is_stub ? "false" : "true";
        out += ",\"jniStubKind\":\"";
        out += is_art_shared ? "art-shared" : "lib";
        out += "\"";
        out += ",\"jniModule\":\"" + json_escape(mod) + "\"";
        if (dli.dli_fbase && fn_ptr >= untag_u64((uint64_t)(uintptr_t)dli.dli_fbase)) {
            snprintf(hexbuf, sizeof(hexbuf), "0x%llx",
                     (unsigned long long)(fn_ptr - untag_u64((uint64_t)(uintptr_t)dli.dli_fbase)));
            out += ",\"jniOffset\":\"";
            out += hexbuf;
            out += "\"";
        }
        if (dli.dli_sname && dli.dli_sname[0]) {
            out += ",\"jniSymbol\":\"" + json_escape(dli.dli_sname) + "\"";
        }
    } else {
        out += ",\"jniRegistered\":true";
    }
}




// A failed reflective invocation must be cleared BEFORE the very next JNI call.
// Keep the first failure and return an honest error rather than a partial success.
static thread_local std::string reflection_error;
template <typename T> static T reflection_result(JNIEnv *env, T result, const char *stage) {
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        if (reflection_error.empty()) reflection_error = stage;
        return T{};
    }
    return result;
}

static std::string throwable_text(JNIEnv *env, jthrowable throwable) {
    if (!env || !throwable) return "";
    jclass throwable_class = env->FindClass("java/lang/Throwable");
    jmethodID to_string = throwable_class ? env->GetMethodID(throwable_class, "toString", "()Ljava/lang/String;") : nullptr;
    jstring text = to_string ? (jstring)reflection_result(env, env->CallObjectMethod(throwable, to_string), "env->CallObjectMethod(throwable, to_string)") : nullptr;
    std::string result = jstring_to_utf(env, text);
    if (text) env->DeleteLocalRef(text);
    return result;
}

 std::string pending_exception_text(JNIEnv *env) {
    if (!env || !adh_jni_exception_check(env)) return "";
    jthrowable throwable = env->ExceptionOccurred();
    adh_jni_exception_clear(env);
    if (!throwable) return "unknown Java exception";
    std::string result = throwable_text(env, throwable);
    // Reflection wrappers hide the answer. "java.lang.reflect.InvocationTargetException" tells an
    // operator (or an AI) nothing it can act on; the CAUSE carries the real class and message
    // (e.g. "android.system.ErrnoException: Os.access failed: EACCES (Permission denied)"), which is
    // the difference between "the call failed" and "the target refused for THIS reason".
    jclass ite = env->FindClass("java/lang/reflect/InvocationTargetException");
    if (ite && env->IsInstanceOf(throwable, ite)) {
        jmethodID get_cause = env->GetMethodID(ite, "getCause", "()Ljava/lang/Throwable;");
        jthrowable cause = get_cause ? (jthrowable)reflection_result(env, env->CallObjectMethod(throwable, get_cause), "env->CallObjectMethod(throwable, get_cause)") : nullptr;
        if (env->ExceptionCheck()) adh_jni_exception_clear(env);
        if (cause) {
            std::string inner = throwable_text(env, cause);
            if (!inner.empty()) result = inner;
            env->DeleteLocalRef(cause);
        }
        env->DeleteLocalRef(ite);
    }
    env->DeleteLocalRef(throwable);
    return result.empty() ? "unknown Java exception" : result;
}

 std::string json_escape(const std::string &value) {
    std::string out;
    out.reserve(value.size() + 8);
    static const char hex[] = "0123456789abcdef";
    for (unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(hex[(c >> 4) & 0x0f]);
                    out.push_back(hex[c & 0x0f]);
                } else out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string jstring_to_utf(JNIEnv *env, jstring value) {
    if (!env || !value) return "";
    const char *chars = env->GetStringUTFChars(value, nullptr);
    std::string out = chars ? chars : "";
    if (chars) env->ReleaseStringUTFChars(value, chars);
    if (adh_jni_exception_check(env)) {
        adh_jni_exception_clear(env);
        return "";
    }
    return out;
}

 std::string class_name_of(JNIEnv *env, jclass cls, jmethodID get_name) {
    if (!env || !cls || !get_name) return "";
    jstring name = (jstring)reflection_result(env, env->CallObjectMethod(cls, get_name), "env->CallObjectMethod(cls, get_name)");
    std::string out = jstring_to_utf(env, name);
    if (name) env->DeleteLocalRef(name);
    return out;
}

static std::string modifiers_of(JNIEnv *env, jint modifiers, jclass modifier_class, jmethodID to_string) {
    if (!modifier_class || !to_string) return "";
    jstring value = (jstring)reflection_result(env, env->CallStaticObjectMethod(modifier_class, to_string, modifiers), "env->CallStaticObjectMethod(modifier_class, to_string, modifiers)");
    std::string out = jstring_to_utf(env, value);
    if (value) env->DeleteLocalRef(value);
    return out;
}

static void append_class_array(JNIEnv *env, std::string &out, jobjectArray array, jmethodID get_name) {
    out += "[";
    jsize count = array ? env->GetArrayLength(array) : 0;
    for (jsize i = 0; i < count; i++) {
        jclass item = (jclass)env->GetObjectArrayElement(array, i);
        if (i) out += ",";
        out += "\"" + json_escape(class_name_of(env, item, get_name)) + "\"";
        if (item) env->DeleteLocalRef(item);
    }
    out += "]";
}

static void append_params(JNIEnv *env, std::string &out, jobjectArray params, jmethodID get_name) {
    out += "[";
    jsize count = params ? env->GetArrayLength(params) : 0;
    for (jsize i = 0; i < count; i++) {
        jclass item = (jclass)env->GetObjectArrayElement(params, i);
        if (i) out += ",";
        out += "\"" + json_escape(class_name_of(env, item, get_name)) + "\"";
        if (item) env->DeleteLocalRef(item);
    }
    out += "]";
}

extern "C" int adh_java_enum_json(JNIEnv *env, const char *class_name, char **out_json,
                                   char *error, size_t error_size) {
    reflection_error.clear();
    LocalFrameGuard local_frame(env, 256);
    if (out_json) *out_json = nullptr;
    if (!env || !class_name || !class_name[0] || !out_json) {
        set_error(error, error_size, "need className and JNIEnv");
        return 0;
    }

    std::string dot_name = class_name;
    for (char &c : dot_name) if (c == '/') c = '.';
    int loaders_searched = 0;
    char find_error[512] = "";
    jclass target = adh_jni_find_class(env, dot_name.c_str(), 0, &loaders_searched, nullptr, 0,
                                       find_error, sizeof(find_error));
    if (!target) {
        set_error(error, error_size, "%s", find_error[0] ? find_error : "target class not found");
        return 0;
    }

    jclass class_class = env->FindClass("java/lang/Class");
    jmethodID get_name = env->GetMethodID(class_class, "getName", "()Ljava/lang/String;");
    jmethodID get_super = env->GetMethodID(class_class, "getSuperclass", "()Ljava/lang/Class;");
    jmethodID get_interfaces = env->GetMethodID(class_class, "getInterfaces", "()[Ljava/lang/Class;");
    jmethodID get_loader = env->GetMethodID(class_class, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID is_interface = env->GetMethodID(class_class, "isInterface", "()Z");
    jmethodID is_enum = env->GetMethodID(class_class, "isEnum", "()Z");
    jmethodID get_methods = env->GetMethodID(class_class, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
    jmethodID get_constructors = env->GetMethodID(class_class, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;");
    jmethodID get_fields = env->GetMethodID(class_class, "getDeclaredFields", "()[Ljava/lang/reflect/Field;");
    jclass modifier_class = env->FindClass("java/lang/reflect/Modifier");
    jmethodID modifier_to_string = env->GetStaticMethodID(modifier_class, "toString", "(I)Ljava/lang/String;");
    if (!get_name || !get_methods || !get_constructors || !get_fields || !modifier_to_string) {
        set_error(error, error_size, "reflection methods unavailable");
        return 0;
    }

    jclass method_class = env->FindClass("java/lang/reflect/Method");
    jmethodID method_name = env->GetMethodID(method_class, "getName", "()Ljava/lang/String;");
    jmethodID method_params = env->GetMethodID(method_class, "getParameterTypes", "()[Ljava/lang/Class;");
    jmethodID method_return = env->GetMethodID(method_class, "getReturnType", "()Ljava/lang/Class;");
    jmethodID method_modifiers = env->GetMethodID(method_class, "getModifiers", "()I");
    jmethodID method_synthetic = env->GetMethodID(method_class, "isSynthetic", "()Z");
    jmethodID method_bridge = env->GetMethodID(method_class, "isBridge", "()Z");

    jclass ctor_class = env->FindClass("java/lang/reflect/Constructor");
    jmethodID ctor_params = env->GetMethodID(ctor_class, "getParameterTypes", "()[Ljava/lang/Class;");
    jmethodID ctor_modifiers = env->GetMethodID(ctor_class, "getModifiers", "()I");
    jmethodID ctor_synthetic = env->GetMethodID(ctor_class, "isSynthetic", "()Z");

    jclass field_class = env->FindClass("java/lang/reflect/Field");
    jmethodID field_name = env->GetMethodID(field_class, "getName", "()Ljava/lang/String;");
    jmethodID field_type = env->GetMethodID(field_class, "getType", "()Ljava/lang/Class;");
    jmethodID field_modifiers = env->GetMethodID(field_class, "getModifiers", "()I");
    jmethodID field_synthetic = env->GetMethodID(field_class, "isSynthetic", "()Z");

    const int MAX_MEMBERS = 500;
    bool truncated = false;
    std::string out = "{\"className\":\"" + json_escape(class_name_of(env, target, get_name)) + "\"";

    jclass super = (jclass)reflection_result(env, env->CallObjectMethod(target, get_super), "env->CallObjectMethod(target, get_super)");
    out += ",\"superclass\":";
    if (super) out += "\"" + json_escape(class_name_of(env, super, get_name)) + "\"";
    else out += "null";
    if (super) env->DeleteLocalRef(super);

    jobjectArray interfaces = (jobjectArray)reflection_result(env, env->CallObjectMethod(target, get_interfaces), "env->CallObjectMethod(target, get_interfaces)");
    out += ",\"interfaces\":";
    append_class_array(env, out, interfaces, get_name);
    if (interfaces) env->DeleteLocalRef(interfaces);

    jobject class_loader = reflection_result(env, env->CallObjectMethod(target, get_loader), "env->CallObjectMethod(target, get_loader)");
    out += ",\"classLoader\":";
    if (class_loader) {
        jclass object_class = env->FindClass("java/lang/Object");
        jmethodID to_string = env->GetMethodID(object_class, "toString", "()Ljava/lang/String;");
        jstring loader_name = (jstring)reflection_result(env, env->CallObjectMethod(class_loader, to_string), "env->CallObjectMethod(class_loader, to_string)");
        out += "\"" + json_escape(jstring_to_utf(env, loader_name)) + "\"";
        if (loader_name) env->DeleteLocalRef(loader_name);
        env->DeleteLocalRef(object_class);
        env->DeleteLocalRef(class_loader);
    } else out += "\"bootstrap\"";

    out += ",\"interface\":";
    out += reflection_result(env, env->CallBooleanMethod(target, is_interface), "env->CallBooleanMethod(target, is_interface)") ? "true" : "false";
    out += ",\"enum\":";
    out += reflection_result(env, env->CallBooleanMethod(target, is_enum), "env->CallBooleanMethod(target, is_enum)") ? "true" : "false";

    out += ",\"constructors\":[";
    jobjectArray ctors = (jobjectArray)reflection_result(env, env->CallObjectMethod(target, get_constructors), "env->CallObjectMethod(target, get_constructors)");
    jsize ctor_count = ctors ? env->GetArrayLength(ctors) : 0;
    if (ctor_count > MAX_MEMBERS) { ctor_count = MAX_MEMBERS; truncated = true; }
    for (jsize i = 0; i < ctor_count; i++) {
        jobject ctor = env->GetObjectArrayElement(ctors, i);
        jobjectArray params = (jobjectArray)reflection_result(env, env->CallObjectMethod(ctor, ctor_params), "env->CallObjectMethod(ctor, ctor_params)");
        jint modifiers = reflection_result(env, env->CallIntMethod(ctor, ctor_modifiers), "env->CallIntMethod(ctor, ctor_modifiers)");
        if (i) out += ",";
        out += "{\"params\":";
        append_params(env, out, params, get_name);
        out += ",\"modifiers\":\"" + json_escape(modifiers_of(env, modifiers, modifier_class, modifier_to_string)) + "\"";
        out += ",\"synthetic\":";
        out += reflection_result(env, env->CallBooleanMethod(ctor, ctor_synthetic), "env->CallBooleanMethod(ctor, ctor_synthetic)") ? "true" : "false";
        out += "}";
        if (params) env->DeleteLocalRef(params);
        if (ctor) env->DeleteLocalRef(ctor);
    }
    if (ctors) env->DeleteLocalRef(ctors);
    out += "]";

    out += ",\"methods\":[";
    jobjectArray methods = (jobjectArray)reflection_result(env, env->CallObjectMethod(target, get_methods), "env->CallObjectMethod(target, get_methods)");
    jsize method_count = methods ? env->GetArrayLength(methods) : 0;
    if (method_count > MAX_MEMBERS) { method_count = MAX_MEMBERS; truncated = true; }
    for (jsize i = 0; i < method_count; i++) {
        jobject method = env->GetObjectArrayElement(methods, i);
        jstring name = (jstring)reflection_result(env, env->CallObjectMethod(method, method_name), "env->CallObjectMethod(method, method_name)");
        jclass return_class = (jclass)reflection_result(env, env->CallObjectMethod(method, method_return), "env->CallObjectMethod(method, method_return)");
        jobjectArray params = (jobjectArray)reflection_result(env, env->CallObjectMethod(method, method_params), "env->CallObjectMethod(method, method_params)");
        jint modifiers = reflection_result(env, env->CallIntMethod(method, method_modifiers), "env->CallIntMethod(method, method_modifiers)");
        if (i) out += ",";
        out += "{\"name\":\"" + json_escape(jstring_to_utf(env, name)) + "\"";
        out += ",\"return\":\"" + json_escape(class_name_of(env, return_class, get_name)) + "\"";
        out += ",\"params\":";
        append_params(env, out, params, get_name);
        out += ",\"modifiers\":\"" + json_escape(modifiers_of(env, modifiers, modifier_class, modifier_to_string)) + "\"";
        out += ",\"synthetic\":";
        out += reflection_result(env, env->CallBooleanMethod(method, method_synthetic), "env->CallBooleanMethod(method, method_synthetic)") ? "true" : "false";
        out += ",\"bridge\":";
        out += reflection_result(env, env->CallBooleanMethod(method, method_bridge), "env->CallBooleanMethod(method, method_bridge)") ? "true" : "false";
        if ((modifiers & 0x0100) != 0) {
            append_native_jni_entry(env, method, out);
        }
        out += "}";
        if (name) env->DeleteLocalRef(name);
        if (return_class) env->DeleteLocalRef(return_class);
        if (params) env->DeleteLocalRef(params);
        if (method) env->DeleteLocalRef(method);
    }
    if (methods) env->DeleteLocalRef(methods);
    out += "]";

    out += ",\"fields\":[";
    jobjectArray fields = (jobjectArray)reflection_result(env, env->CallObjectMethod(target, get_fields), "env->CallObjectMethod(target, get_fields)");
    jsize field_count = fields ? env->GetArrayLength(fields) : 0;
    if (field_count > MAX_MEMBERS) { field_count = MAX_MEMBERS; truncated = true; }
    for (jsize i = 0; i < field_count; i++) {
        jobject field = env->GetObjectArrayElement(fields, i);
        jstring name = (jstring)reflection_result(env, env->CallObjectMethod(field, field_name), "env->CallObjectMethod(field, field_name)");
        jclass type = (jclass)reflection_result(env, env->CallObjectMethod(field, field_type), "env->CallObjectMethod(field, field_type)");
        jint modifiers = reflection_result(env, env->CallIntMethod(field, field_modifiers), "env->CallIntMethod(field, field_modifiers)");
        if (i) out += ",";
        out += "{\"name\":\"" + json_escape(jstring_to_utf(env, name)) + "\"";
        out += ",\"type\":\"" + json_escape(class_name_of(env, type, get_name)) + "\"";
        out += ",\"modifiers\":\"" + json_escape(modifiers_of(env, modifiers, modifier_class, modifier_to_string)) + "\"";
        out += ",\"synthetic\":";
        out += reflection_result(env, env->CallBooleanMethod(field, field_synthetic), "env->CallBooleanMethod(field, field_synthetic)") ? "true" : "false";
        out += "}";
        if (name) env->DeleteLocalRef(name);
        if (type) env->DeleteLocalRef(type);
        if (field) env->DeleteLocalRef(field);
    }
    if (fields) env->DeleteLocalRef(fields);
    out += "]";
    out += ",\"truncated\":";
    out += truncated ? "true" : "false";
    out += "}";

    if (!reflection_error.empty()) {
        set_error(error, error_size, "reflection failed: %s", reflection_error.c_str());
        return 0;
    }
    char *copy = strdup(out.c_str());
    if (!copy) {
        set_error(error, error_size, "out of memory");
        return 0;
    }
    *out_json = copy;
    LOGI("java_enum %s: methods=%d fields=%d ctors=%d truncated=%d", dot_name.c_str(),
         (int)method_count, (int)field_count, (int)ctor_count, truncated ? 1 : 0);
    return 1;
}

extern "C" void adh_java_enum_free(char *json) {
    free(json);
}
