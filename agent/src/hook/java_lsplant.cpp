// LSPlant (ART Java-method hook) integration — C++ side.
//
// LSPlant v6.4 is compiled directly into libadh_agent.so. The inline-hook backend is the
// existing statically linked Dobby implementation, exposed through native_inline.h. ART
// symbol resolution reuses the agent's in-memory .dynsym resolver from got.h.
//
// The fixed hooker class is embedded as a tiny DEX (adh_java_hook_bridge_dex.h). It contains
// no target knowledge: the native side resolves the requested Java method, installs its
// backup Method into one bridge instance, and LSPlant routes calls through that instance.
#include "java_lsplant.h"
#include "java_crypto.h"
#include "../bootstrap/runtime_control.h"
#include "adh_java_hook_bridge_dex.h"
#include "got.h"
#include "lsplant.hpp"
#include "native_inline.h"
#include "../runtime/jni.h"
#include "../runtime/jni_env_hooks.h"
#include "../capture/capture.h"

#include <android/api-level.h>
#include <android/log.h>
#include <cstdarg>
#include <cerrno>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#define LTAG "rt.java"
extern "C" int adh_agent_log_verbose(void);
#define LLOGI(...) do { if (adh_agent_log_verbose()) __android_log_print(ANDROID_LOG_INFO,  LTAG, __VA_ARGS__); } while (0)
#define LLOGE(...) __android_log_print(ANDROID_LOG_ERROR, LTAG, __VA_ARGS__)

// ART owns SIGSEGV/SIGBUS, including implicit managed exceptions during JNI.
// Never siglongjmp out of lsplant::Hook: it crosses ART/JNI frames and skips
// their local-reference/C++ cleanup. Only normal JNI failures or C++ exceptions
// may be converted to an install error here.

// ---- small helpers --------------------------------------------------------------------

static void set_error(char *error, size_t error_size, const char *format, ...) {
    if (!error || !error_size) return;
    va_list ap;
    va_start(ap, format);
    vsnprintf(error, error_size, format, ap);
    va_end(ap);
    error[error_size - 1] = 0;
}

static bool jni_failed(JNIEnv *env, const char *stage, std::string &error) {
    if (!env || !adh_jni_exception_check(env)) return false;
    env->ExceptionDescribe();
    adh_jni_exception_clear(env);
    error = stage;
    return true;
}

static std::string trim_ascii(const std::string &value) {
    size_t begin = 0;
    while (begin < value.size() && (value[begin] == ' ' || value[begin] == '\t' ||
                                    value[begin] == '\r' || value[begin] == '\n')) begin++;
    size_t end = value.size();
    while (end > begin && (value[end - 1] == ' ' || value[end - 1] == '\t' ||
                           value[end - 1] == '\r' || value[end - 1] == '\n')) end--;
    return value.substr(begin, end - begin);
}

static std::string json_escape(const std::string &value) {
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
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

static std::string normalize_type(std::string type) {
    type = trim_ascii(type);
    for (char &c : type) if (c == '/') c = '.';
    if (type.empty()) return type;
    if (type == "void" || type == "boolean" || type == "byte" || type == "char" ||
        type == "short" || type == "int" || type == "long" || type == "float" ||
        type == "double") {
        return type;
    }

    size_t dimensions = 0;
    while (type.size() >= 2 && type.compare(type.size() - 2, 2, "[]") == 0) {
        dimensions++;
        type.resize(type.size() - 2);
    }
    if (!dimensions) return type;

    std::string out;
    for (size_t i = 0; i < dimensions; i++) out.push_back('[');
    if (type == "boolean") out.push_back('Z');
    else if (type == "byte") out.push_back('B');
    else if (type == "char") out.push_back('C');
    else if (type == "short") out.push_back('S');
    else if (type == "int") out.push_back('I');
    else if (type == "long") out.push_back('J');
    else if (type == "float") out.push_back('F');
    else if (type == "double") out.push_back('D');
    else out += "L" + type + ";";
    return out;
}

static std::vector<std::string> split_jvm_descriptor_params(const std::string &desc) {
    std::vector<std::string> out;
    size_t close = desc.find(')');
    if (close == std::string::npos) {
        out.push_back(desc);
        return out;
    }
    size_t i = 1;
    while (i < close) {
        while (i < close && (desc[i] == ' ' || desc[i] == '\t' || desc[i] == '\r' || desc[i] == '\n')) i++;
        if (i >= close) break;
        size_t dims = 0;
        while (i < close && desc[i] == '[') { dims++; i++; }
        if (i >= close) { out.push_back("<invalid-descriptor>"); break; }
        char c = desc[i++];
        if (c == 'Z' || c == 'B' || c == 'C' || c == 'S' ||
            c == 'I' || c == 'J' || c == 'F' || c == 'D' || c == 'V') {
            if (dims > 0) {
                std::string arr(dims, '[');
                arr.push_back(c);
                out.push_back(arr);
            } else {
                switch (c) {
                    case 'Z': out.push_back("boolean"); break;
                    case 'B': out.push_back("byte"); break;
                    case 'C': out.push_back("char"); break;
                    case 'S': out.push_back("short"); break;
                    case 'I': out.push_back("int"); break;
                    case 'J': out.push_back("long"); break;
                    case 'F': out.push_back("float"); break;
                    case 'D': out.push_back("double"); break;
                    case 'V': out.push_back("void"); break;
                }
            }
        } else if (c == 'L') {
            size_t semi = desc.find(';', i);
            if (semi == std::string::npos || semi >= close) {
                out.push_back("<invalid-descriptor>");
                break;
            }
            std::string cls = desc.substr(i, semi - i);
            for (char &ch : cls) if (ch == '/') ch = '.';
            i = semi + 1;
            if (dims > 0) out.push_back(std::string(dims, '[') + "L" + cls + ";");
            else out.push_back(cls);
        } else {
            out.push_back("<invalid-descriptor>");
            break;
        }
    }
    return out;
}

static std::vector<std::string> split_params(const std::string &params) {
    std::string trimmed = trim_ascii(params);
    if (!trimmed.empty() && trimmed[0] == '(') {
        return split_jvm_descriptor_params(trimmed);
    }
    std::vector<std::string> out;
    std::string current;
    for (char c : params) {
        if (c == ',') {
            std::string item = trim_ascii(current);
            if (!item.empty()) out.push_back(normalize_type(item));
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    std::string item = trim_ascii(current);
    if (!item.empty()) out.push_back(normalize_type(item));
    return out;
}

static std::string get_string_field(JNIEnv *env, jobject object, jfieldID field) {
    if (!env || !object || !field) return "";
    jstring value = (jstring)env->GetObjectField(object, field);
    if (!value) return "";
    const char *chars = env->GetStringUTFChars(value, nullptr);
    std::string out = chars ? chars : "";
    if (chars) env->ReleaseStringUTFChars(value, chars);
    env->DeleteLocalRef(value);
    if (adh_jni_exception_check(env)) {
        adh_jni_exception_clear(env);
        return "";
    }
    return out;
}


// ---- Dobby adapter (LSPlant inline_hooker/unhooker contract) -------------------------
static void *dobby_hooker(void *target, void *hooker) {
    void *origin = nullptr;
    if (!adh_inline_hook_art(target, hooker, &origin)) {
        LLOGE("inline hook failed target=%p", target);
        return nullptr;
    }
    return origin;                       // LSPlant wants the backup/original callable
}

static bool dobby_unhooker(void *func) {
    return adh_inline_unhook(func) != 0;
}

// ---- one-time LSPlant init -------------------------------------------------------------
static int g_init_ok = 0;
static char g_init_error[256] = "";
// Serializes one-time LSPlant init. The JNIEnv is passed directly to do_init on the calling
// thread; no other thread's JNIEnv is ever stored or used (JNIEnv is thread-local).
static pthread_mutex_t g_init_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_init_attempted = 0;

static void set_init_error(const char *message) {
    if (!message) message = "unknown ART hook initialization failure";
    std::strncpy(g_init_error, message, sizeof(g_init_error) - 1);
    g_init_error[sizeof(g_init_error) - 1] = 0;
}

// Defined at the end of vendored lsplant.cc (fetch_lsplant.sh patch 12).
extern "C" const char *adh_art_init_fail_stage(void);

static void do_init(JNIEnv *env) {
    if (!env) {
        set_init_error("no JavaVM/JNIEnv available");
        return;
    }

    lsplant::InitInfo info{
        .inline_hooker = dobby_hooker,
        .inline_unhooker = dobby_unhooker,
        .art_symbol_resolver = [](std::string_view s) -> void * {
            std::string name(s);
            return adh_resolve_sym("libart.so", name.c_str());
        },
        .art_symbol_prefix_resolver = [](std::string_view p) -> void * {
            std::string prefix(p);
            return adh_resolve_sym_prefix("libart.so", prefix.c_str());
        },
        .generated_class_name = "com.android.internal.util.NativeBridge_",
        .generated_source_name = "NativeBridge",
        .generated_field_name = "handler",
        .generated_method_name = "{target}",
    };

    try {
        g_init_ok = lsplant::Init(env, info) ? 1 : 0;
    } catch (...) {
        g_init_ok = 0;
        set_init_error("java hook backend init threw a C++ exception");
    }

    if (g_init_ok) {
        g_init_error[0] = 0;
        LLOGI("java hook backend init -> ok");
    } else {
        if (!g_init_error[0]) {
            const char *stage = adh_art_init_fail_stage();
            int api = android_get_device_api_level();
            if (stage && stage[0]) {
                char msg[256];
                snprintf(msg, sizeof(msg),
                         "java hook backend init failed at %s (api=%d, check logcat tag rt.java)",
                         stage, api);
                set_init_error(msg);
            } else {
                set_init_error("java hook backend init returned false (check logcat tag rt.java)");
            }
        }
        LLOGE("java hook backend init -> FAIL: %s", g_init_error);
    }
}

extern "C" int adh_javahook_available(void) {
    return 1;
}

extern "C" int adh_javahook_init(JNIEnv *env) {
    if (!env) {
        pthread_mutex_lock(&g_init_lock);
        set_init_error("no JavaVM/JNIEnv available");
        pthread_mutex_unlock(&g_init_lock);
        return 0;
    }
    pthread_mutex_lock(&g_init_lock);
    if (!g_init_attempted) {
        g_init_attempted = 1;
        do_init(env);
    }
    int ok = g_init_ok;
    pthread_mutex_unlock(&g_init_lock);
    return ok;
}

extern "C" const char *adh_javahook_last_error(void) {
    return g_init_error;
}

extern "C" jobject adh_javahook_hook(JNIEnv *env, jobject target_method,
                                     jobject hooker_object, jobject callback_method) {
    if (!g_init_ok || !env || !target_method || !hooker_object || !callback_method) return nullptr;
    return lsplant::Hook(env, target_method, hooker_object, callback_method);
}

extern "C" int adh_javahook_unhook(JNIEnv *env, jobject target_method) {
    if (!g_init_ok || !env || !target_method) return 0;
    return lsplant::UnHook(env, target_method) ? 1 : 0;
}

extern "C" int adh_javahook_is_hooked(JNIEnv *env, jobject method) {
    if (!env || !method) return 0;
    return lsplant::IsHooked(env, method) ? 1 : 0;
}

// Compute a Dalvik method shorty (return-type char + param-type chars) from a reflected
// Method/Constructor via JNI. Used when the ROM's libart.so does not export
// art::GetMethodShorty (ColorOS/Android 15+ strips that internal-linkage symbol) — LSPlant's
// patched art_method.hpp calls this fallback. Shorty chars: V/Z/B/C/S/I/J/F/D for primitives,
// L for any reference/array. Returns a pointer valid until the next call on the same thread.
static char adh_shorty_char(JNIEnv *env, jclass cls) {
    jclass cClass = env->FindClass("java/lang/Class");
    jmethodID isPrim = env->GetMethodID(cClass, "isPrimitive", "()Z");
    char r = 'L';
    if (env->CallBooleanMethod(cls, isPrim)) {
        jmethodID getName = env->GetMethodID(cClass, "getName", "()Ljava/lang/String;");
        jstring nm = (jstring)env->CallObjectMethod(cls, getName);
        const char *s = nm ? env->GetStringUTFChars(nm, nullptr) : nullptr;
        if (s) {
            if (!strcmp(s, "int")) r = 'I';        else if (!strcmp(s, "boolean")) r = 'Z';
            else if (!strcmp(s, "byte")) r = 'B';  else if (!strcmp(s, "char")) r = 'C';
            else if (!strcmp(s, "short")) r = 'S'; else if (!strcmp(s, "long")) r = 'J';
            else if (!strcmp(s, "float")) r = 'F'; else if (!strcmp(s, "double")) r = 'D';
            else if (!strcmp(s, "void")) r = 'V';
            env->ReleaseStringUTFChars(nm, s);
        }
        if (nm) env->DeleteLocalRef(nm);
    }
    env->DeleteLocalRef(cClass);
    return r;
}

extern "C" const char *adh_compute_shorty(JNIEnv *env, jobject method) {
    static thread_local std::string shorty;
    shorty.clear();
    jclass cMethod = env->FindClass("java/lang/reflect/Method");
    jclass cExec = env->FindClass("java/lang/reflect/Executable");
    char rc = 'V';                                   // constructors: void return
    if (env->IsInstanceOf(method, cMethod)) {
        jmethodID getRet = env->GetMethodID(cMethod, "getReturnType", "()Ljava/lang/Class;");
        jobject rt = env->CallObjectMethod(method, getRet);
        if (rt) {
            rc = adh_shorty_char(env, (jclass)rt);
            env->DeleteLocalRef(rt);
        }
    }
    shorty.push_back(rc);
    jmethodID getParams = env->GetMethodID(cExec, "getParameterTypes", "()[Ljava/lang/Class;");
    jobjectArray params = (jobjectArray)env->CallObjectMethod(method, getParams);
    jsize n = params ? env->GetArrayLength(params) : 0;
    for (jsize i = 0; i < n; i++) {
        jobject p = env->GetObjectArrayElement(params, i);
        if (p) {
            shorty.push_back(adh_shorty_char(env, (jclass)p));
            env->DeleteLocalRef(p);
        }
    }
    if (params) env->DeleteLocalRef(params);
    env->DeleteLocalRef(cMethod);
    env->DeleteLocalRef(cExec);
    LLOGI("computed shorty via reflection: \"%s\"", shorty.c_str());
    return shorty.c_str();
}

// ---- embedded bridge dex loader + multi-hook registry ---------------------------------
#define ADH_JAVA_MAX_HOOKS ADH_JAVA_HOOK_MAX   // shared with agent_main.c through the header

struct JavaHookContext {
    uint64_t controller_epoch;
    uint64_t generation;
    int id;
    int owner;
    int active;                 // 0 free, 1 active, 2 reserved
    int used;                   // retired slots are never reused
    int patched;                // LSPlant hook remains installed (soft unhook / reuse)
    jobject target_method;      // global ref to java.lang.reflect.Method
    jobject backup_method;      // global ref returned by LSPlant
    jobject bridge;             // global ref to AdhJavaHookBridge
    bool is_static;
    bool is_ctor;                 // constructor hook (args[0] is the new object)
    int64_t installed_at_ms;
    std::string class_loader;
    std::string target_name;
};

static JavaHookContext g_java_hooks[ADH_JAVA_MAX_HOOKS];
static uint64_t g_next_java_hook_generation = 0;
static pthread_mutex_t g_java_hooks_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_install_lock;
static pthread_once_t g_install_once = PTHREAD_ONCE_INIT;

static void init_install_lock(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_install_lock, &attr);
    pthread_mutexattr_destroy(&attr);
}

extern "C" void adh_javahook_install_lock(void) {
    pthread_once(&g_install_once, init_install_lock);
    pthread_mutex_lock(&g_install_lock);
}

extern "C" void adh_javahook_install_unlock(void) {
    pthread_once(&g_install_once, init_install_lock);
    pthread_mutex_unlock(&g_install_lock);
}
static int g_next_java_hook_id = 1;

static jclass g_bridge_class = nullptr;
static jobject g_bridge_loader = nullptr;
static void *g_bridge_dex_mem = nullptr;
static jfieldID g_bridge_backup = nullptr;
static jfieldID g_bridge_is_static = nullptr;
static jfieldID g_bridge_is_ctor = nullptr;
static jfieldID g_bridge_capture_stack = nullptr;
static jfieldID g_bridge_last_stack = nullptr;
static jfieldID g_bridge_hook_id = nullptr;
static jfieldID g_bridge_hits = nullptr;
static jfieldID g_bridge_first_hit_ms = nullptr;
static jfieldID g_bridge_last_this = nullptr;
static jfieldID g_bridge_last_arg = nullptr;
static jfieldID g_bridge_last_return = nullptr;
static jfieldID g_bridge_last_error = nullptr;
static jfieldID g_bridge_target = nullptr;
static jfieldID g_bridge_skip_original = nullptr;
static jfieldID g_bridge_override_return = nullptr;
static jfieldID g_bridge_ready = nullptr;
static jfieldID g_bridge_active = nullptr;static jfieldID g_bridge_arg_index = nullptr;
static jfieldID g_bridge_arg_value = nullptr;
static jfieldID g_bridge_silent = nullptr;
static jfieldID g_bridge_crypto = nullptr;
static jfieldID g_bridge_controller_epoch = nullptr;
static jfieldID g_bridge_event_filter = nullptr;
static jfieldID g_bridge_max_events = nullptr;
static jfieldID g_bridge_throttle_ms = nullptr;
static jfieldID g_bridge_emitted_events = nullptr;
static jfieldID g_bridge_filtered_events = nullptr;
static jfieldID g_bridge_limited_events = nullptr;
static jfieldID g_bridge_throttled_events = nullptr;
static jfieldID g_bridge_last_emit_ms = nullptr;
static jmethodID g_bridge_set_enabled = nullptr;
static jmethodID g_bridge_clear_crypto = nullptr;

static int set_bridge_enabled(JNIEnv *env, jobject bridge, int enabled) {
    if (!env || !bridge || !g_bridge_set_enabled) return 0;
    env->CallVoidMethod(bridge, g_bridge_set_enabled, enabled ? JNI_TRUE : JNI_FALSE);
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return 0; }
    return 1;
}

static std::string jstring_to_utf(JNIEnv *env, jstring value) {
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

static bool java_hook_snapshot(int hook_id, uint64_t *epoch_out, uint64_t *gen_out) {
    if (hook_id <= 0) return false;
    bool ok = false;
    uint64_t epoch = 0, gen = 0;
    pthread_mutex_lock(&g_java_hooks_lock);
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; i++) {
        const JavaHookContext &hook = g_java_hooks[i];
        if (hook.id == hook_id && hook.active == 1) {
            epoch = hook.controller_epoch;
            gen = hook.generation;
            ok = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (!ok || !adh_controller_epoch_active(epoch)) return false;
    if (epoch_out) *epoch_out = epoch;
    if (gen_out) *gen_out = gen;
    return true;
}

static bool java_hook_still_valid(int hook_id, uint64_t epoch, uint64_t gen) {
    if (hook_id <= 0 || !adh_controller_epoch_active(epoch)) return false;
    bool ok = false;
    pthread_mutex_lock(&g_java_hooks_lock);
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; i++) {
        const JavaHookContext &hook = g_java_hooks[i];
        if (hook.id == hook_id && hook.active == 1 &&
            hook.controller_epoch == epoch && hook.generation == gen) {
            ok = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    return ok && adh_controller_epoch_active(epoch);
}

static void JNICALL adh_java_hook_native_report(JNIEnv *env, jclass, jint hook_id,
                                                jstring target, jstring self, jstring arg,
                                                jstring result, jstring error,
                                                jstring stack) {
    uint64_t epoch = 0, gen = 0;
    if (!java_hook_snapshot((int)hook_id, &epoch, &gen)) return;
    std::string target_s = json_escape(jstring_to_utf(env, target));
    std::string self_s = json_escape(jstring_to_utf(env, self));
    std::string arg_s = json_escape(jstring_to_utf(env, arg));
    std::string result_s = json_escape(jstring_to_utf(env, result));
    std::string error_s = json_escape(jstring_to_utf(env, error));
    std::string stack_raw = jstring_to_utf(env, stack);
    // The Java side already bounds the chain; cap again so one long class name cannot bloat the
    // capture ring, and only emit the field when there IS a chain (opt-in per hook).
    if (stack_raw.size() > 700) stack_raw = stack_raw.substr(0, 700) + "...";
    std::string stack_s = json_escape(stack_raw);
    long tid = (long)syscall(SYS_gettid);
    char tname[16] = {0};
    if (prctl(PR_GET_NAME, (unsigned long)tname, 0, 0, 0) != 0) tname[0] = '\0';
    tname[sizeof(tname) - 1] = '\0';
    std::string thread_s = json_escape(tname);
    std::string json = "{\"hookId\":" + std::to_string((int)hook_id) +
                       ",\"tid\":" + std::to_string(tid) +
                       ",\"target\":\"" + target_s + "\"";
    if (!thread_s.empty()) json += ",\"thread\":\"" + thread_s + "\"";
    if (!self_s.empty()) json += ",\"this\":\"" + self_s + "\"";
    json += ",\"arg\":\"" + arg_s + "\"" +
            ",\"ret\":\"" + result_s + "\"" +
            ",\"error\":\"" + error_s + "\"";
    if (!stack_s.empty()) json += ",\"stack\":\"" + stack_s + "\"";
    json += "}";
    if (!java_hook_still_valid((int)hook_id, epoch, gen)) return;
    adh_capture_push_text("JAVA_HOOK", json.c_str());
}

static void JNICALL adh_java_hook_native_blob(JNIEnv *env, jclass, jint hook_id,
                                              jstring blob_id, jbyteArray data, jint total_length) {
    uint64_t epoch = 0, gen = 0;
    if (!env || !blob_id || !data || !java_hook_snapshot((int)hook_id, &epoch, &gen)) return;
    std::string id_s = jstring_to_utf(env, blob_id);
    if (id_s.empty() || id_s.size() > 64) return;
    jsize arr_len = env->GetArrayLength(data);
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return; }
    if (arr_len <= 0) return;
    constexpr jsize kMaxBlobBytes = 256 * 1024;
    constexpr jsize kChunkBytes = 12288;
    jsize capture_len = arr_len < kMaxBlobBytes ? arr_len : kMaxBlobBytes;
    int orig_total = total_length >= capture_len ? (int)total_length : (int)capture_len;
    int total_chunks = (int)((capture_len + kChunkBytes - 1) / kChunkBytes);
    std::vector<unsigned char> chunk((size_t)kChunkBytes);
    for (int idx = 0; idx < total_chunks; idx++) {
        if (!java_hook_still_valid((int)hook_id, epoch, gen)) return;
        jsize off = (jsize)idx * kChunkBytes;
        jsize n = capture_len - off;
        if (n > kChunkBytes) n = kChunkBytes;
        env->GetByteArrayRegion(data, off, n, reinterpret_cast<jbyte *>(chunk.data()));
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return; }
        char path[160];
        snprintf(path, sizeof(path), "%s|%d|%d|%d|%d|%d",
                 id_s.c_str(), idx, total_chunks, orig_total, (int)capture_len, (int)hook_id);
        adh_capture_push_blob("JAVA_HOOK_BLOB", path, chunk.data(), (int)n);
    }
}

static void JNICALL adh_java_crypto_native(JNIEnv *env, jclass, jint hook_id, jstring target,
                                           jstring algo, jstring op, jbyteArray key, jbyteArray iv,
                                           jbyteArray in, jbyteArray out) {
    // Never copy an unbounded mutable bridge target. Long/absent origin stays explicitly unknown.
    const bool too_long = !target || env->GetStringLength(target) > 768;
    const std::string origin = too_long ? std::string() : jstring_to_utf(env, target);
    adh_capture_java_origin(env, algo, op, key, iv, in, out, origin.c_str(), hook_id, too_long ? 1 : 0);
}

static void JNICALL adh_java_jca_native(JNIEnv *env,jclass,jint hook_id,jstring target,jstring algo,jstring op,
    jbyteArray key,jbyteArray iv,jbyteArray input,jbyteArray output,jbyteArray aad,
    jlong object_id,jlong flow_id,jlong total,jlong output_total,jlong aad_total,
    jint updates,jint aad_updates,jint flags,jint key_total,jint iv_total,jint family) {
    if(object_id<=0||flow_id<=0||total<0||output_total<0||aad_total<0||updates<0||aad_updates<0||key_total<0||iv_total<0||family<1||family>3||(flags&~2047))return;
    bool cut=!target||env->GetStringLength(target)>768;
    std::string origin=cut?std::string():jstring_to_utf(env,target);
    AdhJcaEvidence evidence{(uint64_t)object_id,(uint64_t)flow_id,(uint64_t)total,(uint64_t)output_total,(uint64_t)aad_total,
        updates,aad_updates,flags,key_total,iv_total,family,key!=nullptr,iv!=nullptr};
    adh_capture_java_chain(env,algo,op,key,iv,input,output,aad,origin.c_str(),hook_id,cut?1:0,&evidence);
}

static std::string pending_exception_text(JNIEnv *env) {
    if (!env || !adh_jni_exception_check(env)) return "";
    jthrowable throwable = env->ExceptionOccurred();
    adh_jni_exception_clear(env);
    if (!throwable) return "unknown Java exception";
    jclass throwable_class = env->FindClass("java/lang/Throwable");
    jmethodID to_string = throwable_class ? env->GetMethodID(throwable_class, "toString", "()Ljava/lang/String;") : nullptr;
    jstring text = to_string ? (jstring)env->CallObjectMethod(throwable, to_string) : nullptr;
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); text = nullptr; }
    std::string result = text ? jstring_to_utf(env, text) : std::string();
    if (text) env->DeleteLocalRef(text);
    env->DeleteLocalRef(throwable);
    return result.empty() ? "unknown Java exception" : result;
}
static jclass load_bridge_class(JNIEnv *env, std::string &error) {
    if (g_bridge_class) return g_bridge_class;

    jobject app_loader = adh_jni_app_class_loader(env);
    if (!app_loader) {
        error = "no app ClassLoader available for Java hook bridge";
        return nullptr;
    }

    // A real DexClassLoader with a persistent dex path is visible to LSPlant's generated
    // child loader. Anonymous in-memory DexFile classes were not resolvable by name in the
    // generated class on ColorOS, so materialize the tiny bridge dex in the app code cache.
    jclass activity_thread_class = env->FindClass("android/app/ActivityThread");
    jmethodID current_application = activity_thread_class ? env->GetStaticMethodID(
        activity_thread_class, "currentApplication", "()Landroid/app/Application;") : nullptr;
    jobject app = current_application ? env->CallStaticObjectMethod(activity_thread_class, current_application) : nullptr;
    jclass context_class = env->FindClass("android/content/Context");
    jmethodID get_code_cache_dir = context_class ? env->GetMethodID(
        context_class, "getCodeCacheDir", "()Ljava/io/File;") : nullptr;
    jobject code_cache_dir = (app && get_code_cache_dir) ? env->CallObjectMethod(app, get_code_cache_dir) : nullptr;
    jclass file_class = env->FindClass("java/io/File");
    jmethodID get_absolute_path = file_class ? env->GetMethodID(file_class, "getAbsolutePath", "()Ljava/lang/String;") : nullptr;
    jstring dir_path_j = (code_cache_dir && get_absolute_path) ? (jstring)env->CallObjectMethod(code_cache_dir, get_absolute_path) : nullptr;
    std::string code_cache_dir_path = jstring_to_utf(env, dir_path_j);
    if (code_cache_dir_path.empty()) {
        std::string detail = pending_exception_text(env);
        error = "cannot resolve app code cache directory" + (detail.empty() ? std::string() : ": " + detail);
        return nullptr;
    }
    // DEX header signature is the content SHA-1. Keep every version on its own inode;
    // another app process may still have the previous DEX mapped read-only.
    static const char hex[] = "0123456789abcdef";
    std::string digest;
    for (size_t i = 12; i < 32; ++i) {
        unsigned char b = ADH_JAVA_HOOK_BRIDGE_DEX[i];
        digest += hex[b >> 4]; digest += hex[b & 15];
    }
    std::string bridge_dex_path = code_cache_dir_path + "/adh_bridge_" + digest + ".dex";
    struct stat existing{};
    if (lstat(bridge_dex_path.c_str(), &existing) != 0 || !S_ISREG(existing.st_mode) ||
        existing.st_size != (off_t)ADH_JAVA_HOOK_BRIDGE_DEX_SIZE || (existing.st_mode & 0222)) {
        static unsigned long sequence = 0;
        std::string temporary = code_cache_dir_path + "/adh_bridge." + std::to_string((long)syscall(SYS_getpid)) +
            "." + std::to_string((long)syscall(SYS_gettid)) + "." +
            std::to_string(__atomic_add_fetch(&sequence, 1, __ATOMIC_RELAXED)) + ".tmp";
        int dex_fd = open(temporary.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (dex_fd < 0) { error = "failed to create unique bridge dex temporary file"; return nullptr; }
        size_t done = 0;
        while (done < ADH_JAVA_HOOK_BRIDGE_DEX_SIZE) {
            ssize_t n = write(dex_fd, ADH_JAVA_HOOK_BRIDGE_DEX + done, ADH_JAVA_HOOK_BRIDGE_DEX_SIZE - done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            done += (size_t)n;
        }
        // Android 14+ requires read-only mode BEFORE the path becomes loadable.
        bool ok = done == ADH_JAVA_HOOK_BRIDGE_DEX_SIZE && fsync(dex_fd) == 0 && fchmod(dex_fd, 0444) == 0;
        if (close(dex_fd) != 0) ok = false;
        if (!ok || rename(temporary.c_str(), bridge_dex_path.c_str()) != 0) {
            unlink(temporary.c_str());
            error = "failed to atomically publish read-only embedded bridge dex";
            return nullptr;
        }
    }

    jclass dex_loader_class = env->FindClass("dalvik/system/DexClassLoader");
    if (!dex_loader_class) {
        error = "cannot find dalvik.system.DexClassLoader: " + pending_exception_text(env);
        return nullptr;
    }
    jmethodID dex_loader_ctor = env->GetMethodID(
        dex_loader_class, "<init>",
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V");
    if (!dex_loader_ctor) {
        error = "cannot find DexClassLoader constructor: " + pending_exception_text(env);
        return nullptr;
    }
    jstring bridge_dex_path_j = env->NewStringUTF(bridge_dex_path.c_str());
    jstring code_cache_dir_path_j = env->NewStringUTF(code_cache_dir_path.c_str());
    jobject bridge_loader = env->NewObject(
        dex_loader_class, dex_loader_ctor,
        bridge_dex_path_j, code_cache_dir_path_j, nullptr, app_loader);
    if (adh_jni_exception_check(env)) {
        error = "failed to create bridge DexClassLoader: " + pending_exception_text(env);
        return nullptr;
    }
    if (!bridge_loader) {
        error = "failed to create bridge DexClassLoader: unknown failure";
        return nullptr;
    }
    jclass class_loader_class = env->FindClass("java/lang/ClassLoader");
    jmethodID load_class = class_loader_class ? env->GetMethodID(
        class_loader_class, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;") : nullptr;
    jstring class_name = env->NewStringUTF("com.adh.agent.AdhJavaHookBridge");
    jclass bridge_class = load_class ? (jclass)env->CallObjectMethod(bridge_loader, load_class, class_name) : nullptr;
    if (!bridge_class) {
        std::string detail = pending_exception_text(env);
        error = "failed to load AdhJavaHookBridge from code-cache dex" + (detail.empty() ? std::string() : ": " + detail);
        return nullptr;
    }
    {
        jclass class_class = env->FindClass("java/lang/Class");
        jmethodID get_loader = env->GetMethodID(class_class, "getClassLoader", "()Ljava/lang/ClassLoader;");
        jobject actual_loader = get_loader ? env->CallObjectMethod(bridge_class, get_loader) : nullptr;
        jclass object_class = env->FindClass("java/lang/Object");
        jmethodID to_string = env->GetMethodID(object_class, "toString", "()Ljava/lang/String;");
        jstring loader_text = (actual_loader && to_string) ? (jstring)env->CallObjectMethod(actual_loader, to_string) : nullptr;
        const char *loader_chars = loader_text ? env->GetStringUTFChars(loader_text, nullptr) : nullptr;
        LLOGI("bridge classloader=%s", loader_chars ? loader_chars : "(none)");
        if (loader_chars) env->ReleaseStringUTFChars(loader_text, loader_chars);
        if (loader_text) env->DeleteLocalRef(loader_text);
        if (actual_loader) {
            jclass loader_class = env->FindClass("java/lang/ClassLoader");
            jmethodID load_class = env->GetMethodID(loader_class, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
            jstring bridge_name = env->NewStringUTF("com.adh.agent.AdhJavaHookBridge");
            jobject found = load_class ? env->CallObjectMethod(actual_loader, load_class, bridge_name) : nullptr;
            LLOGI("bridge self-resolve=%s", found ? "ok" : "FAIL");
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
            if (found) env->DeleteLocalRef(found);
            env->DeleteLocalRef(bridge_name);
        }
    }

    JNINativeMethod natives[6] = {
        {
            const_cast<char *>("nativeReport"),
            const_cast<char *>("(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"),
            reinterpret_cast<void *>(adh_java_hook_native_report),
        },
        {
            const_cast<char *>("nativeBlob"),
            const_cast<char *>("(ILjava/lang/String;[BI)V"),
            reinterpret_cast<void *>(adh_java_hook_native_blob),
        },
        {
            const_cast<char *>("nativeCrypto"),
            const_cast<char *>("(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;[B[B[B[B)V"),
            reinterpret_cast<void *>(adh_java_crypto_native),
        },
        {const_cast<char*>("nativeJca"),const_cast<char*>("(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;[B[B[B[B[BJJJJJIIIIII)V"),reinterpret_cast<void*>(adh_java_jca_native)},
        {const_cast<char*>("nativeJcaGeneration"),const_cast<char*>("(I)J"),reinterpret_cast<void*>(+[](JNIEnv*,jclass,jint family)->jlong{return (jlong)adh_java_crypto_jca_generation(family);})},
        {const_cast<char*>("nativeControllerActive"),const_cast<char*>("(J)Z"),
         reinterpret_cast<void*>(+[](JNIEnv*,jclass,jlong epoch)->jboolean{return adh_controller_epoch_active((uint64_t)epoch)?JNI_TRUE:JNI_FALSE;})},
    };
    if (env->RegisterNatives(bridge_class, natives, 6) != JNI_OK) {
        error = "failed to register AdhJavaHookBridge.nativeReport";
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        return nullptr;
    }

    g_bridge_backup = env->GetFieldID(bridge_class, "backup", "Ljava/lang/reflect/Method;");
    g_bridge_is_static = env->GetFieldID(bridge_class, "isStatic", "Z");
    g_bridge_is_ctor = env->GetFieldID(bridge_class, "isConstructor", "Z");
    g_bridge_hook_id = env->GetFieldID(bridge_class, "hookId", "I");
    g_bridge_hits = env->GetFieldID(bridge_class, "hits", "I");
    g_bridge_first_hit_ms = env->GetFieldID(bridge_class, "firstHitMs", "J");
    g_bridge_last_this = env->GetFieldID(bridge_class, "lastThis", "Ljava/lang/String;");
    g_bridge_last_arg = env->GetFieldID(bridge_class, "lastArg", "Ljava/lang/String;");
    g_bridge_last_return = env->GetFieldID(bridge_class, "lastReturn", "Ljava/lang/String;");
    g_bridge_last_error = env->GetFieldID(bridge_class, "lastError", "Ljava/lang/String;");
    g_bridge_capture_stack = env->GetFieldID(bridge_class, "captureStack", "Z");
    g_bridge_last_stack = env->GetFieldID(bridge_class, "lastStack", "Ljava/lang/String;");
    g_bridge_target = env->GetFieldID(bridge_class, "target", "Ljava/lang/String;");
    g_bridge_skip_original = env->GetFieldID(bridge_class, "skipOriginal", "Z");
    g_bridge_override_return = env->GetFieldID(bridge_class, "overrideReturn", "Ljava/lang/String;");
    g_bridge_ready = env->GetFieldID(bridge_class, "ready", "Z");
    g_bridge_active = env->GetFieldID(bridge_class, "active", "Z");    g_bridge_arg_index = env->GetFieldID(bridge_class, "argIndex", "I");
    g_bridge_arg_value = env->GetFieldID(bridge_class, "argValue", "Ljava/lang/String;");
    g_bridge_silent = env->GetFieldID(bridge_class, "silent", "Z");
    g_bridge_crypto = env->GetFieldID(bridge_class, "cryptoMode", "I");
    g_bridge_controller_epoch = env->GetFieldID(bridge_class,"controllerEpoch","J");
    g_bridge_event_filter = env->GetFieldID(bridge_class, "eventFilter", "Ljava/lang/String;");
    g_bridge_max_events = env->GetFieldID(bridge_class, "maxEvents", "I");
    g_bridge_throttle_ms = env->GetFieldID(bridge_class, "throttleMs", "I");
    g_bridge_emitted_events = env->GetFieldID(bridge_class, "emittedEvents", "I");
    g_bridge_filtered_events = env->GetFieldID(bridge_class, "filteredEvents", "I");
    g_bridge_limited_events = env->GetFieldID(bridge_class, "limitedEvents", "I");
    g_bridge_throttled_events = env->GetFieldID(bridge_class, "throttledEvents", "I");
    g_bridge_last_emit_ms = env->GetFieldID(bridge_class, "lastEmitMs", "J");
    g_bridge_set_enabled = env->GetMethodID(bridge_class, "setEnabled", "(Z)V");
    g_bridge_clear_crypto = env->GetStaticMethodID(bridge_class, "clearCryptoMemo", "()V");
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);

    if (!g_bridge_backup || !g_bridge_is_static || !g_bridge_is_ctor || !g_bridge_hook_id ||
        !g_bridge_hits || !g_bridge_first_hit_ms || !g_bridge_last_this || !g_bridge_last_arg || !g_bridge_last_return || !g_bridge_last_error ||
        !g_bridge_capture_stack || !g_bridge_last_stack || !g_bridge_controller_epoch ||
        !g_bridge_event_filter || !g_bridge_max_events || !g_bridge_throttle_ms ||
        !g_bridge_emitted_events || !g_bridge_filtered_events || !g_bridge_limited_events || !g_bridge_throttled_events || !g_bridge_last_emit_ms ||
        !g_bridge_target || !g_bridge_skip_original || !g_bridge_override_return || !g_bridge_arg_index || !g_bridge_arg_value || !g_bridge_silent || !g_bridge_crypto || !g_bridge_ready || !g_bridge_active || !g_bridge_set_enabled || !g_bridge_clear_crypto) {
        env->DeleteLocalRef(bridge_class);
        env->DeleteLocalRef(bridge_loader);
        error = "AdhJavaHookBridge fields are missing";
        return nullptr;
    }
    jclass global_class = (jclass)env->NewGlobalRef(bridge_class);
    jobject global_loader = env->NewGlobalRef(bridge_loader);
    env->DeleteLocalRef(bridge_class);
    env->DeleteLocalRef(bridge_loader);
    if (!global_class || !global_loader) {
        if (global_class) env->DeleteGlobalRef(global_class);
        if (global_loader) env->DeleteGlobalRef(global_loader);
        error = "failed to retain AdhJavaHookBridge global references";
        return nullptr;
    }
    g_bridge_class = global_class;
    g_bridge_loader = global_loader;
    LLOGI("loaded embedded AdhJavaHookBridge with native event reporting");
    return g_bridge_class;
}

static jobject create_bridge_object(JNIEnv *env, int hook_id, std::string &error) {
    jclass bridge_class = load_bridge_class(env, error);
    if (!bridge_class) return nullptr;
    jmethodID ctor = env->GetMethodID(bridge_class, "<init>", "()V");
    jobject local = ctor ? env->NewObject(bridge_class, ctor) : nullptr;
    if (!local) {
        error = "failed to create AdhJavaHookBridge instance";
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        return nullptr;
    }
    env->SetIntField(local, g_bridge_hook_id, hook_id);
    env->SetLongField(local,g_bridge_controller_epoch,(jlong)adh_controller_current_epoch());
    jobject global = env->NewGlobalRef(local);
    env->DeleteLocalRef(local);
    if (!global) {
        error = "failed to retain AdhJavaHookBridge instance";
        return nullptr;
    }
    return global;
}

// ---- target lookup / multi-hook state --------------------------------------------------
// Initialize the class before LSPlant replaces its entry point. ClassLoader.loadClass only
// resolves it, so a static method is still on the resolution trampoline. This ROM then
// publishes that trampoline from MarkVisiblyInitialized (the SetStatus call at +1664) and
// the process jumps into the gap between the zygote GC bitmaps. XposedHelpers.findAndHookMethod
// uses Class.forName(..., true, loader), which finishes initialization first.
static jclass load_app_class(JNIEnv *env, const std::string &class_name, std::string &error) {
    char find_error[512] = "";
    jclass target_class = adh_jni_find_class(env, class_name.c_str(), 1, nullptr, nullptr, 0,
                                             find_error, sizeof(find_error));
    if (!target_class) {
        error = find_error[0] ? find_error : ("target class not initialized: " + class_name);
        return nullptr;
    }
    return target_class;
}

static bool method_inspect_modifiers(JNIEnv *env, jobject method, bool &is_static, bool &is_abstract, std::string &error) {
    jclass method_class = env->FindClass("java/lang/reflect/Method");
    jclass modifier_class = env->FindClass("java/lang/reflect/Modifier");
    jmethodID get_modifiers = method_class ? env->GetMethodID(method_class, "getModifiers", "()I") : nullptr;
    jmethodID is_static_method = modifier_class ? env->GetStaticMethodID(modifier_class, "isStatic", "(I)Z") : nullptr;
    jmethodID is_abstract_method = modifier_class ? env->GetStaticMethodID(modifier_class, "isAbstract", "(I)Z") : nullptr;
    if (!get_modifiers || !is_static_method || !is_abstract_method) {
        if (method_class) env->DeleteLocalRef(method_class);
        if (modifier_class) env->DeleteLocalRef(modifier_class);
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        error = "failed to inspect target method modifiers";
        return false;
    }
    jint modifiers = env->CallIntMethod(method, get_modifiers);
    is_static = env->CallStaticBooleanMethod(modifier_class, is_static_method, modifiers) == JNI_TRUE;
    is_abstract = env->CallStaticBooleanMethod(modifier_class, is_abstract_method, modifiers) == JNI_TRUE;
    env->DeleteLocalRef(method_class);
    env->DeleteLocalRef(modifier_class);
    return true;
}

// Scan one class's declared members for an exact (name, parameter-types) match. `member_get_name`
// is null for constructors (their "name" is the class and cannot distinguish overloads), and
// `wanted_name` is the requested method name. The name check is mandatory: matching on parameter
// types alone would happily hook a same-arity sibling method.
static jobject scan_declared_members(JNIEnv *env, jclass cls, jmethodID collect, jmethodID get_params,
                                     jmethodID member_get_name, const char *wanted_name,
                                     jmethodID class_get_name, jmethodID set_accessible,
                                     const std::vector<std::string> &wanted, int *matches) {
    jobjectArray members = (jobjectArray)env->CallObjectMethod(cls, collect);
    if (!members) { if (adh_jni_exception_check(env)) adh_jni_exception_clear(env); return nullptr; }
    jmethodID method_is_bridge = nullptr;
    jmethodID method_is_synthetic = nullptr;
    if (member_get_name) {
        jclass mcls = env->FindClass("java/lang/reflect/Method");
        if (mcls) {
            method_is_bridge = env->GetMethodID(mcls, "isBridge", "()Z");
            method_is_synthetic = env->GetMethodID(mcls, "isSynthetic", "()Z");
            env->DeleteLocalRef(mcls);
        }
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    }
    jobject concrete_found = nullptr;
    int concrete_matches = 0;
    jobject bridge_found = nullptr;
    int bridge_matches = 0;
    jsize count = env->GetArrayLength(members);
    for (jsize i = 0; i < count; i++) {
        jobject member = env->GetObjectArrayElement(members, i);
        if (!member) continue;
        if (member_get_name) {
            jstring jname = (jstring)env->CallObjectMethod(member, member_get_name);
            const char *chars = jname ? env->GetStringUTFChars(jname, nullptr) : nullptr;
            bool name_ok = chars && wanted_name && strcmp(chars, wanted_name) == 0;
            if (chars) env->ReleaseStringUTFChars(jname, chars);
            if (jname) env->DeleteLocalRef(jname);
            if (!name_ok) { env->DeleteLocalRef(member); continue; }
        }
        jobjectArray parameter_types = (jobjectArray)env->CallObjectMethod(member, get_params);
        jsize parameter_count = parameter_types ? env->GetArrayLength(parameter_types) : 0;
        bool params_ok = parameter_count == (jsize)wanted.size();
        for (jsize j = 0; params_ok && j < parameter_count; j++) {
            jclass parameter_class = (jclass)env->GetObjectArrayElement(parameter_types, j);
            jstring parameter_name = parameter_class ? (jstring)env->CallObjectMethod(parameter_class, class_get_name) : nullptr;
            const char *parameter_chars = parameter_name ? env->GetStringUTFChars(parameter_name, nullptr) : nullptr;
            std::string actual = parameter_chars ? parameter_chars : "";
            if (parameter_chars) env->ReleaseStringUTFChars(parameter_name, parameter_chars);
            if (parameter_name) env->DeleteLocalRef(parameter_name);
            if (parameter_class) env->DeleteLocalRef(parameter_class);
            if (normalize_type(actual) != wanted[(size_t)j]) params_ok = false;
        }
        if (parameter_types) env->DeleteLocalRef(parameter_types);
        if (params_ok) {
            if (set_accessible) env->CallVoidMethod(member, set_accessible, JNI_TRUE);
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
            bool is_bridge = false;
            if (method_is_bridge) {
                is_bridge = env->CallBooleanMethod(member, method_is_bridge) == JNI_TRUE;
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); is_bridge = false; }
            }
            if (!is_bridge && method_is_synthetic) {
                is_bridge = env->CallBooleanMethod(member, method_is_synthetic) == JNI_TRUE;
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); is_bridge = false; }
            }
            if (is_bridge) {
                if (!bridge_found) bridge_found = (jobject)env->NewLocalRef(member);
                bridge_matches++;
            } else {
                if (!concrete_found) concrete_found = (jobject)env->NewLocalRef(member);
                concrete_matches++;
            }
        }
        env->DeleteLocalRef(member);
    }
    env->DeleteLocalRef(members);
    if (concrete_matches > 0) {
        if (bridge_found) env->DeleteLocalRef(bridge_found);
        *matches += concrete_matches;
        return concrete_found;
    }
    *matches += bridge_matches;
    return bridge_found;
}
static jobject find_target_method(JNIEnv *env, jclass target_class, const std::string &class_name,
                                  const std::string &method_name, const std::string &params,
                                  std::string &signature, std::string &error) {
    std::vector<std::string> wanted = split_params(params);
    const bool want_ctor = method_name == "<init>" || method_name == "constructor";
    jclass class_class = env->FindClass("java/lang/Class");
    jmethodID get_declared_methods = env->GetMethodID(class_class, "getDeclaredMethods",
                                                      "()[Ljava/lang/reflect/Method;");
    jmethodID get_declared_ctors = env->GetMethodID(class_class, "getDeclaredConstructors",
                                                    "()[Ljava/lang/reflect/Constructor;");
    jmethodID get_super = env->GetMethodID(class_class, "getSuperclass", "()Ljava/lang/Class;");
    jmethodID get_name = env->GetMethodID(class_class, "getName", "()Ljava/lang/String;");
    jclass method_class = env->FindClass("java/lang/reflect/Method");
    jmethodID method_get_params = env->GetMethodID(method_class, "getParameterTypes",
                                                   "()[Ljava/lang/Class;");
    jmethodID method_get_name = env->GetMethodID(method_class, "getName", "()Ljava/lang/String;");
    jmethodID method_set_accessible = env->GetMethodID(method_class, "setAccessible", "(Z)V");
    jclass ctor_class = env->FindClass("java/lang/reflect/Constructor");
    jmethodID ctor_get_params = env->GetMethodID(ctor_class, "getParameterTypes",
                                                 "()[Ljava/lang/Class;");
    jmethodID ctor_set_accessible = env->GetMethodID(ctor_class, "setAccessible", "(Z)V");
    if (!get_declared_methods || !get_declared_ctors || !get_super || !get_name ||
        !method_get_params || !method_get_name || !ctor_get_params) {
        if (class_class) env->DeleteLocalRef(class_class);
        if (method_class) env->DeleteLocalRef(method_class);
        if (ctor_class) env->DeleteLocalRef(ctor_class);
        error = "reflection methods unavailable";
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        return nullptr;
    }

    jobject found = nullptr;
    int matches = 0;
    std::string declaring = class_name;
    if (want_ctor) {
        found = scan_declared_members(env, target_class, get_declared_ctors, ctor_get_params,
                                      nullptr, nullptr, get_name, ctor_set_accessible, wanted, &matches);
    } else {
        jclass cursor = (jclass)env->NewLocalRef(target_class);
        for (int depth = 0; cursor && depth < 10 && !found; depth++) {
            found = scan_declared_members(env, cursor, get_declared_methods, method_get_params,
                                          method_get_name, method_name.c_str(), get_name,
                                          method_set_accessible, wanted, &matches);
            if (found) {
                jstring jname = (jstring)env->CallObjectMethod(cursor, get_name);
                const char *chars = jname ? env->GetStringUTFChars(jname, nullptr) : nullptr;
                if (chars) { declaring = chars; env->ReleaseStringUTFChars(jname, chars); }
                if (jname) env->DeleteLocalRef(jname);
                break;
            }
            jclass parent = (jclass)env->CallObjectMethod(cursor, get_super);
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
            env->DeleteLocalRef(cursor);
            cursor = parent;
        }
        if (cursor) env->DeleteLocalRef(cursor);
    }

    if (!found) {
        std::string candidates;
        std::string other_names;
        int cand_count = 0, name_count = 0;
        jclass ccur = (jclass)env->NewLocalRef(target_class);
        for (int depth = 0; ccur && depth < (want_ctor ? 1 : 5) && cand_count < 12; depth++) {
            jobjectArray members = (jobjectArray)env->CallObjectMethod(ccur, want_ctor ? get_declared_ctors : get_declared_methods);
            if (members) {
                jsize count = env->GetArrayLength(members);
                for (jsize i = 0; i < count; i++) {
                    jobject m = env->GetObjectArrayElement(members, i);
                    if (!m) continue;
                    std::string mname = want_ctor ? "<init>" : "";
                    if (!want_ctor) {
                        jstring jn = (jstring)env->CallObjectMethod(m, method_get_name);
                        mname = jstring_to_utf(env, jn);
                        if (jn) env->DeleteLocalRef(jn);
                    }
                    if (want_ctor || mname == method_name) {
                        if (cand_count < 12) {
                            jobjectArray ptypes = (jobjectArray)env->CallObjectMethod(m, want_ctor ? ctor_get_params : method_get_params);
                            jsize pcnt = ptypes ? env->GetArrayLength(ptypes) : 0;
                            std::string sig = mname + "(";
                            for (jsize j = 0; j < pcnt; j++) {
                                jclass pc = (jclass)env->GetObjectArrayElement(ptypes, j);
                                jstring pn = pc ? (jstring)env->CallObjectMethod(pc, get_name) : nullptr;
                                if (j > 0) sig += ",";
                                sig += jstring_to_utf(env, pn);
                                if (pn) env->DeleteLocalRef(pn);
                                if (pc) env->DeleteLocalRef(pc);
                            }
                            if (ptypes) env->DeleteLocalRef(ptypes);
                            sig += ")";
                            if (cand_count > 0) candidates += "; ";
                            candidates += sig;
                            cand_count++;
                        }
                    } else if (depth == 0 && name_count < 12 && !mname.empty()) {
                        if (name_count > 0) other_names += ", ";
                        other_names += mname;
                        name_count++;
                    }
                    env->DeleteLocalRef(m);
                }
                env->DeleteLocalRef(members);
            } else if (adh_jni_exception_check(env)) {
                adh_jni_exception_clear(env);
            }
            jclass parent = want_ctor ? nullptr : (jclass)env->CallObjectMethod(ccur, get_super);
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
            env->DeleteLocalRef(ccur);
            ccur = parent;
        }
        if (ccur) env->DeleteLocalRef(ccur);
        env->DeleteLocalRef(class_class);
        env->DeleteLocalRef(method_class);
        env->DeleteLocalRef(ctor_class);
        error = std::string(want_ctor ? "target constructor not found: " : "target method not found: ") +
                class_name + "." + method_name + "(" + params + ")";
        if (!candidates.empty()) error += "; available overloads: " + candidates;
        else if (!other_names.empty()) error += "; declared methods on class: " + other_names;
        return nullptr;
    }
    env->DeleteLocalRef(class_class);
    env->DeleteLocalRef(method_class);
    env->DeleteLocalRef(ctor_class);
    if (matches > 1) {
        env->DeleteLocalRef(found);
        error = "ambiguous target (multiple overloads): " + class_name + "." + method_name;
        return nullptr;
    }
    signature = declaring + "." + (want_ctor ? std::string("<init>") : method_name) + "(" + params + ")";
    return found;
}
// Collect EVERY method of the class (declared + superclass chain) that matches an optional name and an
// optional exact parameter list. "*" or an empty list means "any". Used by hook-all, where the point
// is to stop hand-enumerating overloads before installing - the Frida `overloads.forEach(hook)`
// workflow. Slots are bounded by the caller; the local-ref count stays well under the 512 limit.
// Hard ceiling for COLLECTION (a JNI local-ref budget, not the install limit): the install limit is
// applied later and must never shrink the reported match count - a caller asking for limit=3 out of
// 30 matches has to see matched=30, otherwise the truncation is invisible.
#define ADH_JAVA_COLLECT_MAX 64
static int collect_target_methods(JNIEnv *env, jclass target_class, const std::string &method_name,
                                  const std::string &params, int cap, std::vector<jobject> &out,
                                  std::string &error) {
    const bool any_name = method_name.empty();
    const bool want_ctor = method_name == "<init>" || method_name == "constructor";
    const bool any_params = params.empty() || params == "*";
    std::vector<std::string> wanted = any_params ? std::vector<std::string>() : split_params(params);

    jclass class_class = env->FindClass("java/lang/Class");
    jmethodID get_declared_methods = env->GetMethodID(class_class, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
    jmethodID get_declared_ctors = env->GetMethodID(class_class, "getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;");
    jmethodID get_super = env->GetMethodID(class_class, "getSuperclass", "()Ljava/lang/Class;");
    jmethodID get_name = env->GetMethodID(class_class, "getName", "()Ljava/lang/String;");
    jclass member_class = env->FindClass(want_ctor ? "java/lang/reflect/Constructor" : "java/lang/reflect/Method");
    jclass modifier_class = want_ctor ? nullptr : env->FindClass("java/lang/reflect/Modifier");
    jmethodID member_get_params = member_class ? env->GetMethodID(member_class, "getParameterTypes", "()[Ljava/lang/Class;") : nullptr;
    jmethodID member_get_name = want_ctor || !member_class ? nullptr : env->GetMethodID(member_class, "getName", "()Ljava/lang/String;");
    jmethodID member_get_modifiers = want_ctor || !member_class ? nullptr : env->GetMethodID(member_class, "getModifiers", "()I");
    jmethodID modifier_is_abstract = modifier_class ? env->GetStaticMethodID(modifier_class, "isAbstract", "(I)Z") : nullptr;
    jmethodID member_set_accessible = member_class ? env->GetMethodID(member_class, "setAccessible", "(Z)V") : nullptr;
    if (!get_declared_methods || !get_declared_ctors || !get_super || !get_name || !member_get_params || !member_set_accessible) {
        error = "reflection methods unavailable";
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        return 0;
    }

    std::vector<std::string> seen;
    jclass cursor = (jclass)env->NewLocalRef(target_class);
    for (int depth = 0; cursor && depth < 10 && (int)out.size() < cap; depth++) {
        jobjectArray members = (jobjectArray)env->CallObjectMethod(cursor, want_ctor ? get_declared_ctors : get_declared_methods);
        if (members) {
            jsize count = env->GetArrayLength(members);
            for (jsize i = 0; i < count && (int)out.size() < cap; i++) {
                jobject member = env->GetObjectArrayElement(members, i);
                if (!member) continue;
                bool keep = true;
                if (!want_ctor && member_get_modifiers && modifier_is_abstract) {
                    jint mods = env->CallIntMethod(member, member_get_modifiers);
                    if (env->CallStaticBooleanMethod(modifier_class, modifier_is_abstract, mods) == JNI_TRUE) {
                        keep = false;
                    }
                    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
                }
                std::string member_name = want_ctor ? "<init>" : "";
                if (!want_ctor && member_get_name) {
                    jstring jname = (jstring)env->CallObjectMethod(member, member_get_name);
                    member_name = jstring_to_utf(env, jname);
                    if (jname) env->DeleteLocalRef(jname);
                    if (!any_name) keep = method_name == member_name;
                }
                jobjectArray parameter_types = keep ? (jobjectArray)env->CallObjectMethod(member, member_get_params) : nullptr;
                jsize parameter_count = parameter_types ? env->GetArrayLength(parameter_types) : 0;
                std::string signature_key;
                bool params_ok = keep && (any_params || parameter_count == (jsize)wanted.size());
                for (jsize j = 0; params_ok && j < parameter_count; j++) {
                    jclass parameter_class = (jclass)env->GetObjectArrayElement(parameter_types, j);
                    jstring parameter_name = parameter_class ? (jstring)env->CallObjectMethod(parameter_class, get_name) : nullptr;
                    const char *parameter_chars = parameter_name ? env->GetStringUTFChars(parameter_name, nullptr) : nullptr;
                    std::string actual = parameter_chars ? parameter_chars : "";
                    if (parameter_chars) env->ReleaseStringUTFChars(parameter_name, parameter_chars);
                    if (parameter_name) env->DeleteLocalRef(parameter_name);
                    if (parameter_class) env->DeleteLocalRef(parameter_class);
                    if (!any_params && normalize_type(actual) != wanted[(size_t)j]) params_ok = false;
                    if (params_ok) { if (!signature_key.empty()) signature_key += ","; signature_key += actual; }
                }
                if (parameter_types) env->DeleteLocalRef(parameter_types);
                if (params_ok) {
                    // Key on (name, params): a class-wide scan sees foo(int) and bar(int), which must
                    // both be collected - keying on params alone silently dropped one of them.
                    std::string dedupe_key = member_name + "(" + signature_key + ")";
                    bool duplicate = false;
                    for (const std::string &s : seen) if (s == dedupe_key) { duplicate = true; break; }
                    if (!duplicate) {
                        env->CallVoidMethod(member, member_set_accessible, JNI_TRUE);
                        if (adh_jni_exception_check(env)) {
                            // Not fatal (the install path may still succeed for public members), but it
                            // must be visible: silently clearing it turned a permission problem into a
                            // mysterious install failure later.
                            LLOGI("WARN hook_all: setAccessible failed for %s (member kept; install may fail)", dedupe_key.c_str());
                            adh_jni_exception_clear(env);
                        }
                        seen.push_back(dedupe_key);
                        out.push_back((jobject)env->NewLocalRef(member));
                    }
                }
                env->DeleteLocalRef(member);
            }
            env->DeleteLocalRef(members);
        } else if (adh_jni_exception_check(env)) {
            adh_jni_exception_clear(env);
        }
        jclass parent = (jclass)env->CallObjectMethod(cursor, get_super);
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        env->DeleteLocalRef(cursor);
        cursor = parent;
    }
    if (cursor) env->DeleteLocalRef(cursor);
    // Count everything that WOULD match, so matched is honest even when we stop collecting at the
    // local-ref budget; the caller decides how many of them to install.
    return (int)out.size();
}

static int find_free_hook_slot_locked() {
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; i++) {
        if (g_java_hooks[i].active == 0 && !g_java_hooks[i].used) return i;
    }
    return -1;
}

static int find_hook_slot_locked(int id) {
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; i++) {
        if (g_java_hooks[i].active == 1 && g_java_hooks[i].id == id) return i;
    }
    return -1;
}

static int64_t wall_now_ms() {
    struct timespec ts{};
    syscall(SYS_clock_gettime, CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static std::string describe_class_loader(JNIEnv *env, jclass cls) {
    if (!env || !cls) return "<unknown>";
    jclass cClass = env->FindClass("java/lang/Class");
    jmethodID getCL = cClass ? env->GetMethodID(cClass, "getClassLoader", "()Ljava/lang/ClassLoader;") : nullptr;
    jobject loader = (cClass && getCL) ? env->CallObjectMethod(cls, getCL) : nullptr;
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); loader = nullptr; }
    if (!loader) {
        if (cClass) env->DeleteLocalRef(cClass);
        return "<boot>";
    }
    std::string name = "ClassLoader";
    jclass loaderCls = env->GetObjectClass(loader);
    jmethodID getName = (cClass && loaderCls) ? env->GetMethodID(cClass, "getName", "()Ljava/lang/String;") : nullptr;
    if (loaderCls && getName) {
        jstring jn = (jstring)env->CallObjectMethod(loaderCls, getName);
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); jn = nullptr; }
        if (jn) {
            std::string s = jstring_to_utf(env, jn);
            if (!s.empty()) name = s;
            env->DeleteLocalRef(jn);
        }
    }
    int hash = 0;
    jclass cSys = env->FindClass("java/lang/System");
    jmethodID idHash = cSys ? env->GetStaticMethodID(cSys, "identityHashCode", "(Ljava/lang/Object;)I") : nullptr;
    if (cSys && idHash) {
        hash = (int)env->CallStaticIntMethod(cSys, idHash, loader);
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); hash = 0; }
    }
    if (cSys) env->DeleteLocalRef(cSys);
    if (loaderCls) env->DeleteLocalRef(loaderCls);
    env->DeleteLocalRef(loader);
    if (cClass) env->DeleteLocalRef(cClass);
    char suffix[24];
    snprintf(suffix, sizeof(suffix), "@%x", (unsigned int)hash);
    return name + suffix;
}

static void reset_hook_slot(JavaHookContext &hook) {
    hook.id = 0;
    hook.generation = ++g_next_java_hook_generation;
    hook.owner = ADH_JAVA_OWNER_MANUAL;
    hook.active = 0;
    hook.used = 0;
    hook.patched = 0;
    hook.target_method = nullptr;
    hook.backup_method = nullptr;
    hook.bridge = nullptr;
    hook.is_static = false;
    hook.is_ctor = false;
    hook.installed_at_ms = 0;
    hook.class_loader.clear();
    hook.target_name.clear();
}

extern "C" int adh_javahook_hook_method_owned(JNIEnv *env, int owner, const char *class_name, const char *method_name,
                                         const char *params, int skip_original, const char *override_return,
                                         int arg_index, const char *arg_value, int capture_stack, int quiet,
                                         int *hook_id_out, char *error, size_t error_size) {
    if (hook_id_out) *hook_id_out = 0;
    uint64_t runtime_epoch=adh_controller_current_epoch();
    if(!adh_controller_install_permitted(runtime_epoch)) {
        set_error(error,error_size,"controller fenced before Java installation");return 0;
    }
    struct RuntimeReceipt {
        uint64_t epoch;int*id;int mechanism;JNIEnv*env;
        ~RuntimeReceipt(){if(id&&*id>0){char key[32];snprintf(key,sizeof(key),"%d",*id);const char*kind=mechanism==ADH_JAVA_OWNER_CAPTURE?"java-capture":"java-manual";adh_controller_resource(kind,key,epoch);if(!adh_controller_install_permitted(epoch)){int stopped=adh_javahook_set_enabled(env,*id,mechanism,0);adh_controller_resource_done(kind,key,epoch,stopped?2:0);}}}
    } runtime_receipt{runtime_epoch,hook_id_out,owner,env};
    if (!env || !class_name || !method_name || (owner != ADH_JAVA_OWNER_MANUAL && owner != ADH_JAVA_OWNER_CAPTURE)) {
        set_error(error, error_size, "missing class/method");
        return 0;
    }
    std::string dispatch_class = class_name;
    for (char &c : dispatch_class) if (c == '/') c = '.';
    if ((dispatch_class == "java.lang.reflect.Method" && strcmp(method_name, "invoke") == 0) ||
        (dispatch_class == "java.lang.reflect.Constructor" && strcmp(method_name, "newInstance") == 0) ||
        dispatch_class == "com.adh.agent.AdhJavaHookBridge" ||
        dispatch_class.compare(0, 32, "com.adh.agent.AdhJavaHookBridge$") == 0 ||
        dispatch_class == "com.adh.agent.CryptoInputCapture" ||
        dispatch_class.compare(0, 33, "com.adh.agent.CryptoInputCapture$") == 0) {
        set_error(error, error_size, "cannot hook bridge dispatch primitive"); return 0;
    }
    adh_javahook_install_lock();
    struct Unlock {
        ~Unlock() { adh_javahook_install_unlock(); }
    } unlock;
    if (!adh_javahook_init(env)) {
        set_error(error, error_size, "%s", adh_javahook_last_error());
        return 0;
    }

    std::string problem;
    int slot = -1;
    int hook_id = 0;
    auto fail_hook = [&](const char *message) -> int {
        pthread_mutex_lock(&g_java_hooks_lock);
        if (slot >= 0 && !g_java_hooks[slot].used && g_java_hooks[slot].active == 2) reset_hook_slot(g_java_hooks[slot]);
        pthread_mutex_unlock(&g_java_hooks_lock);
        set_error(error, error_size, "%s", message);
        return 0;
    };

    std::string bootstrap_name=class_name;
    for(char &c:bootstrap_name)if(c=='.')c='/';
    jclass target_class = owner == ADH_JAVA_OWNER_CAPTURE ? env->FindClass(bootstrap_name.c_str()) : load_app_class(env, class_name, problem);
    if (!target_class && adh_jni_exception_check(env)) { adh_jni_exception_clear(env); problem="capture bootstrap class unavailable"; }
    if (!target_class) return fail_hook(problem.c_str());
    std::string signature;
    std::string loader_desc = describe_class_loader(env, target_class);
    jobject target = find_target_method(env, target_class, class_name, method_name, params ? params : "", signature, problem);
    env->DeleteLocalRef(target_class);
    if (!target) return fail_hook(problem.c_str());
    const int64_t now_ms = wall_now_ms();

    const bool is_ctor = strcmp(method_name, "<init>") == 0 || strcmp(method_name, "constructor") == 0;
    if (is_ctor && (skip_original || (override_return && override_return[0]))) {
        env->DeleteLocalRef(target);
        return fail_hook("constructor hooks cannot skip the original or override the return value");
    }
    bool is_static = false;
    bool is_abstract = false;
    if (!is_ctor && !method_inspect_modifiers(env, target, is_static, is_abstract, problem)) {
        env->DeleteLocalRef(target);
        return fail_hook(problem.c_str());
    }
    if (!is_ctor && is_abstract) {
        env->DeleteLocalRef(target);
        std::string abs_err = "ABSTRACT_METHOD: cannot hook abstract or interface method " + signature +
                              "; hook the concrete implementation subclass instead (use java_enum on the concrete class, e.g. WebView provider subclass)";
        return fail_hook(abs_err.c_str());
    }

    // Published bridge/backup global refs are process-lifetime retained. A snapshot
    // therefore stays alive after releasing the registry mutex, without any JNI in it.
    JavaHookContext retained{};
    pthread_mutex_lock(&g_java_hooks_lock);
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; i++) {
        const JavaHookContext &old = g_java_hooks[i];
        if (old.used && old.patched && old.target_name == signature) { slot = i; retained = old; break; }
    }
    if (slot < 0) slot = find_free_hook_slot_locked();
    if (slot >= 0 && !retained.used) g_java_hooks[slot].active = 2;
    hook_id = slot >= 0 ? g_next_java_hook_id++ : 0;
    if (g_next_java_hook_id <= 0) g_next_java_hook_id = 1;
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (slot < 0) { env->DeleteLocalRef(target); return fail_hook("too many retained Java hooks (max 64)"); }
    if (retained.used) {
        const JavaHookContext &old = retained;
        const char *old_owner_str = old.owner == ADH_JAVA_OWNER_CAPTURE ? "capture" : "manual";
        const uint64_t old_epoch = old.controller_epoch;
        const bool old_epoch_active = old_epoch == 0 ? (adh_controller_bootstrap_active() != 0) : (adh_controller_epoch_active(old_epoch) != 0);
        if (old.active != 0 || old.owner != owner || !old.bridge) {
            env->DeleteLocalRef(target);
            char msg[384];
            if (old_epoch != 0 && runtime_epoch != 0 && old_epoch != runtime_epoch) {
                snprintf(msg, sizeof(msg),
                         "Java method already owned by previous controller epoch (hookId=%d, owner=%s, controllerEpoch=%llu, currentEpoch=%llu, epochActive=%s); recover with disposition=cleanup or stop via owning controller",
                         old.id, old_owner_str, (unsigned long long)old_epoch, (unsigned long long)runtime_epoch,
                         old_epoch_active ? "true" : "false");
            } else {
                snprintf(msg, sizeof(msg),
                         "Java method already owned (hookId=%d, owner=%s, controllerEpoch=%llu, currentEpoch=%llu, epochActive=%s); stop it through its owning controller",
                         old.id, old_owner_str, (unsigned long long)old_epoch, (unsigned long long)runtime_epoch,
                         old_epoch_active ? "true" : "false");
            }
            return fail_hook(msg);
        }
        char prior_id[32]; snprintf(prior_id, sizeof(prior_id), "%d", retained.id);
        if (!adh_controller_resource_allowed("java-", prior_id, runtime_epoch)) {
            env->DeleteLocalRef(target);
            char msg[384];
            snprintf(msg, sizeof(msg),
                     "Java bridge belongs to unrevoked old controller resource (hookId=%d, owner=%s, controllerEpoch=%llu, currentEpoch=%llu, epochActive=%s); recover with disposition=cleanup",
                     old.id, old_owner_str, (unsigned long long)old_epoch, (unsigned long long)runtime_epoch,
                     old_epoch_active ? "true" : "false");
            return fail_hook(msg);
        }
        jobject old_bridge = retained.bridge;
        // g_install_lock serializes mutations; g_java_hooks_lock is NOT held across JNI.
        env->SetLongField(old_bridge, g_bridge_controller_epoch, (jlong)runtime_epoch);
        jstring empty = env->NewStringUTF("");
        env->SetIntField(old_bridge, g_bridge_hook_id, hook_id);
        env->SetIntField(old_bridge, g_bridge_hits, 0);
        env->SetLongField(old_bridge, g_bridge_first_hit_ms, 0);
        env->SetObjectField(old_bridge, g_bridge_last_this, empty);
        env->SetObjectField(old_bridge, g_bridge_last_arg, empty);
        env->SetObjectField(old_bridge, g_bridge_last_return, empty);
        env->SetObjectField(old_bridge, g_bridge_last_error, empty);
        env->SetObjectField(old_bridge, g_bridge_last_stack, empty);
        env->SetObjectField(old_bridge, g_bridge_event_filter, empty);
        env->SetIntField(old_bridge, g_bridge_max_events, 0);
        env->SetIntField(old_bridge, g_bridge_throttle_ms, 0);
        env->SetIntField(old_bridge, g_bridge_emitted_events, 0);
        env->SetIntField(old_bridge, g_bridge_filtered_events, 0);
        env->SetIntField(old_bridge, g_bridge_limited_events, 0);
        env->SetIntField(old_bridge, g_bridge_throttled_events, 0);
        env->SetLongField(old_bridge, g_bridge_last_emit_ms, 0);
        jstring target_string = env->NewStringUTF(signature.c_str());
        env->SetObjectField(old_bridge, g_bridge_target, target_string);
        env->SetBooleanField(old_bridge, g_bridge_is_static, is_static ? JNI_TRUE : JNI_FALSE);
        env->SetBooleanField(old_bridge, g_bridge_is_ctor, is_ctor ? JNI_TRUE : JNI_FALSE);
        env->SetBooleanField(old_bridge, g_bridge_skip_original, skip_original ? JNI_TRUE : JNI_FALSE);
        jstring override_string = env->NewStringUTF(override_return ? override_return : "");
        env->SetObjectField(old_bridge, g_bridge_override_return, override_string);
        env->SetIntField(old_bridge, g_bridge_arg_index, arg_index);
        jstring arg_value_string = env->NewStringUTF(arg_value ? arg_value : "");
        env->SetObjectField(old_bridge, g_bridge_arg_value, arg_value_string);
        env->SetBooleanField(old_bridge, g_bridge_capture_stack, capture_stack ? JNI_TRUE : JNI_FALSE);
        env->SetBooleanField(old_bridge, g_bridge_silent, quiet ? JNI_TRUE : JNI_FALSE);
        env->SetIntField(old_bridge, g_bridge_crypto, 0);
        env->SetBooleanField(old_bridge, g_bridge_ready, JNI_TRUE);
        bool configured = !adh_jni_exception_check(env);
        if (!configured) adh_jni_exception_clear(env);
        bool activated = configured && set_bridge_enabled(env, old_bridge, owner == ADH_JAVA_OWNER_MANUAL);
        if (empty) env->DeleteLocalRef(empty);
        if (target_string) env->DeleteLocalRef(target_string);
        if (override_string) env->DeleteLocalRef(override_string);
        if (arg_value_string) env->DeleteLocalRef(arg_value_string);
        if (!activated) { env->DeleteLocalRef(target); return fail_hook("failed to reactivate Java bridge epoch"); }
        pthread_mutex_lock(&g_java_hooks_lock);
        JavaHookContext &ctx = g_java_hooks[slot];
        ctx.id = hook_id; ctx.controller_epoch = runtime_epoch;
        ctx.generation = ++g_next_java_hook_generation;
        ctx.active = owner == ADH_JAVA_OWNER_MANUAL ? 1 : 0;
        ctx.is_static = is_static; ctx.is_ctor = is_ctor;
        ctx.installed_at_ms = now_ms; ctx.class_loader = loader_desc;
        pthread_mutex_unlock(&g_java_hooks_lock);
        if (hook_id_out) *hook_id_out = hook_id;
        env->DeleteLocalRef(target);
        LLOGI("java_hook reactivated id=%d target=%s", hook_id, signature.c_str());
        return 1;
    }
    jobject bridge = create_bridge_object(env, hook_id, problem);
    if (!bridge) {
        env->DeleteLocalRef(target);
        return fail_hook(problem.c_str());
    }

    jstring empty = env->NewStringUTF("");
    env->SetIntField(bridge, g_bridge_hits, 0);
    env->SetLongField(bridge, g_bridge_first_hit_ms, 0);
    env->SetObjectField(bridge, g_bridge_last_this, empty);
    env->SetObjectField(bridge, g_bridge_last_arg, empty);
    env->SetObjectField(bridge, g_bridge_last_return, empty);
    env->SetObjectField(bridge, g_bridge_last_error, empty);
    env->SetObjectField(bridge, g_bridge_event_filter, empty);
    env->SetIntField(bridge, g_bridge_max_events, 0);
    env->SetIntField(bridge, g_bridge_throttle_ms, 0);
    env->SetIntField(bridge, g_bridge_emitted_events, 0);
    env->SetIntField(bridge, g_bridge_filtered_events, 0);
    env->SetIntField(bridge, g_bridge_limited_events, 0);
    env->SetIntField(bridge, g_bridge_throttled_events, 0);
    env->SetLongField(bridge, g_bridge_last_emit_ms, 0);
    jstring target_string = env->NewStringUTF(signature.c_str());
    env->SetObjectField(bridge, g_bridge_target, target_string);
    if (target_string) env->DeleteLocalRef(target_string);
    env->SetBooleanField(bridge, g_bridge_is_static, is_static ? JNI_TRUE : JNI_FALSE);
    env->SetBooleanField(bridge, g_bridge_is_ctor, is_ctor ? JNI_TRUE : JNI_FALSE);
    env->SetObjectField(bridge, g_bridge_backup, nullptr);
    if (!set_bridge_enabled(env, bridge, 0)) { if (empty) env->DeleteLocalRef(empty); env->DeleteGlobalRef(bridge); env->DeleteLocalRef(target); return fail_hook("failed to disable new Java bridge"); }
    env->SetBooleanField(bridge, g_bridge_skip_original, skip_original ? JNI_TRUE : JNI_FALSE);
    jstring override_string = env->NewStringUTF(override_return ? override_return : "");
    env->SetObjectField(bridge, g_bridge_override_return, override_string);
    if (override_string) env->DeleteLocalRef(override_string);    env->SetIntField(bridge, g_bridge_arg_index, arg_index);
    jstring arg_value_string = env->NewStringUTF(arg_value ? arg_value : "");
    env->SetObjectField(bridge, g_bridge_arg_value, arg_value_string);
    if (arg_value_string) env->DeleteLocalRef(arg_value_string);
    env->SetBooleanField(bridge, g_bridge_capture_stack, capture_stack ? JNI_TRUE : JNI_FALSE);
    env->SetBooleanField(bridge, g_bridge_silent, quiet ? JNI_TRUE : JNI_FALSE);
    if (empty) { env->SetObjectField(bridge, g_bridge_last_stack, empty); env->DeleteLocalRef(empty); }

    jmethodID callback_id = env->GetMethodID(g_bridge_class, "callback",
                                             "([Ljava/lang/Object;)Ljava/lang/Object;");
    jobject callback = callback_id ? env->ToReflectedMethod(g_bridge_class, callback_id, JNI_FALSE) : nullptr;
    if (!callback) {
        env->DeleteGlobalRef(bridge);
        env->DeleteLocalRef(target);
        return fail_hook("failed to reflect AdhJavaHookBridge.callback");
    }

    jobject backup = nullptr;
    try {
        backup = lsplant::Hook(env, target, bridge, callback);
    } catch (...) {
        env->DeleteLocalRef(callback);
        env->DeleteGlobalRef(bridge);
        env->DeleteLocalRef(target);
        return fail_hook("ART hook threw during installation");
    }
    env->DeleteLocalRef(callback);
    if (!backup) {
        env->DeleteGlobalRef(bridge);
        env->DeleteLocalRef(target);
        return fail_hook("java hook backend hook failed (check logcat tag rt.java)");
    }

    // The Method returned by LSPlant is LSPlant's own global ref; UnHook deletes it. Keep
    // an ADH-owned ref for the bridge so in-flight callbacks never depend on that handle.
    jobject adh_backup = env->NewGlobalRef(backup);
    if (!adh_backup) {
        (void)lsplant::UnHook(env, target);
        env->DeleteLocalRef(target);
        env->DeleteGlobalRef(bridge);
        return fail_hook("failed to retain hook backup global reference");
    }
    env->SetObjectField(bridge, g_bridge_backup, adh_backup);
    env->SetBooleanField(bridge, g_bridge_ready, JNI_TRUE);

    jobject target_global = env->NewGlobalRef(target);
    if (!target_global) {
        (void)lsplant::UnHook(env, target);
        env->DeleteLocalRef(target);
        return fail_hook("failed to retain target method global reference");
    }
    env->DeleteLocalRef(target);

    pthread_mutex_lock(&g_java_hooks_lock);
    JavaHookContext &ctx = g_java_hooks[slot];
    ctx.id = hook_id;
    ctx.owner = owner;
    ctx.controller_epoch=runtime_epoch;
    ctx.generation = ++g_next_java_hook_generation;
    ctx.active = 0;
    ctx.used = 1;
    ctx.target_method = target_global;
    ctx.backup_method = adh_backup;
    ctx.bridge = bridge;
    ctx.patched = 1;
    ctx.is_static = is_static;
    ctx.is_ctor = is_ctor;
    ctx.installed_at_ms = now_ms;
    ctx.class_loader = loader_desc;
    ctx.target_name = signature;
    pthread_mutex_unlock(&g_java_hooks_lock);

    if (hook_id_out) *hook_id_out = hook_id;
    if (owner == ADH_JAVA_OWNER_MANUAL && !adh_javahook_set_enabled(env,hook_id,owner,1)) {
        // Keep the patched bridge and its undo metadata; do not reset a live LSPlant slot.
        set_error(error,error_size,"Java bridge retained inactive: activation failed");return 0;
    }
    LLOGI("java_hook installed id=%d target=%s", hook_id, signature.c_str());
    return 1;
}

extern "C" int adh_javahook_hook_method(JNIEnv *env, const char *cls, const char *method,
        const char *params, int skip, const char *ret, int arg, const char *value,
        int stack, int quiet, int *id, char *error, size_t cap) {
    return adh_javahook_hook_method_owned(env, ADH_JAVA_OWNER_MANUAL, cls, method, params,
        skip, ret, arg, value, stack, quiet, id, error, cap);
}
extern "C" int adh_javahook_set_enabled(JNIEnv *env, int id, int owner, int enabled) {
    if (!env || id <= 0) return 0;
    adh_javahook_install_lock();
    struct Unlock { ~Unlock() { adh_javahook_install_unlock(); } } unlock;
    const uint64_t epoch = adh_controller_current_epoch();
    char key[32]; snprintf(key, sizeof(key), "%d", id);
    if (!adh_controller_resource_allowed("java-", key, epoch) ||
        (enabled && !adh_controller_install_permitted(epoch))) return 0;
    int slot = -1;
    JavaHookContext snapshot{};
    pthread_mutex_lock(&g_java_hooks_lock);
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; ++i) {
        const JavaHookContext &hook = g_java_hooks[i];
        if (hook.id == id && hook.owner == owner && hook.patched && hook.bridge && hook.active != 2) {
            slot = i; snapshot = hook; break;
        }
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (slot < 0) return 0;
    int observed = env->GetBooleanField(snapshot.bridge, g_bridge_active) == JNI_TRUE;
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return 0; }
    if (snapshot.controller_epoch != epoch) {
        if (observed) return 0;
        if (!enabled) return 1; // Already inert: no cross-owner mutation.
        env->SetLongField(snapshot.bridge, g_bridge_controller_epoch, (jlong)epoch);
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return 0; }
    }
    if ((observed != !!enabled || snapshot.controller_epoch != epoch) &&
        !set_bridge_enabled(env, snapshot.bridge, enabled)) return 0;
    pthread_mutex_lock(&g_java_hooks_lock);
    JavaHookContext &hook = g_java_hooks[slot];
    bool unchanged = hook.id == id && hook.generation == snapshot.generation;
    if (unchanged) {
        hook.controller_epoch = epoch; hook.generation = ++g_next_java_hook_generation;
        hook.active = enabled ? 1 : 0;
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (!unchanged) return 0;
    const char *kind = owner == ADH_JAVA_OWNER_CAPTURE ? "java-capture" : "java-manual";
    if (enabled) adh_controller_resource(kind, key, epoch);
    else adh_controller_resource_done(kind, key, epoch, 2);
    return 1;
}
extern "C" int adh_javahook_get_enabled(JNIEnv *env, int id, int owner) {
    if (!env || id <= 0) return -1;
    jobject bridge = nullptr;
    pthread_mutex_lock(&g_java_hooks_lock);
    for (const JavaHookContext &hook : g_java_hooks) {
        if (hook.id == id && hook.owner == owner && hook.patched && hook.active != 2) { bridge = hook.bridge; break; }
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (!bridge || !g_bridge_active) return -1;
    int result = env->GetBooleanField(bridge, g_bridge_active) == JNI_TRUE ? 1 : 0;
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return -1; }
    return result;
}
extern "C" int adh_javahook_clear_crypto(JNIEnv *env) {
    if (!g_bridge_class) return 1;
    if (!env || !g_bridge_clear_crypto) return 0;
    env->CallStaticVoidMethod(g_bridge_class, g_bridge_clear_crypto);
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return 0; }
    return 1;
}

// Hook every method of a class in one call (Frida's "hook all overloads / hook the whole class"
// workflow). Each collected method is installed through the ordinary single-method path, so all the
// existing rules apply (constructors reject skip/override, slots are bounded, failures roll back per
// method). Installs stop at the slot limit; the caller learns how many methods matched so a truncated
// result is visible instead of silently partial.
extern "C" int adh_javahook_hook_all(JNIEnv *env, const char *class_name, const char *method_name,
                                     const char *params, int skip_original, const char *override_return,
                                     int arg_index, const char *arg_value, int capture_stack,
                                     int max_hooks, int *hook_ids_out, int hook_ids_cap,
                                     int *matched_out, int *collect_capped_out, char *error, size_t error_size) {
    if (matched_out) *matched_out = 0;
    if (!env || !class_name || !class_name[0]) {
        set_error(error, error_size, "hook_all needs className");
        return 0;
    }
    if (!adh_javahook_init(env)) {
        set_error(error, error_size, "%s", adh_javahook_last_error());
        return 0;
    }
    if (matched_out) *matched_out = 0;
    if (collect_capped_out) *collect_capped_out = 0;
    if (hook_ids_cap > ADH_JAVA_MAX_HOOKS) hook_ids_cap = ADH_JAVA_MAX_HOOKS;   // never trust the caller's buffer size
    const int install_cap = max_hooks > 0 ? (max_hooks > ADH_JAVA_MAX_HOOKS ? ADH_JAVA_MAX_HOOKS : max_hooks)
                                          : ADH_JAVA_MAX_HOOKS;
    std::string problem;
    jclass target_class = load_app_class(env, class_name, problem);
    if (!target_class) {
        set_error(error, error_size, "%s", problem.c_str());
        return 0;
    }
    std::vector<jobject> methods;
    std::string collect_error;
    int matched = collect_target_methods(env, target_class, method_name ? method_name : "",
                                         params ? params : "*", ADH_JAVA_COLLECT_MAX, methods, collect_error);
    if (collect_capped_out) *collect_capped_out = matched >= ADH_JAVA_COLLECT_MAX ? 1 : 0;
    // Install at most install_cap of them; `matched` above stays the size of the match set.
    int install_count = matched < install_cap ? matched : install_cap;
    if (matched <= 0) {
        env->DeleteLocalRef(target_class);
        set_error(error, error_size, "%s",
                  collect_error.empty() ? "no method matched (name/params filter too narrow?)" : collect_error.c_str());
        return 0;
    }
    if (matched_out) *matched_out = matched;

    // Constructors are collected as java.lang.reflect.Constructor objects: the install loop must ask
    // the right reflection class for their parameter types (see below).
    const bool want_ctor = method_name && (strcmp(method_name, "<init>") == 0 || strcmp(method_name, "constructor") == 0);
    int installed = 0;
    int failed = 0;
    int first_error_kept = 0;
    char first_error[192] = "";
    const bool collecting_ctors_here = want_ctor;
    jclass method_class = env->FindClass(collecting_ctors_here ? "java/lang/reflect/Constructor" : "java/lang/reflect/Method");
    jmethodID get_params = method_class ? env->GetMethodID(method_class, "getParameterTypes", "()[Ljava/lang/Class;") : nullptr;
    jmethodID get_name = (!collecting_ctors_here && method_class) ? env->GetMethodID(method_class, "getName", "()Ljava/lang/String;") : nullptr;
    jclass class_class = env->FindClass("java/lang/Class");
    jmethodID class_get_name = class_class ? env->GetMethodID(class_class, "getName", "()Ljava/lang/String;") : nullptr;
    for (int i = 0; i < install_count && installed < hook_ids_cap; i++) {
        jobject method = methods[(size_t)i];
        // Build the exact parameter list of THIS overload so the single-method resolver selects it
        // unambiguously, and read the real method name when the caller asked for "any name".
        std::string param_list;
        std::string actual_name = method_name ? method_name : "";
        if (actual_name.empty() && get_name) {
            jstring jname = (jstring)env->CallObjectMethod(method, get_name);
            actual_name = jstring_to_utf(env, jname);
            if (jname) env->DeleteLocalRef(jname);
        }
        jobjectArray parameter_types = get_params ? (jobjectArray)env->CallObjectMethod(method, get_params) : nullptr;
        jsize parameter_count = parameter_types ? env->GetArrayLength(parameter_types) : 0;
        for (jsize j = 0; j < parameter_count; j++) {
            jclass parameter_class = (jclass)env->GetObjectArrayElement(parameter_types, j);
            jstring parameter_name = parameter_class && class_get_name ? (jstring)env->CallObjectMethod(parameter_class, class_get_name) : nullptr;
            std::string actual = jstring_to_utf(env, parameter_name);
            if (parameter_name) env->DeleteLocalRef(parameter_name);
            if (parameter_class) env->DeleteLocalRef(parameter_class);
            if (j) param_list += ",";
            param_list += actual;
        }
        if (parameter_types) env->DeleteLocalRef(parameter_types);

        char hook_error[192] = "";
        int hook_id = 0;
        int ok = adh_javahook_hook_method(env, class_name, actual_name.c_str(), param_list.c_str(),
                                          skip_original, override_return, arg_index, arg_value,
                                          capture_stack, 0, &hook_id, hook_error, sizeof(hook_error));
        if (ok && hook_id > 0) {
            hook_ids_out[installed++] = hook_id;
        } else {
            failed++;
            if (!first_error_kept) {
                first_error_kept = 1;
                snprintf(first_error, sizeof(first_error), "%s", hook_error[0] ? hook_error : "install failed");
            }
        }
    }
    if (method_class) env->DeleteLocalRef(method_class);
    if (class_class) env->DeleteLocalRef(class_class);
    for (jobject m : methods) env->DeleteLocalRef(m);
    env->DeleteLocalRef(target_class);
    if (installed <= 0) {
        set_error(error, error_size, "%s", first_error[0] ? first_error : "no hook could be installed (slot limit?)");
        return 0;
    }
    if (first_error_kept && error && error_size) {
        // Partial failure: the error string says what failed, and the caller also gets a `partial`
        // flag so "ok:true with some methods missing" cannot be read as a complete batch.
        snprintf(error, error_size, "partial (%d of %d failed): %s", failed, install_count, first_error);
    }
    LLOGI("java_hook_all installed=%d matched=%d class=%s", installed, matched, class_name);
    return installed;
}

extern "C" int adh_javahook_set_crypto_mode(JNIEnv *env, int hook_id, int mode) {
    if (!env || hook_id <= 0) return 0;
    adh_javahook_install_lock();
    struct Unlock { ~Unlock() { adh_javahook_install_unlock(); } } unlock;
    jobject bridge = nullptr;
    pthread_mutex_lock(&g_java_hooks_lock);
    for (const JavaHookContext &hook : g_java_hooks) {
        if (hook.active != 2 && hook.patched && hook.id == hook_id) { bridge = hook.bridge; break; }
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (!bridge || !g_bridge_crypto) return 0;
    env->SetIntField(bridge, g_bridge_crypto, mode);
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return 0; }
    return 1;
}

extern "C" int adh_javahook_configure_filter(JNIEnv *env, int hook_id, const char *filter, int max_events, int throttle_ms) {
    if (!env || hook_id <= 0) return 0;
    adh_javahook_install_lock();
    struct Unlock { ~Unlock() { adh_javahook_install_unlock(); } } unlock;
    jobject bridge = nullptr;
    pthread_mutex_lock(&g_java_hooks_lock);
    for (const JavaHookContext &hook : g_java_hooks) {
        if (hook.active != 2 && hook.patched && hook.id == hook_id) { bridge = hook.bridge; break; }
    }
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (!bridge || !g_bridge_event_filter || !g_bridge_max_events || !g_bridge_throttle_ms) return 0;
    int clamped_max = max_events > 0 ? max_events : 0;
    int clamped_throttle = throttle_ms > 0 ? (throttle_ms > 60000 ? 60000 : throttle_ms) : 0;
    jstring filter_j = env->NewStringUTF(filter ? filter : "");
    env->SetObjectField(bridge, g_bridge_event_filter, filter_j);
    if (filter_j) env->DeleteLocalRef(filter_j);
    env->SetIntField(bridge, g_bridge_max_events, clamped_max);
    env->SetIntField(bridge, g_bridge_throttle_ms, clamped_throttle);
    env->SetIntField(bridge, g_bridge_emitted_events, 0);
    env->SetIntField(bridge, g_bridge_filtered_events, 0);
    env->SetIntField(bridge, g_bridge_limited_events, 0);
    env->SetIntField(bridge, g_bridge_throttled_events, 0);
    env->SetLongField(bridge, g_bridge_last_emit_ms, 0);
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); return 0; }
    return 1;
}

extern "C" int adh_javahook_unhook_id(JNIEnv *env, int hook_id, char *error, size_t error_size) {
    if (!env || hook_id <= 0) { set_error(error, error_size, "exact owned Java hookId and JNIEnv required"); return 0; }
    adh_javahook_install_lock();
    struct Unlock { ~Unlock() { adh_javahook_install_unlock(); } } unlock;
    int slot;
    JavaHookContext snapshot{};
    pthread_mutex_lock(&g_java_hooks_lock);
    slot = find_hook_slot_locked(hook_id);
    if (slot >= 0) snapshot = g_java_hooks[slot];
    pthread_mutex_unlock(&g_java_hooks_lock);
    if (slot < 0) { set_error(error, error_size, "no matching active Java hook"); return 0; }
    if (snapshot.owner != ADH_JAVA_OWNER_MANUAL) {
        set_error(error, error_size, "capture-owned Java hooks require capture settings"); return 0;
    }
    // Retain the id and process-lifetime global refs for safe reuse and ownership receipts.
    if (!adh_javahook_set_enabled(env, hook_id, snapshot.owner, 0)) {
        set_error(error, error_size, "Java hook failed to soft-unhook"); return 0;
    }
    return 1;
}

// Defined at the end of the vendored lsplant.cc (fetch_lsplant.sh patch 6), because that TU is the
// one that already includes the internal JIT shim. 1 = tracking on, 0 = off.
extern "C" int adh_art_jit_available(void);

extern "C" int adh_javahook_jit_tracking(void) {
    return adh_art_jit_available();
}

extern "C" int adh_javahook_status_json(JNIEnv *env, char *out, size_t out_size) {
    if (!out || !out_size) return 0;
    const uint64_t current_epoch = adh_controller_current_epoch();
    std::string hooks = "[";
    int active_count = 0;
    int owned_count = 0;
    int stale_count = 0;
    int patched_count = 0;
    JavaHookContext snapshots[ADH_JAVA_MAX_HOOKS];
    pthread_mutex_lock(&g_java_hooks_lock);
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; ++i) snapshots[i] = g_java_hooks[i];
    pthread_mutex_unlock(&g_java_hooks_lock);
    for (int i = 0; i < ADH_JAVA_MAX_HOOKS; i++) {
        const JavaHookContext &hook = snapshots[i];
        if (hook.active != 1) { if (hook.patched) patched_count++; continue; }
        int hits = 0, emitted_events = 0, filtered_events = 0, limited_events = 0, throttled_events = 0;
        int max_events = 0, throttle_ms = 0;
        int64_t first_hit_ms = 0;
        std::string last_this, last_arg, last_return, last_error, last_stack, event_filter;
        bool capture_stack = false;
        if (env && hook.bridge) {
            hits = env->GetIntField(hook.bridge, g_bridge_hits);
            if (g_bridge_first_hit_ms) first_hit_ms = (int64_t)env->GetLongField(hook.bridge, g_bridge_first_hit_ms);
            last_this = get_string_field(env, hook.bridge, g_bridge_last_this);
            last_arg = get_string_field(env, hook.bridge, g_bridge_last_arg);
            last_return = get_string_field(env, hook.bridge, g_bridge_last_return);
            last_error = get_string_field(env, hook.bridge, g_bridge_last_error);
            last_stack = get_string_field(env, hook.bridge, g_bridge_last_stack);
            event_filter = get_string_field(env, hook.bridge, g_bridge_event_filter);
            if (g_bridge_max_events) max_events = env->GetIntField(hook.bridge, g_bridge_max_events);
            if (g_bridge_throttle_ms) throttle_ms = env->GetIntField(hook.bridge, g_bridge_throttle_ms);
            if (g_bridge_emitted_events) emitted_events = env->GetIntField(hook.bridge, g_bridge_emitted_events);
            if (g_bridge_filtered_events) filtered_events = env->GetIntField(hook.bridge, g_bridge_filtered_events);
            if (g_bridge_limited_events) limited_events = env->GetIntField(hook.bridge, g_bridge_limited_events);
            if (g_bridge_throttled_events) throttled_events = env->GetIntField(hook.bridge, g_bridge_throttled_events);
            capture_stack = env->GetBooleanField(hook.bridge, g_bridge_capture_stack) == JNI_TRUE;
        }
        const uint64_t hook_epoch = hook.controller_epoch;
        const bool epoch_active = hook_epoch == 0 ? (adh_controller_bootstrap_active() != 0) : (adh_controller_epoch_active(hook_epoch) != 0);
        const bool owned_by_current = current_epoch == 0 ? (hook_epoch == 0) : (hook_epoch == current_epoch);
        const bool stale = !owned_by_current || !epoch_active;
        const char *verdict = (hits > 0 || first_hit_ms > 0) ? "fired" : "installed-never-fired";
        if (stale) stale_count++; else owned_count++;
        const size_t json_budget = out_size > 1024 ? (out_size - 768) : 0;
        std::string entry = std::string(hooks.size() > 1 ? "," : "") +
                 "{\"id\":" + std::to_string(hook.id) +
                 ",\"owner\":\"" + std::string(hook.owner == ADH_JAVA_OWNER_CAPTURE ? "capture" : "manual") + "\"" +
                 ",\"controllerEpoch\":\"" + std::to_string((unsigned long long)hook_epoch) + "\"" +
                 ",\"epochActive\":" + std::string(epoch_active ? "true" : "false") +
                 ",\"ownedByCurrentController\":" + std::string(owned_by_current ? "true" : "false") +
                 ",\"stale\":" + std::string(stale ? "true" : "false") +
                 ",\"classLoader\":\"" + json_escape(hook.class_loader) + "\"" +
                 ",\"installedAtMs\":" + std::to_string((long long)hook.installed_at_ms) +
                 ",\"firstHitMs\":" + std::to_string((long long)first_hit_ms) +
                 ",\"verdict\":\"" + std::string(verdict) + "\"" +
                 ",\"target\":\"" + json_escape(hook.target_name) + "\"" +
                 ",\"hits\":" + std::to_string(hits) +
                 ",\"emittedEvents\":" + std::to_string(emitted_events) +
                 ",\"filteredEvents\":" + std::to_string(filtered_events) +
                 ",\"limitedEvents\":" + std::to_string(limited_events) +
                 ",\"throttledEvents\":" + std::to_string(throttled_events) +
                 ",\"filter\":\"" + json_escape(event_filter) + "\"" +
                 ",\"maxEvents\":" + std::to_string(max_events) +
                 ",\"eventCount\":" + std::to_string(emitted_events) +
                 ",\"stoppedByLimit\":" + std::string(max_events > 0 && emitted_events >= max_events ? "true" : "false") +
                 ",\"throttleMs\":" + std::to_string(throttle_ms) +
                 ",\"lastThis\":\"" + json_escape(last_this) + "\"" +
                 ",\"lastArg\":\"" + json_escape(last_arg) + "\"" +
                 ",\"lastReturn\":\"" + json_escape(last_return) + "\"" +
                 ",\"lastError\":\"" + json_escape(last_error) + "\"" +
                 ",\"stackCapture\":" + std::string(capture_stack ? "true" : "false") +
                 ",\"lastStack\":\"" + json_escape(last_stack) + "\"}";
        if (hooks.size() + entry.size() < json_budget) {
            hooks += entry;
        }
        active_count++;
    }
    const bool status_truncated = (hooks.size() <= 1 && active_count > 0) || (out_size > 1024 && hooks.size() + 768 >= out_size);
    hooks += "]";
    std::string json = "{\"available\":true,\"returnOverride\":true,\"argRewrite\":true,\"stackCapture\":true,"
                       "\"maxHooks\":" + std::to_string(ADH_JAVA_MAX_HOOKS) + ",\"initOk\":" + std::string(g_init_ok ? "true" : "false") +
                       ",\"jitTracking\":" + std::string(adh_javahook_jit_tracking() ? "true" : "false") +
                       ",\"backend\":\"art\",\"version\":\"v6.4\",\"active\":" +
                       std::string(active_count ? "true" : "false") +
                       ",\"count\":" + std::to_string(active_count) +
                       ",\"ownedCount\":" + std::to_string(owned_count) +
                       ",\"staleCount\":" + std::to_string(stale_count) +
                       ",\"statusTruncated\":" + std::string(status_truncated ? "true" : "false") +
                       ",\"currentControllerEpoch\":\"" + std::to_string((unsigned long long)current_epoch) + "\"" +
                       ",\"patched\":" + std::to_string(patched_count) +
                       ",\"hooks\":" + hooks + "}";
    snprintf(out, out_size, "%s", json.c_str());
    out[out_size - 1] = 0;
    return 1;
}
