// JavaVM discovery and app-class loading shared by command modules.

#include "jni.h"
#include "jni_env_hooks.h"
#include "../hook/got.h"

#include <android/log.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

extern int adh_agent_log_verbose(void);
#define ADH_JNI_TAG "rt.jni"
#define LOGI(...) do { if (adh_agent_log_verbose()) __android_log_print(ANDROID_LOG_INFO, ADH_JNI_TAG, __VA_ARGS__); } while (0)

static JavaVM *g_vm = NULL;

void adh_jni_set_vm(JavaVM *vm) {
    g_vm = vm;
}

int adh_jni_vm_available(void) {
    return g_vm != NULL;
}

JavaVM *adh_jni_get_vm(void) {
    return g_vm;
}

// JNI_GetCreatedJavaVMs, taken from the libart.so that is ALREADY loaded.
//
// dlopen("libart.so") is not a reliable way to reach it. Under Zygisk the agent is mapped from a
// memfd, and the linker refuses: `library "libart.so" needed or dlopened by "/memfd:jit-cache
// (deleted)" is not accessible for the namespace "(default)"` — the bare name is not on the app
// namespace's search path either. The agent then had no JavaVM at all, so art_dexfiles, java_hook,
// trigger and every object_* command answered "no JavaVM" on a real injected target while all of
// them passed in the sandbox (which gets its VM from JNI_OnLoad).
//
// Reading the symbol straight out of the loaded image sidesteps the namespace question and works
// for the gadget and self-load paths too. dlopen stays as a last resort.
static void *libart_jni_get_created_vms(void) {
    void *f = adh_resolve_sym("libart.so", "JNI_GetCreatedJavaVMs");
    if (f) return f;
    const char *fallbacks[] = { "libart.so", "libnativehelper.so", "libartbase.so" };
    for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); i++) {
        void *lib = dlopen(fallbacks[i], RTLD_NOW);
        if (!lib) continue;
        f = dlsym(lib, "JNI_GetCreatedJavaVMs");
        if (f) return f;
    }
    return NULL;
}

// Does the in-memory lookup find it? Reported by compat_probe so the "no JavaVM" case is
// diagnosable instead of just being a wall.
int adh_jni_libart_symbol_resolves(void) {
    return adh_resolve_sym("libart.so", "JNI_GetCreatedJavaVMs") != NULL;
}

// Only ever call a JNI_GetCreatedJavaVMs that is in an executable mapping, and give the loader a
// moment to make it one.
//
// Observed on a OnePlus/Android-15 target: the in-memory resolve returned a plausible libart
// address (correct libart base + the symbol's own st_value, and 0xa0e894 really is inside libart's
// executable PT_LOAD in the file), yet the process died with SIGSEGV/SEGV_ACCERR where pc == fault
// addr == that address. The address was right; the mapping was not executable YET — libart's text
// is demand-paged out of the APEX, and a freshly memfd-loaded agent can be asking before the
// segment has been faulted in.
//
// So: wait (bounded) for the page to become executable instead of calling into it blind. Callers
// still get NULL on timeout, which surfaces as the honest "no JavaVM" instead of a dead app.
#define ADH_JNI_EXEC_WAIT_MS 1500

static void *libart_jni_get_created_vms_safe(void) {
    void *f = libart_jni_get_created_vms();
    if (!f) return NULL;
    if (adh_addr_is_executable(f)) return f;

    // Not executable yet: poll briefly rather than dereference it.
    for (int waited = 0; waited < ADH_JNI_EXEC_WAIT_MS; waited += 25) {
        struct timespec ts = { 0, 25 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        if (adh_addr_is_executable(f)) return f;
    }
    LOGI("JNI_GetCreatedJavaVMs at %p never became executable; not calling it", f);
    return NULL;
}
JNIEnv *adh_jni_attach(int *did_attach) {
    *did_attach = 0;
    if (!g_vm) {
        typedef jint (*GetVMs)(JavaVM **, jsize, jsize *);
        GetVMs f = (GetVMs)libart_jni_get_created_vms_safe();
        if (f) {
            JavaVM *vm = NULL;
            jsize n = 0;
            // Calling into ART before it is ready is what killed the target; only do it when the
            // symbol resolved to executable code. Callers see NULL and report "no JavaVM", which
            // is the honest answer and keeps the process alive.
            if (f(&vm, 1, &n) == 0 && n > 0) g_vm = vm;
        }
        if (!g_vm) return NULL;
    }

    JNIEnv *env = NULL;
    jint st = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (st == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != 0) return NULL;
        *did_attach = 1;
    } else if (st != JNI_OK) {
        return NULL;
    }
    return env;
}

void adh_jni_detach(int did_attach) {
    if (did_attach && g_vm) (*g_vm)->DetachCurrentThread(g_vm);
}

jobject adh_jni_app_class_loader(JNIEnv *env) {
    if (!env) return NULL;
    int ours = adh_jni_ours_enter();          // resolving a loader is ADH's own JNI work
    jobject result = NULL;
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (at) {
        jmethodID cur = (*env)->GetStaticMethodID(env, at, "currentApplication",
                                                  "()Landroid/app/Application;");
        jobject app = cur ? (*env)->CallStaticObjectMethod(env, at, cur) : NULL;
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); app = NULL; }
        jclass ctx = app ? (*env)->FindClass(env, "android/content/Context") : NULL;
        jmethodID gcl = ctx ? (*env)->GetMethodID(env, ctx, "getClassLoader",
                                                  "()Ljava/lang/ClassLoader;") : NULL;
        if (app && gcl) result = (*env)->CallObjectMethod(env, app, gcl);
        if (ctx) (*env)->DeleteLocalRef(env, ctx);
        if (app) (*env)->DeleteLocalRef(env, app);
        (*env)->DeleteLocalRef(env, at);
    }
    if (!result) {
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        jclass thread = (*env)->FindClass(env, "java/lang/Thread");
        jmethodID current = thread ? (*env)->GetStaticMethodID(env, thread, "currentThread",
                                                               "()Ljava/lang/Thread;") : NULL;
        jobject t = current ? (*env)->CallStaticObjectMethod(env, thread, current) : NULL;
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); t = NULL; }
        jmethodID get = t ? (*env)->GetMethodID(env, thread, "getContextClassLoader",
                                                "()Ljava/lang/ClassLoader;") : NULL;
        if (get) result = (*env)->CallObjectMethod(env, t, get);
        if (t) (*env)->DeleteLocalRef(env, t);
        if (thread) (*env)->DeleteLocalRef(env, thread);
        if (!result && adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    }
    adh_jni_ours_leave(ours);
    return result;
}

void adh_jni_class_name(JNIEnv *env, jclass clazz, char *out, size_t out_size) {
    if (!out || out_size == 0) return;
    out[0] = 0;
    if (!env || !clazz) return;
    int ours = adh_jni_ours_enter();
    // The caller may already have a pending exception (a failed member-ID lookup is a normal
    // path in real targets). Park it: clearing or overwriting it here would silently change the
    // target's control flow, so the same throwable is re-thrown before we return.
    jthrowable pending = (*env)->ExceptionOccurred(env);
    if (pending) adh_jni_exception_clear(env);
    if ((*env)->PushLocalFrame(env, 8) != 0) {
        if (pending) { (*env)->Throw(env, pending); (*env)->DeleteLocalRef(env, pending); }
        adh_jni_ours_leave(ours);
        return;
    }
    jclass class_class = (*env)->GetObjectClass(env, clazz);
    jmethodID get_name = class_class
        ? (*env)->GetMethodID(env, class_class, "getName", "()Ljava/lang/String;") : NULL;
    jstring name = get_name ? (jstring)(*env)->CallObjectMethod(env, clazz, get_name) : NULL;
    if (name) {
        const char *chars = (*env)->GetStringUTFChars(env, name, NULL);
        if (chars) {
            strncpy(out, chars, out_size - 1);
            out[out_size - 1] = 0;
            (*env)->ReleaseStringUTFChars(env, name, chars);
        }
        (*env)->DeleteLocalRef(env, name);
    }
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);   // ours, not the caller's
    (*env)->PopLocalFrame(env, NULL);
    if (pending) {
        if (!adh_jni_exception_check(env)) (*env)->Throw(env, pending);
        (*env)->DeleteLocalRef(env, pending);
    }
    adh_jni_ours_leave(ours);
}

jclass adh_jni_load_app_class(JNIEnv *env, const char *dotname) {
    return adh_jni_find_class(env, dotname, 0, NULL, NULL, 0, NULL, 0);
}

#define ADH_MAX_CACHED_LOADERS 64
#define ADH_LOADER_CACHE_TTL_MS 2000LL

static pthread_mutex_t g_loader_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static jweak g_cached_loaders[ADH_MAX_CACHED_LOADERS];
static int g_cached_loader_count = 0;
static long long g_cached_loader_ms = 0;

static long long mono_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void add_unique_local_loader(JNIEnv *env, jobject *list, int *count, int cap, jobject candidate) {
    if (!env || !candidate || *count >= cap) return;
    for (int i = 0; i < *count; i++) {
        if ((*env)->IsSameObject(env, list[i], candidate)) return;
    }
    jobject ref = (*env)->NewLocalRef(env, candidate);
    if (ref) list[(*count)++] = ref;
    else if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
}

static void add_loader_chain(JNIEnv *env, jobject *list, int *count, int cap, jobject loader, jmethodID get_parent) {
    if (!loader || !get_parent) return;
    jobject cur = (*env)->NewLocalRef(env, loader);
    int depth = 0;
    while (cur && depth++ < 8 && *count < cap) {
        int exists = 0;
        for (int i = 0; i < *count; i++) {
            if ((*env)->IsSameObject(env, list[i], cur)) { exists = 1; break; }
        }
        if (exists) {
            (*env)->DeleteLocalRef(env, cur);
            break;
        }
        list[(*count)++] = cur;
        jobject parent = (*env)->CallObjectMethod(env, cur, get_parent);
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); parent = NULL; }
        cur = parent;
    }
    if (cur) (*env)->DeleteLocalRef(env, cur);
}

static void collect_map_loaded_apk_loaders(JNIEnv *env, jobject map, jobject *list, int *count, int cap, jmethodID get_parent) {
    if (!map || *count >= cap) return;
    jclass map_cls = (*env)->FindClass(env, "java/util/Map");
    jclass col_cls = (*env)->FindClass(env, "java/util/Collection");
    jclass it_cls = (*env)->FindClass(env, "java/util/Iterator");
    jclass weak_cls = (*env)->FindClass(env, "java/lang/ref/WeakReference");
    if (!map_cls || !col_cls || !it_cls || !weak_cls) {
        if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        if (map_cls) (*env)->DeleteLocalRef(env, map_cls);
        if (col_cls) (*env)->DeleteLocalRef(env, col_cls);
        if (it_cls) (*env)->DeleteLocalRef(env, it_cls);
        if (weak_cls) (*env)->DeleteLocalRef(env, weak_cls);
        return;
    }
    jmethodID values_m = (*env)->GetMethodID(env, map_cls, "values", "()Ljava/util/Collection;");
    jmethodID iter_m = (*env)->GetMethodID(env, col_cls, "iterator", "()Ljava/util/Iterator;");
    jmethodID has_next = (*env)->GetMethodID(env, it_cls, "hasNext", "()Z");
    jmethodID next_m = (*env)->GetMethodID(env, it_cls, "next", "()Ljava/lang/Object;");
    jmethodID weak_get = (*env)->GetMethodID(env, weak_cls, "get", "()Ljava/lang/Object;");
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); goto done; }
    jobject vals = values_m ? (*env)->CallObjectMethod(env, map, values_m) : NULL;
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); vals = NULL; }
    jobject it = (vals && iter_m) ? (*env)->CallObjectMethod(env, vals, iter_m) : NULL;
    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); it = NULL; }
    while (it && *count < cap && (*env)->CallBooleanMethod(env, it, has_next)) {
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); break; }
        jobject ref = (*env)->CallObjectMethod(env, it, next_m);
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); break; }
        if (!ref) continue;
        jobject loaded_apk = (*env)->IsInstanceOf(env, ref, weak_cls)
            ? (*env)->CallObjectMethod(env, ref, weak_get)
            : (*env)->NewLocalRef(env, ref);
        (*env)->DeleteLocalRef(env, ref);
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); continue; }
        if (loaded_apk) {
            jclass lapk_cls = (*env)->GetObjectClass(env, loaded_apk);
            jmethodID get_cl = lapk_cls ? (*env)->GetMethodID(env, lapk_cls, "getClassLoader", "()Ljava/lang/ClassLoader;") : NULL;
            jobject cl = get_cl ? (*env)->CallObjectMethod(env, loaded_apk, get_cl) : NULL;
            if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); cl = NULL; }
            if (cl) {
                add_loader_chain(env, list, count, cap, cl, get_parent);
                (*env)->DeleteLocalRef(env, cl);
            }
            if (lapk_cls) (*env)->DeleteLocalRef(env, lapk_cls);
            (*env)->DeleteLocalRef(env, loaded_apk);
        }
    }
    if (it) (*env)->DeleteLocalRef(env, it);
    if (vals) (*env)->DeleteLocalRef(env, vals);
done:
    (*env)->DeleteLocalRef(env, map_cls);
    (*env)->DeleteLocalRef(env, col_cls);
    (*env)->DeleteLocalRef(env, it_cls);
    (*env)->DeleteLocalRef(env, weak_cls);
}

static int collect_secondary_loaders(JNIEnv *env, jobject primary, jobject *out_list, int cap) {
    int count = 0;
    long long now = mono_ms_now();

    // Fast path: reuse live weak-cached secondary loaders within TTL to avoid repeated ART heap
    // walks during batch lookups of missing classes.
    pthread_mutex_lock(&g_loader_cache_lock);
    if (g_cached_loader_ms > 0 && (now - g_cached_loader_ms) >= 0 && (now - g_cached_loader_ms) < ADH_LOADER_CACHE_TTL_MS) {
        for (int i = 0; i < g_cached_loader_count && count < cap; i++) {
            if (!g_cached_loaders[i]) continue;
            jobject strong = (*env)->NewLocalRef(env, g_cached_loaders[i]);
            if (strong && !(*env)->IsSameObject(env, strong, NULL)) {
                if (!primary || !(*env)->IsSameObject(env, strong, primary)) {
                    out_list[count++] = strong;
                } else {
                    (*env)->DeleteLocalRef(env, strong);
                }
            } else if (strong) {
                (*env)->DeleteLocalRef(env, strong);
            }
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        }
        pthread_mutex_unlock(&g_loader_cache_lock);
        return count;
    }
    pthread_mutex_unlock(&g_loader_cache_lock);

    jclass cl_cls = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID get_parent = cl_cls ? (*env)->GetMethodID(env, cl_cls, "getParent", "()Ljava/lang/ClassLoader;") : NULL;
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);

    jobject all[ADH_MAX_CACHED_LOADERS + 1];
    int all_count = 0;
    if (primary) add_unique_local_loader(env, all, &all_count, ADH_MAX_CACHED_LOADERS, primary);

    // 1. Fast path: enumerate all live ClassLoader instances registered in ART's ClassLinker.
    //    Covers dynamic DexClassLoader / InMemoryDexClassLoader, plugins, WebView, ActivityThread,
    //    and thread context loaders without the stop-the-world stack-trace cost of Thread.getAllStackTraces().
    int art_found = 0;
    if (all_count < ADH_MAX_CACHED_LOADERS) {
        jobject art_loaders[ADH_MAX_CACHED_LOADERS];
        int art_n = adh_art_visit_class_loaders(env, art_loaders, ADH_MAX_CACHED_LOADERS - all_count);
        for (int i = 0; i < art_n; i++) {
            if (!art_loaders[i]) continue;
            if (all_count < ADH_MAX_CACHED_LOADERS && (!cl_cls || (*env)->IsInstanceOf(env, art_loaders[i], cl_cls))) {
                add_unique_local_loader(env, all, &all_count, ADH_MAX_CACHED_LOADERS, art_loaders[i]);
                art_found++;
            }
            if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
            (*env)->DeleteLocalRef(env, art_loaders[i]);
        }
    }

    // 2. WebView provider ClassLoader (also triggers/reads provider loader if initialized lazily).
    if (all_count < ADH_MAX_CACHED_LOADERS) {
        jclass wvf_cls = (*env)->FindClass(env, "android/webkit/WebViewFactory");
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); wvf_cls = NULL; }
        if (wvf_cls) {
            jmethodID get_prov_cl = (*env)->GetStaticMethodID(env, wvf_cls, "getProviderClassLoader", "()Ljava/lang/ClassLoader;");
            if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); get_prov_cl = NULL; }
            if (get_prov_cl) {
                jobject wv_cl = (*env)->CallStaticObjectMethod(env, wvf_cls, get_prov_cl);
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); wv_cl = NULL; }
                if (wv_cl) {
                    add_loader_chain(env, all, &all_count, ADH_MAX_CACHED_LOADERS, wv_cl, get_parent);
                    (*env)->DeleteLocalRef(env, wv_cl);
                }
            }
            (*env)->DeleteLocalRef(env, wvf_cls);
        }
    }

    // 3. Java-side fallbacks only when ART ClassLinker walk is unavailable (older/custom ART).
    if (art_found == 0 && all_count < ADH_MAX_CACHED_LOADERS) {
        // 3a. ActivityThread.mPackages / mResourcePackages LoadedApk ClassLoaders.
        jclass at_cls = (*env)->FindClass(env, "android/app/ActivityThread");
        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); at_cls = NULL; }
        if (at_cls) {
            jmethodID cur_at = (*env)->GetStaticMethodID(env, at_cls, "currentActivityThread", "()Landroid/app/ActivityThread;");
            jobject at_obj = cur_at ? (*env)->CallStaticObjectMethod(env, at_cls, cur_at) : NULL;
            if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); at_obj = NULL; }
            if (at_obj) {
                jfieldID f_pkgs = (*env)->GetFieldID(env, at_cls, "mPackages", "Landroid/util/ArrayMap;");
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); f_pkgs = NULL; }
                if (f_pkgs) {
                    jobject pkgs = (*env)->GetObjectField(env, at_obj, f_pkgs);
                    if (pkgs) {
                        collect_map_loaded_apk_loaders(env, pkgs, all, &all_count, ADH_MAX_CACHED_LOADERS, get_parent);
                        (*env)->DeleteLocalRef(env, pkgs);
                    }
                }
                jfieldID f_rpkgs = (*env)->GetFieldID(env, at_cls, "mResourcePackages", "Landroid/util/ArrayMap;");
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); f_rpkgs = NULL; }
                if (f_rpkgs) {
                    jobject rpkgs = (*env)->GetObjectField(env, at_obj, f_rpkgs);
                    if (rpkgs) {
                        collect_map_loaded_apk_loaders(env, rpkgs, all, &all_count, ADH_MAX_CACHED_LOADERS, get_parent);
                        (*env)->DeleteLocalRef(env, rpkgs);
                    }
                }
                (*env)->DeleteLocalRef(env, at_obj);
            }
            (*env)->DeleteLocalRef(env, at_cls);
        }

        // 3b. android.app.ApplicationLoaders.getDefault().mLoaders.
        if (all_count < ADH_MAX_CACHED_LOADERS) {
            jclass al_cls = (*env)->FindClass(env, "android/app/ApplicationLoaders");
            if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); al_cls = NULL; }
            if (al_cls) {
                jmethodID get_def = (*env)->GetStaticMethodID(env, al_cls, "getDefault", "()Landroid/app/ApplicationLoaders;");
                jfieldID f_loaders = (*env)->GetFieldID(env, al_cls, "mLoaders", "Landroid/util/ArrayMap;");
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); get_def = NULL; f_loaders = NULL; }
                jobject al_obj = get_def ? (*env)->CallStaticObjectMethod(env, al_cls, get_def) : NULL;
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); al_obj = NULL; }
                jobject loaders_map = (al_obj && f_loaders) ? (*env)->GetObjectField(env, al_obj, f_loaders) : NULL;
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); loaders_map = NULL; }
                if (loaders_map) {
                    jclass m_cls = (*env)->FindClass(env, "java/util/Map");
                    jclass c_cls = (*env)->FindClass(env, "java/util/Collection");
                    jclass i_cls = (*env)->FindClass(env, "java/util/Iterator");
                    jmethodID vals_m = m_cls ? (*env)->GetMethodID(env, m_cls, "values", "()Ljava/util/Collection;") : NULL;
                    jmethodID iter_m = c_cls ? (*env)->GetMethodID(env, c_cls, "iterator", "()Ljava/util/Iterator;") : NULL;
                    jmethodID has_n = i_cls ? (*env)->GetMethodID(env, i_cls, "hasNext", "()Z") : NULL;
                    jmethodID next_m = i_cls ? (*env)->GetMethodID(env, i_cls, "next", "()Ljava/lang/Object;") : NULL;
                    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); vals_m = NULL; }
                    jobject vals = vals_m ? (*env)->CallObjectMethod(env, loaders_map, vals_m) : NULL;
                    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); vals = NULL; }
                    jobject it = (vals && iter_m) ? (*env)->CallObjectMethod(env, vals, iter_m) : NULL;
                    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); it = NULL; }
                    while (it && all_count < ADH_MAX_CACHED_LOADERS && (*env)->CallBooleanMethod(env, it, has_n)) {
                        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); break; }
                        jobject ldr = (*env)->CallObjectMethod(env, it, next_m);
                        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); break; }
                        if (ldr) {
                            if (!cl_cls || (*env)->IsInstanceOf(env, ldr, cl_cls)) {
                                add_loader_chain(env, all, &all_count, ADH_MAX_CACHED_LOADERS, ldr, get_parent);
                            }
                            (*env)->DeleteLocalRef(env, ldr);
                        }
                    }
                    if (it) (*env)->DeleteLocalRef(env, it);
                    if (vals) (*env)->DeleteLocalRef(env, vals);
                    if (m_cls) (*env)->DeleteLocalRef(env, m_cls);
                    if (c_cls) (*env)->DeleteLocalRef(env, c_cls);
                    if (i_cls) (*env)->DeleteLocalRef(env, i_cls);
                    (*env)->DeleteLocalRef(env, loaders_map);
                }
                if (al_obj) (*env)->DeleteLocalRef(env, al_obj);
                (*env)->DeleteLocalRef(env, al_cls);
            }
        }

        // 3c. All live Thread contextClassLoaders.
        if (all_count < ADH_MAX_CACHED_LOADERS) {
            jclass thread_cls = (*env)->FindClass(env, "java/lang/Thread");
            jclass map_cls = (*env)->FindClass(env, "java/util/Map");
            jclass set_cls = (*env)->FindClass(env, "java/util/Set");
            jclass it_cls = (*env)->FindClass(env, "java/util/Iterator");
            if (thread_cls && map_cls && set_cls && it_cls) {
                jmethodID get_all = (*env)->GetStaticMethodID(env, thread_cls, "getAllStackTraces", "()Ljava/util/Map;");
                jmethodID key_set = (*env)->GetMethodID(env, map_cls, "keySet", "()Ljava/util/Set;");
                jmethodID iter_m = (*env)->GetMethodID(env, set_cls, "iterator", "()Ljava/util/Iterator;");
                jmethodID has_next = (*env)->GetMethodID(env, it_cls, "hasNext", "()Z");
                jmethodID next_m = (*env)->GetMethodID(env, it_cls, "next", "()Ljava/lang/Object;");
                jmethodID get_ccl = (*env)->GetMethodID(env, thread_cls, "getContextClassLoader", "()Ljava/lang/ClassLoader;");
                if (!adh_jni_exception_check(env) && get_all && key_set && iter_m && has_next && next_m && get_ccl) {
                    jobject map = (*env)->CallStaticObjectMethod(env, thread_cls, get_all);
                    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); map = NULL; }
                    jobject set = map ? (*env)->CallObjectMethod(env, map, key_set) : NULL;
                    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); set = NULL; }
                    jobject it = set ? (*env)->CallObjectMethod(env, set, iter_m) : NULL;
                    if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); it = NULL; }
                    while (it && all_count < ADH_MAX_CACHED_LOADERS && (*env)->CallBooleanMethod(env, it, has_next)) {
                        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); break; }
                        jobject th = (*env)->CallObjectMethod(env, it, next_m);
                        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); break; }
                        if (!th) continue;
                        jobject ccl = (*env)->CallObjectMethod(env, th, get_ccl);
                        (*env)->DeleteLocalRef(env, th);
                        if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); ccl = NULL; }
                        if (ccl) {
                            add_loader_chain(env, all, &all_count, ADH_MAX_CACHED_LOADERS, ccl, get_parent);
                            (*env)->DeleteLocalRef(env, ccl);
                        }
                    }
                    if (it) (*env)->DeleteLocalRef(env, it);
                    if (set) (*env)->DeleteLocalRef(env, set);
                    if (map) (*env)->DeleteLocalRef(env, map);
                } else {
                    adh_jni_exception_clear(env);
                }
            }
            if (thread_cls) (*env)->DeleteLocalRef(env, thread_cls);
            if (map_cls) (*env)->DeleteLocalRef(env, map_cls);
            if (set_cls) (*env)->DeleteLocalRef(env, set_cls);
            if (it_cls) (*env)->DeleteLocalRef(env, it_cls);
        }
    }
    if (cl_cls) (*env)->DeleteLocalRef(env, cl_cls);

    // Update weak cache and populate out_list (excluding primary).
    pthread_mutex_lock(&g_loader_cache_lock);
    for (int i = 0; i < g_cached_loader_count; i++) {
        if (g_cached_loaders[i]) (*env)->DeleteWeakGlobalRef(env, g_cached_loaders[i]);
        g_cached_loaders[i] = NULL;
    }
    g_cached_loader_count = 0;
    for (int i = 0; i < all_count; i++) {
        if (primary && (*env)->IsSameObject(env, all[i], primary)) {
            (*env)->DeleteLocalRef(env, all[i]);
            continue;
        }
        if (g_cached_loader_count < ADH_MAX_CACHED_LOADERS) {
            jweak w = (*env)->NewWeakGlobalRef(env, all[i]);
            if (w) g_cached_loaders[g_cached_loader_count++] = w;
            else if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
        }
        if (count < cap) out_list[count++] = all[i];
        else (*env)->DeleteLocalRef(env, all[i]);
    }
    g_cached_loader_ms = now;
    pthread_mutex_unlock(&g_loader_cache_lock);
    return count;
}

static jclass try_load_in_loader(JNIEnv *env, jobject loader, jclass class_cls,
                                 jmethodID for_name, jmethodID load_class,
                                 jstring dot_name_j, int initialize,
                                 char *exc_out, size_t exc_size) {
    if (!loader || !dot_name_j) return NULL;
    jclass found = NULL;
    if (initialize && class_cls && for_name) {
        found = (jclass)(*env)->CallStaticObjectMethod(env, class_cls, for_name, dot_name_j, JNI_TRUE, loader);
    } else if (load_class) {
        found = (jclass)(*env)->CallObjectMethod(env, loader, load_class, dot_name_j);
    }
    if (adh_jni_exception_check(env)) {
        if (exc_out && exc_size > 0 && !exc_out[0]) {
            jthrowable exc = (*env)->ExceptionOccurred(env);
            adh_jni_exception_clear(env);
            if (exc) {
                jclass obj_cls = (*env)->FindClass(env, "java/lang/Object");
                jmethodID to_str = obj_cls ? (*env)->GetMethodID(env, obj_cls, "toString", "()Ljava/lang/String;") : NULL;
                jstring txt = to_str ? (jstring)(*env)->CallObjectMethod(env, exc, to_str) : NULL;
                if (adh_jni_exception_check(env)) { adh_jni_exception_clear(env); txt = NULL; }
                if (txt) {
                    const char *s = (*env)->GetStringUTFChars(env, txt, NULL);
                    if (s) {
                        strncpy(exc_out, s, exc_size - 1);
                        exc_out[exc_size - 1] = 0;
                        (*env)->ReleaseStringUTFChars(env, txt, s);
                    }
                    (*env)->DeleteLocalRef(env, txt);
                }
                if (obj_cls) (*env)->DeleteLocalRef(env, obj_cls);
                (*env)->DeleteLocalRef(env, exc);
            }
        } else {
            adh_jni_exception_clear(env);
        }
        if (found) { (*env)->DeleteLocalRef(env, found); found = NULL; }
    }
    return found;
}

jclass adh_jni_find_class(JNIEnv *env, const char *class_name, int initialize,
                          int *loaders_searched_out, char *loader_desc_out, size_t loader_desc_size,
                          char *error_out, size_t error_size) {
    if (loaders_searched_out) *loaders_searched_out = 0;
    if (loader_desc_out && loader_desc_size > 0) loader_desc_out[0] = 0;
    if (error_out && error_size > 0) error_out[0] = 0;
    if (!env || !class_name || !class_name[0]) {
        if (error_out && error_size > 0) snprintf(error_out, error_size, "missing className or JNIEnv");
        return NULL;
    }

    int ours = adh_jni_ours_enter();
    jobject primary = adh_jni_app_class_loader(env);
    if (!primary) {
        adh_jni_ours_leave(ours);
        if (error_out && error_size > 0) snprintf(error_out, error_size, "no app ClassLoader available");
        return NULL;
    }

    char dot_name[512];
    size_t n = strlen(class_name);
    if (n >= sizeof(dot_name)) n = sizeof(dot_name) - 1;
    for (size_t i = 0; i < n; i++) dot_name[i] = class_name[i] == '/' ? '.' : class_name[i];
    dot_name[n] = 0;

    jclass class_cls = (*env)->FindClass(env, "java/lang/Class");
    jclass cl_cls = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID for_name = class_cls
        ? (*env)->GetStaticMethodID(env, class_cls, "forName", "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;")
        : NULL;
    jmethodID load_class = cl_cls
        ? (*env)->GetMethodID(env, cl_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
        : NULL;
    if (adh_jni_exception_check(env)) adh_jni_exception_clear(env);
    jstring dot_j = (*env)->NewStringUTF(env, dot_name);

    int searched = 1;
    char primary_exc[256] = "";
    jclass found = try_load_in_loader(env, primary, class_cls, for_name, load_class, dot_j, initialize,
                                      primary_exc, sizeof(primary_exc));
    jobject matched_loader = found ? primary : NULL;

    // Fast path missed: walk all live secondary ClassLoaders (dynamic dex, plugins, WebView).
    jobject secondary[ADH_MAX_CACHED_LOADERS];
    int sec_count = 0;
    if (!found) {
        sec_count = collect_secondary_loaders(env, primary, secondary, ADH_MAX_CACHED_LOADERS);
        for (int i = 0; i < sec_count; i++) {
            searched++;
            found = try_load_in_loader(env, secondary[i], class_cls, for_name, load_class, dot_j, initialize, NULL, 0);
            if (found) {
                matched_loader = secondary[i];
                break;
            }
        }
    }

    if (loaders_searched_out) *loaders_searched_out = searched;

    if (found && loader_desc_out && loader_desc_size > 0 && matched_loader) {
        jclass mc = (*env)->GetObjectClass(env, matched_loader);
        if (mc) {
            adh_jni_class_name(env, mc, loader_desc_out, loader_desc_size);
            (*env)->DeleteLocalRef(env, mc);
        }
    } else if (!found && error_out && error_size > 0) {
        char primary_cls[128] = "";
        jclass pc = (*env)->GetObjectClass(env, primary);
        if (pc) {
            adh_jni_class_name(env, pc, primary_cls, sizeof(primary_cls));
            (*env)->DeleteLocalRef(env, pc);
        }
        snprintf(error_out, error_size,
                 "%s: %s (searched %d ClassLoader%s; primary=%s)%s%s",
                 initialize ? "target class not initialized" : "target class not found",
                 dot_name,
                 searched,
                 searched == 1 ? "" : "s",
                 primary_cls[0] ? primary_cls : "unknown",
                 primary_exc[0] ? ": " : "",
                 primary_exc[0] ? primary_exc : "");
    }

    for (int i = 0; i < sec_count; i++) (*env)->DeleteLocalRef(env, secondary[i]);
    if (dot_j) (*env)->DeleteLocalRef(env, dot_j);
    if (cl_cls) (*env)->DeleteLocalRef(env, cl_cls);
    if (class_cls) (*env)->DeleteLocalRef(env, class_cls);
    (*env)->DeleteLocalRef(env, primary);
    adh_jni_ours_leave(ours);
    return found;
}
