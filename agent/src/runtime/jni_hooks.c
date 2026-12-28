// Global JNIEnv->RegisterNatives hook. The wrapper observes every native-method
// registration and forwards to the original JNI table entry. It is deliberately
// small and bounded: one JNI_NATIVE capture event per registered method (max 16/table),
// no allocation in the target while the registration lock is held.
#include "jni_hooks.h"
#include "../bootstrap/runtime_control.h"

#include "../bootstrap/agent_internal.h"
#include "../capture/capture.h"
#include "../hook/got.h"
#include "../runtime/jni.h"
#ifdef ADH_HAVE_INLINE_HOOK
#include "../hook/native_inline.h"
#endif

#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>

typedef jint (*register_natives_fn)(JNIEnv *, jclass, const JNINativeMethod *, jint);

static pthread_mutex_t g_jni_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_jni_hook_installed = 0;
static void *g_jni_hook_target = NULL;
static void *g_jni_hook_original_ptr = NULL;
static unsigned char g_jni_pristine_bytes[24];
static int g_jni_hook_retired, g_jni_hook_installing;
static unsigned long long g_jni_hook_hits = 0;
static int g_jni_hook_last_count = 0;
static char g_jni_hook_error[256] = "";
static __thread int g_jni_hook_in_wrapper = 0;
static uint64_t g_jni_controller_epoch;
static int g_jni_observing=1;
static unsigned char g_jni_installed_bytes[24];
static int g_jni_installed_size;

// A registration is a one-shot event: it happens during library init, usually before capture is
// armed, so pushing it only as a capture record loses it exactly when the caller needs it (the
// field report: "hook installed, hits=6, but nothing to read"). Keep the last N registrations in a
// bounded ring here and expose them through jni_hook action:list.
#define ADH_JNI_REG_SLOTS 256
typedef struct {
    unsigned int seq;
    char cls[192];
    char method[64];
    char signature[256];
    unsigned long long fn;
} adh_jni_registration;
static adh_jni_registration g_jni_regs[ADH_JNI_REG_SLOTS];
static unsigned int g_jni_reg_seq = 0;

static void remember_registration(const char *cls, const char *method, const char *signature, void *fn) {
    unsigned int seq = __atomic_add_fetch(&g_jni_reg_seq, 1, __ATOMIC_RELAXED);
    adh_jni_registration *slot = &g_jni_regs[(seq - 1) % ADH_JNI_REG_SLOTS];
    snprintf(slot->cls, sizeof(slot->cls), "%s", cls ? cls : "");
    snprintf(slot->method, sizeof(slot->method), "%s", method ? method : "");
    snprintf(slot->signature, sizeof(slot->signature), "%s", signature ? signature : "");
    slot->fn = (unsigned long long)(uintptr_t)fn;
    __atomic_store_n(&slot->seq, seq, __ATOMIC_RELEASE);
}

static void set_jni_error(const char *message) {
    snprintf(g_jni_hook_error, sizeof(g_jni_hook_error), "%s", message ? message : "");
}

static int prepare_register_hook(void *target,void *wrapper) {
#ifdef ADH_HAVE_INLINE_HOOK
    pthread_mutex_lock(&g_jni_hook_lock);
    if(g_jni_hook_installed || g_jni_hook_installing || g_jni_hook_retired) {pthread_mutex_unlock(&g_jni_hook_lock);return 0;}
    g_jni_hook_installing=1;
    __atomic_store_n(&g_jni_observing,0,__ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_jni_hook_lock);
    int ok=adh_mem_read_direct(g_jni_pristine_bytes,sizeof(g_jni_pristine_bytes),(uintptr_t)target)==sizeof(g_jni_pristine_bytes) &&
        adh_inline_hook(target,wrapper,&g_jni_hook_original_ptr) && __atomic_load_n(&g_jni_hook_original_ptr,__ATOMIC_ACQUIRE);
    pthread_mutex_lock(&g_jni_hook_lock);
    g_jni_hook_installing=0;
    // Reserve the installation before the caller fills observation-only diagnostics.
    if(ok) g_jni_hook_installed=1;
    pthread_mutex_unlock(&g_jni_hook_lock);return ok;
#else
    (void)target;(void)wrapper;return 0;
#endif
}

static jint JNICALL register_natives_wrapper(JNIEnv *env, jclass clazz,
                                             const JNINativeMethod *methods, jint nMethods) {
    register_natives_fn original =
        (register_natives_fn)__atomic_load_n(&g_jni_hook_original_ptr, __ATOMIC_ACQUIRE);
    if (!original) return JNI_ERR;
    if(!__atomic_load_n(&g_jni_observing,__ATOMIC_ACQUIRE)||!adh_controller_epoch_active(__atomic_load_n(&g_jni_controller_epoch,__ATOMIC_ACQUIRE)))return original(env,clazz,methods,nMethods);
    if (g_jni_hook_in_wrapper) return original(env, clazz, methods, nMethods);

    g_jni_hook_in_wrapper = 1;
    __atomic_add_fetch(&g_jni_hook_hits, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_jni_hook_last_count, nMethods > 0 ? nMethods : 0, __ATOMIC_RELAXED);

    if (methods && nMethods > 0) {
        char class_name[192];
        char class_escaped[400];
        adh_jni_class_name(env, clazz, class_name, sizeof(class_name));
        json_escape(class_name, class_escaped, sizeof(class_escaped));
        int limit = nMethods > 16 ? 16 : (int)nMethods;
        for (int i = 0; i < limit; i++) {
            char name_escaped[256], signature_escaped[256], event[1024];
            json_escape(methods[i].name ? methods[i].name : "", name_escaped, sizeof(name_escaped));
            json_escape(methods[i].signature ? methods[i].signature : "", signature_escaped,
                        sizeof(signature_escaped));
            snprintf(event, sizeof(event),
                     "{\"class\":\"%s\",\"method\":\"%s\",\"signature\":\"%s\","
                     "\"fnPtr\":\"0x%llx\",\"index\":%d,\"total\":%d}",
                     class_escaped, name_escaped, signature_escaped,
                     (unsigned long long)(uintptr_t)methods[i].fnPtr, i, (int)nMethods);
            adh_capture_push_text("JNI_NATIVE", event);
            remember_registration(class_name, methods[i].name, methods[i].signature, methods[i].fnPtr);
        }
    }

    jint result = original(env, clazz, methods, nMethods);
    g_jni_hook_in_wrapper = 0;
    return result;
}

static void install_early_owned(void) {
#ifdef ADH_HAVE_INLINE_HOOK
    pthread_mutex_lock(&g_jni_hook_lock);
    int already = g_jni_hook_installed;
    pthread_mutex_unlock(&g_jni_hook_lock);
    if (already) return;
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) return;
    void *target = (void *)(*env)->RegisterNatives;
    adh_jni_detach(did_attach);
    if (!target) return;
    /* Dobby must publish its trampoline directly, never the patched entry. */

    if (!prepare_register_hook(target,(void *)register_natives_wrapper)) {
        /* Retain any trampoline already published by a partially completed install. */
        return;
    }

    pthread_mutex_lock(&g_jni_hook_lock);
    g_jni_hook_target = target;
    __atomic_store_n(&g_jni_controller_epoch,adh_controller_current_epoch(),__ATOMIC_RELEASE);__atomic_store_n(&g_jni_observing,1,__ATOMIC_RELEASE);
    if(adh_mem_read_direct(g_jni_installed_bytes,sizeof(g_jni_installed_bytes),(unsigned long long)(uintptr_t)target)==sizeof(g_jni_installed_bytes))g_jni_installed_size=sizeof(g_jni_installed_bytes);
    g_jni_hook_installed = 1;
    g_jni_hook_hits = 0;
    g_jni_hook_last_count = 0;
    set_jni_error("");
    pthread_mutex_unlock(&g_jni_hook_lock);
    adh_controller_resource("jni-register","RegisterNatives",g_jni_controller_epoch);
#endif
}

void adh_jni_hook_install_early(void) {
    if(!adh_controller_async_begin(0))return;
    uint64_t previous=adh_controller_context_enter(0);install_early_owned();
    adh_controller_context_leave(previous);adh_controller_async_end(0);
}

static void send_jni_hook_result(int fd, const char *id, const char *action, int ok,
                                 const char *error) {
    char idj[128], actionj[128], errorj[1024];
    json_escape(id, idj, sizeof(idj));
    json_escape(action ? action : "", actionj, sizeof(actionj));
    json_escape(error ? error : "", errorj, sizeof(errorj));
    char out[2048];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_hook\",\"ok\":%s,"
             "\"action\":\"%s\",\"installed\":%s,\"hits\":%llu,\"lastCount\":%d,"
             "\"target\":\"0x%llx\",\"error\":\"%s\"}\n",
             idj, ok ? "true" : "false", actionj,
             g_jni_hook_installed ? "true" : "false",
             (unsigned long long)g_jni_hook_hits, g_jni_hook_last_count,
             (unsigned long long)(uintptr_t)g_jni_hook_target, errorj);
    send_line(fd, out);
}

void adh_cmd_jni_hook(int fd, const char *id, const char *action) {
#ifndef ADH_HAVE_INLINE_HOOK
    (void)fd; (void)id; (void)action;
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    char out[260];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_hook\",\"ok\":false,"
             "\"error\":\"inline hook backend not built\"}\n", idj);
    send_line(fd, out);
#else
    if (!action || !action[0]) {
        send_jni_hook_result(fd, id, action, 0, "jni_hook requires action: install | uninstall | status");
        return;
    }
    if (strcmp(action, "install") == 0) {
        if(!adh_controller_install_permitted(adh_controller_current_epoch())||!adh_controller_resource_allowed("jni-register","RegisterNatives",adh_controller_current_epoch())){send_jni_hook_result(fd,id,action,0,"controller fenced or JNI resource not owned");return;}
        int did_attach = 0;
        JNIEnv *env = adh_jni_attach(&did_attach);
        if (!env) {
            send_jni_hook_result(fd, id, action, 0, "no JavaVM/JNIEnv");
            return;
        }
        void *target = (void *)(*env)->RegisterNatives;
        adh_jni_detach(did_attach);
        if (!target) {
            send_jni_hook_result(fd, id, action, 0, "JNIEnv->RegisterNatives is null");
            return;
        }
        pthread_mutex_lock(&g_jni_hook_lock);
        if (g_jni_hook_installed || g_jni_hook_installing || g_jni_hook_retired) {
            pthread_mutex_unlock(&g_jni_hook_lock);
            send_jni_hook_result(fd, id, action, 0, "RegisterNatives hook installed, installing or retired; a retired hook needs process restart");
            return;
        }
        pthread_mutex_unlock(&g_jni_hook_lock);

        // The pinned DobbyHook stores *origin_call at +0xc4 before Commit at +0xc8.
        // Passing the shared slot closes the wrapper-publication window.
        /* Dobby must publish its trampoline directly, never the patched entry. */

        if (!prepare_register_hook(target,(void *)register_natives_wrapper)) {
            /* Retain any trampoline already published by a partially completed install. */
            send_jni_hook_result(fd, id, action, 0, "inline hook installation failed");
            return;
        }

        pthread_mutex_lock(&g_jni_hook_lock);
        g_jni_hook_target = target;
        __atomic_store_n(&g_jni_controller_epoch,adh_controller_current_epoch(),__ATOMIC_RELEASE);__atomic_store_n(&g_jni_observing,1,__ATOMIC_RELEASE);
        if(adh_mem_read_direct(g_jni_installed_bytes,sizeof(g_jni_installed_bytes),(unsigned long long)(uintptr_t)target)==sizeof(g_jni_installed_bytes))g_jni_installed_size=sizeof(g_jni_installed_bytes);
        g_jni_hook_installed = 1;
        g_jni_hook_hits = 0;
        g_jni_hook_last_count = 0;
        set_jni_error("");
        pthread_mutex_unlock(&g_jni_hook_lock);
        adh_controller_resource("jni-register","RegisterNatives",g_jni_controller_epoch);
        send_jni_hook_result(fd, id, action, 1, "");
        return;
    }
    if (strcmp(action, "uninstall") == 0) {
        if(!adh_controller_resource_allowed("jni-register","RegisterNatives",adh_controller_current_epoch())){send_jni_hook_result(fd,id,action,0,"JNI resource not owned");return;}
        pthread_mutex_lock(&g_jni_hook_lock);
        if (!g_jni_hook_installed || !g_jni_hook_target) {
            pthread_mutex_unlock(&g_jni_hook_lock);
            send_jni_hook_result(fd, id, action, 0, "RegisterNatives hook is not installed");
            return;
        }
        void *target = g_jni_hook_target;
        pthread_mutex_unlock(&g_jni_hook_lock);
        unsigned char live[24];if(g_jni_installed_size!=sizeof(live)||adh_mem_read_direct(live,sizeof(live),(unsigned long long)(uintptr_t)target)!=sizeof(live)||memcmp(live,g_jni_installed_bytes,sizeof(live))){send_jni_hook_result(fd,id,action,0,"ownership-lost: current RegisterNatives patch differs; left untouched");return;}
        __atomic_store_n(&g_jni_observing,0,__ATOMIC_RELEASE);
        // DobbyDestroy may free the trampoline while a pre-entry thread still
        // holds this wrapper address. Restore bytes but retain its forwarding context.
        int ok = adh_patch_code_bytes(target,g_jni_pristine_bytes,sizeof(g_jni_pristine_bytes));
        pthread_mutex_lock(&g_jni_hook_lock);
        if (ok) {
            g_jni_hook_installed = 0;
            g_jni_hook_retired = 1;
            set_jni_error("");
        } else {
            set_jni_error("inline unhook failed");
        }
        pthread_mutex_unlock(&g_jni_hook_lock);
        if(ok)adh_controller_resource_done("jni-register","RegisterNatives",adh_controller_current_epoch(),1);
        send_jni_hook_result(fd, id, action, ok ? 1 : 0, ok ? "" : "inline unhook failed");
        return;
    }
    if (strcmp(action, "list") == 0) {
        unsigned int total = __atomic_load_n(&g_jni_reg_seq, __ATOMIC_ACQUIRE);
        unsigned int count = total < ADH_JNI_REG_SLOTS ? total : ADH_JNI_REG_SLOTS;
        char idj[128]; json_escape(id, idj, sizeof(idj));
        size_t cap = (size_t)count * 720 + 1024;
        char *out = (char *)malloc(cap);
        if (!out) { send_jni_hook_result(fd, id, action, 0, "out of memory"); return; }
        size_t len = 0;
        len += snprintf(out + len, cap - len,
                        "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_hook\",\"ok\":true,"
                        "\"action\":\"list\",\"installed\":%s,\"total\":%u,\"count\":%u,"
                        "\"registrations\":[",
                        idj, g_jni_hook_installed ? "true" : "false", total, count);
        int written = 0;
        for (unsigned int i = 0; i < count; i++) {
            /* Oldest first: seq numbers run (total-count+1)..total. */
            unsigned int seq = total - count + 1 + i;
            adh_jni_registration *r = &g_jni_regs[(seq - 1) % ADH_JNI_REG_SLOTS];
            if (__atomic_load_n(&r->seq, __ATOMIC_ACQUIRE) != seq) continue;
            char cls_escaped[400], method_escaped[160], signature_escaped[560];
            json_escape(r->cls, cls_escaped, sizeof(cls_escaped));
            json_escape(r->method, method_escaped, sizeof(method_escaped));
            json_escape(r->signature, signature_escaped, sizeof(signature_escaped));
            len += snprintf(out + len, cap > len ? cap - len : 0,
                            "%s{\"seq\":%u,\"class\":\"%s\",\"method\":\"%s\",\"signature\":\"%s\",\"fnPtr\":\"0x%llx\"}",
                            written ? "," : "", seq, cls_escaped, method_escaped, signature_escaped, r->fn);
            written++;
        }
        len += snprintf(out + len, cap > len ? cap - len : 0, "]}\n");
        send_line(fd, out);
        free(out);
        return;
    }
    if (strcmp(action, "status") == 0) {
        send_jni_hook_result(fd, id, action, 1, g_jni_hook_error);
        return;
    }
    send_jni_hook_result(fd, id, action, 0, "jni_hook requires action: install | uninstall | status");
#endif
}

int adh_jni_hook_revoke_owned(uint64_t epoch) {
    if(g_jni_controller_epoch!=epoch)return 0;
    __atomic_store_n(&g_jni_observing,0,__ATOMIC_RELEASE);
    return 2;
}
