// Global JNIEnv->RegisterNatives hook via JNINativeInterface table-slot swap.
// Swapping the function-table entry (the exact same mechanism jni_env_hooks.c uses
// for all 228 other JNIEnv entries) avoids inline-patching libart.so code, eliminating
// Dobby near-branch / ARM64 BTI+PAC SIGILL crashes and enabling clean atomic uninstall.
#include "jni_hooks.h"
#include "jni_env_hooks.h"
#include "../bootstrap/runtime_control.h"

#include "../bootstrap/agent_internal.h"
#include "../capture/capture.h"
#include "../hook/got.h"
#include "../runtime/jni.h"

#include <jni.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef jint (JNICALL *register_natives_fn)(JNIEnv *, jclass, const JNINativeMethod *, jint);

// JNI specification slot index for RegisterNatives (immediately before UnregisterNatives at 216).
#define ADH_JNI_SPEC_REGISTER_NATIVES 215
_Static_assert(offsetof(struct JNINativeInterface, RegisterNatives) ==
               (size_t)ADH_JNI_SPEC_REGISTER_NATIVES * sizeof(void *),
               "JNIEnv RegisterNatives slot index mismatch");

static pthread_mutex_t g_jni_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_jni_hook_installed = 0;
static void **g_jni_hook_slot = NULL;
static void *g_jni_hook_target = NULL;
static void *g_jni_hook_original_ptr = NULL;
static unsigned long long g_jni_hook_hits = 0;
static int g_jni_hook_last_count = 0;
static char g_jni_hook_error[256] = "";
static __thread int g_jni_hook_in_wrapper = 0;
static uint64_t g_jni_controller_epoch;
static int g_jni_observing = 0;

// A registration is a one-shot event: it happens during library init, usually before capture is
// armed, so pushing it only as a capture record loses it exactly when the caller needs it (the
// field report: "hook installed, hits=6, but nothing to read"). Keep the last N registrations in a
// bounded ring here and expose them through jni_hook action:list.
#define ADH_JNI_REG_SLOTS 1024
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

static jint JNICALL register_natives_wrapper(JNIEnv *env, jclass clazz,
                                             const JNINativeMethod *methods, jint nMethods) {
    register_natives_fn original =
        (register_natives_fn)__atomic_load_n(&g_jni_hook_original_ptr, __ATOMIC_ACQUIRE);
    if (!original) return JNI_ERR;
    if (!__atomic_load_n(&g_jni_observing, __ATOMIC_ACQUIRE) ||
        !adh_controller_epoch_active(__atomic_load_n(&g_jni_controller_epoch, __ATOMIC_ACQUIRE))) {
        return original(env, clazz, methods, nMethods);
    }
    if (g_jni_hook_in_wrapper) return original(env, clazz, methods, nMethods);

    g_jni_hook_in_wrapper = 1;
    __atomic_add_fetch(&g_jni_hook_hits, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_jni_hook_last_count, nMethods > 0 ? nMethods : 0, __ATOMIC_RELAXED);

    if (methods && nMethods > 0) {
        char class_name[192];
        char class_escaped[400];
        int prev_ours = adh_jni_ours_enter();
        adh_jni_class_name(env, clazz, class_name, sizeof(class_name));
        adh_jni_ours_leave(prev_ours);
        json_escape(class_name, class_escaped, sizeof(class_escaped));
        int emit_limit = nMethods > 64 ? 64 : (int)nMethods;
        int record_limit = nMethods > ADH_JNI_REG_SLOTS ? ADH_JNI_REG_SLOTS : (int)nMethods;
        long tid = (long)syscall(SYS_gettid);
        char tname[16] = {0}, tname_escaped[64] = {0};
        if (prctl(PR_GET_NAME, (unsigned long)tname, 0, 0, 0) != 0) tname[0] = '\0';
        tname[sizeof(tname) - 1] = '\0';
        json_escape(tname, tname_escaped, sizeof(tname_escaped));
        // ADH-11: always remember ALL registered methods (up to 1024) in g_jni_regs so
        // jni_hook(action="list") never drops methods past index 15! Emit up to 64 live events
        // plus an explicit truncatedCount summary if nMethods > 64.
        for (int i = 0; i < record_limit; i++) {
            remember_registration(class_name, methods[i].name, methods[i].signature, methods[i].fnPtr);
            if (i < emit_limit) {
                char name_escaped[256], signature_escaped[256], event[1152];
                json_escape(methods[i].name ? methods[i].name : "", name_escaped, sizeof(name_escaped));
                json_escape(methods[i].signature ? methods[i].signature : "", signature_escaped,
                            sizeof(signature_escaped));
                snprintf(event, sizeof(event),
                         "{\"class\":\"%s\",\"method\":\"%s\",\"signature\":\"%s\","
                         "\"fnPtr\":\"0x%llx\",\"index\":%d,\"total\":%d,\"tid\":%ld,\"thread\":\"%s\"}",
                         class_escaped, name_escaped, signature_escaped,
                         (unsigned long long)(uintptr_t)methods[i].fnPtr, i, (int)nMethods, tid, tname_escaped);
                adh_capture_push_text("JNI_NATIVE", event);
            }
        }
        if ((int)nMethods > emit_limit) {
            char summary[512];
            snprintf(summary, sizeof(summary),
                     "{\"class\":\"%s\",\"summary\":true,\"emitted\":%d,\"recorded\":%d,\"total\":%d,\"truncatedCount\":%d,\"tid\":%ld,\"thread\":\"%s\"}",
                     class_escaped, emit_limit, record_limit, (int)nMethods, (int)nMethods - emit_limit, tid, tname_escaped);
            adh_capture_push_text("JNI_NATIVE", summary);
        }
    }

    jint result = original(env, clazz, methods, nMethods);
    g_jni_hook_in_wrapper = 0;
    return result;
}

_Static_assert(__builtin_types_compatible_p(__typeof__(((struct JNINativeInterface *)0)->RegisterNatives),
                                            __typeof__(&register_natives_wrapper)),
               "register_natives_wrapper signature mismatch");

static int install_register_table_hook(uint64_t epoch, char *error, size_t error_size) {
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) {
        snprintf(error, error_size, "no JavaVM/JNIEnv");
        return 0;
    }
    struct JNINativeInterface *table = (struct JNINativeInterface *)(*env);
    adh_jni_detach(did_attach);
    if (!table) {
        snprintf(error, error_size, "JNIEnv function table unavailable");
        return 0;
    }
    void **slot = (void **)&table->RegisterNatives;
    void *wrapper = (void *)register_natives_wrapper;

    pthread_mutex_lock(&g_jni_hook_lock);
    if (g_jni_hook_installed && g_jni_hook_slot == slot) {
        if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != wrapper) {
            pthread_mutex_unlock(&g_jni_hook_lock);
            snprintf(error, error_size, "RegisterNatives table entry no longer points at hook wrapper");
            return 0;
        }
        __atomic_store_n(&g_jni_controller_epoch, epoch, __ATOMIC_RELEASE);
        __atomic_store_n(&g_jni_observing, 1, __ATOMIC_RELEASE);
        g_jni_hook_hits = 0;
        g_jni_hook_last_count = 0;
        set_jni_error("");
        pthread_mutex_unlock(&g_jni_hook_lock);
        adh_controller_resource("jni-register", "RegisterNatives", epoch);
        return 1;
    }
    if (g_jni_hook_installed) {
        pthread_mutex_unlock(&g_jni_hook_lock);
        snprintf(error, error_size, "RegisterNatives hook already installed on another table");
        return 0;
    }

    void *original = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!original) {
        pthread_mutex_unlock(&g_jni_hook_lock);
        snprintf(error, error_size, "JNIEnv->RegisterNatives is null");
        return 0;
    }
    if (original == wrapper) {
        pthread_mutex_unlock(&g_jni_hook_lock);
        snprintf(error, error_size, "RegisterNatives table entry already points at hook wrapper");
        return 0;
    }

    // Publish the real implementation before swapping the table slot so any concurrent
    // RegisterNatives call landing in our wrapper immediately forwards safely.
    void *prev_original = __atomic_load_n(&g_jni_hook_original_ptr, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_jni_observing, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_jni_hook_original_ptr, original, __ATOMIC_RELEASE);
    if (!adh_swap_pointer_in_ro_page(slot, wrapper)) {
        if (!prev_original) {
            __atomic_store_n(&g_jni_hook_original_ptr, NULL, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_jni_hook_lock);
        snprintf(error, error_size, "RegisterNatives table page could not be made writable");
        return 0;
    }

    g_jni_hook_slot = slot;
    g_jni_hook_target = original;
    g_jni_hook_installed = 1;
    g_jni_hook_hits = 0;
    g_jni_hook_last_count = 0;
    __atomic_store_n(&g_jni_controller_epoch, epoch, __ATOMIC_RELEASE);
    __atomic_store_n(&g_jni_observing, 1, __ATOMIC_RELEASE);
    set_jni_error("");
    pthread_mutex_unlock(&g_jni_hook_lock);
    adh_controller_resource("jni-register", "RegisterNatives", epoch);
    return 1;
}

static int uninstall_register_table_hook(uint64_t epoch, int notify_controller, char *error, size_t error_size) {
    pthread_mutex_lock(&g_jni_hook_lock);
    if (!g_jni_hook_installed || !g_jni_hook_slot || !g_jni_hook_original_ptr) {
        pthread_mutex_unlock(&g_jni_hook_lock);
        snprintf(error, error_size, "RegisterNatives hook is not installed");
        return 0;
    }
    void **slot = g_jni_hook_slot;
    void *original = g_jni_hook_original_ptr;

    __atomic_store_n(&g_jni_observing, 0, __ATOMIC_RELEASE);
    int rc = adh_restore_pointer_if_owned(slot, (void *)register_natives_wrapper, original);
    if (rc < 0) {
        snprintf(error, error_size, "ownership-lost: current RegisterNatives table entry differs; left untouched");
        set_jni_error(error);
        pthread_mutex_unlock(&g_jni_hook_lock);
        return -1;
    }
    if (rc == 0) {
        __atomic_store_n(&g_jni_observing, 1, __ATOMIC_RELEASE);
        snprintf(error, error_size, "RegisterNatives table page could not be restored");
        set_jni_error(error);
        pthread_mutex_unlock(&g_jni_hook_lock);
        return 0;
    }

    g_jni_hook_installed = 0;
    g_jni_hook_slot = NULL;
    set_jni_error("");
    pthread_mutex_unlock(&g_jni_hook_lock);
    if (notify_controller) {
        adh_controller_resource_done("jni-register", "RegisterNatives", epoch, 1);
    }
    return 1;
}

static void install_early_owned(void) {
    char error[256] = "";
    install_register_table_hook(adh_controller_current_epoch(), error, sizeof(error));
}

void adh_jni_hook_install_early(void) {
    if(!adh_controller_async_begin(0))return;
    uint64_t previous=adh_controller_context_enter(0);install_early_owned();
    adh_controller_context_leave(previous);adh_controller_async_end(0);
}

static void send_jni_hook_result(int fd, const char *id, const char *action, int ok,
                                 const char *error) {
    char idj[64], actionj[32], errorj[512];
    json_escape(id, idj, sizeof(idj));
    json_escape(action ? action : "", actionj, sizeof(actionj));
    json_escape(error ? error : "", errorj, sizeof(errorj));
    char out[1024];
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
    if (!action || !action[0]) {
        send_jni_hook_result(fd, id, action, 0, "jni_hook requires action: install | uninstall | status | list");
        return;
    }
    if (strcmp(action, "install") == 0) {
        uint64_t epoch = adh_controller_current_epoch();
        if (!adh_controller_install_permitted(epoch) ||
            !adh_controller_resource_allowed("jni-register", "RegisterNatives", epoch)) {
            send_jni_hook_result(fd, id, action, 0, "controller fenced or JNI resource not owned");
            return;
        }
        char error[256] = "";
        int ok = install_register_table_hook(epoch, error, sizeof(error));
        send_jni_hook_result(fd, id, action, ok ? 1 : 0, ok ? "" : error);
        return;
    }
    if (strcmp(action, "uninstall") == 0) {
        uint64_t epoch = adh_controller_current_epoch();
        if (!adh_controller_resource_allowed("jni-register", "RegisterNatives", epoch)) {
            send_jni_hook_result(fd, id, action, 0, "JNI resource not owned");
            return;
        }
        char error[256] = "";
        int rc = uninstall_register_table_hook(epoch, 1, error, sizeof(error));
        send_jni_hook_result(fd, id, action, rc > 0 ? 1 : 0, rc > 0 ? "" : error);
        return;
    }
    if (strcmp(action, "list") == 0) {
        char idj[64];
        json_escape(id, idj, sizeof(idj));
        unsigned int total = __atomic_load_n(&g_jni_reg_seq, __ATOMIC_ACQUIRE);
        unsigned int count = total < ADH_JNI_REG_SLOTS ? total : ADH_JNI_REG_SLOTS;
        // Stay strictly within the 64 KiB controller_dispatch frame budget with guaranteed valid JSON closure.
        const size_t cap = 60000;
        const size_t reserve_tail = 64;
        char *out = (char *)malloc(cap);
        if (!out) { send_jni_hook_result(fd, id, action, 0, "out of memory"); return; }
        size_t len = 0;
        int hn = snprintf(out, cap,
                          "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_hook\",\"ok\":true,"
                          "\"action\":\"list\",\"installed\":%s,\"total\":%u,\"count\":%u,"
                          "\"registrations\":[",
                          idj, g_jni_hook_installed ? "true" : "false", total, count);
        if (hn > 0 && (size_t)hn < cap - reserve_tail) len = (size_t)hn;
        int written = 0;
        int truncated = 0;
        char item[1400];
        for (unsigned int i = 0; i < count; i++) {
            /* Oldest first: seq numbers run (total-count+1)..total. */
            unsigned int seq = total - count + 1 + i;
            adh_jni_registration *r = &g_jni_regs[(seq - 1) % ADH_JNI_REG_SLOTS];
            if (__atomic_load_n(&r->seq, __ATOMIC_ACQUIRE) != seq) continue;
            char cls_escaped[400], method_escaped[160], signature_escaped[560];
            json_escape(r->cls, cls_escaped, sizeof(cls_escaped));
            json_escape(r->method, method_escaped, sizeof(method_escaped));
            json_escape(r->signature, signature_escaped, sizeof(signature_escaped));
            int in = snprintf(item, sizeof(item),
                              "%s{\"seq\":%u,\"class\":\"%s\",\"method\":\"%s\",\"signature\":\"%s\",\"fnPtr\":\"0x%llx\"}",
                              written ? "," : "", seq, cls_escaped, method_escaped, signature_escaped, r->fn);
            if (in <= 0 || (size_t)in >= sizeof(item) || len + (size_t)in + reserve_tail >= cap) {
                truncated = 1;
                break;
            }
            memcpy(out + len, item, (size_t)in);
            len += (size_t)in;
            written++;
        }
        snprintf(out + len, cap - len, "],\"emitted\":%d,\"truncated\":%s}\n", written, truncated ? "true" : "false");
        send_line(fd, out);
        free(out);
        return;
    }
    if (strcmp(action, "status") == 0) {
        send_jni_hook_result(fd, id, action, 1, g_jni_hook_error);
        return;
    }
    send_jni_hook_result(fd, id, action, 0, "jni_hook requires action: install | uninstall | status | list");
}

int adh_jni_hook_revoke_owned(uint64_t epoch) {
    if (__atomic_load_n(&g_jni_controller_epoch, __ATOMIC_ACQUIRE) != epoch) return 0;
    __atomic_store_n(&g_jni_observing, 0, __ATOMIC_RELEASE);
    char error[256] = "";
    int rc = uninstall_register_table_hook(epoch, 0, error, sizeof(error));
    return rc > 0 ? 1 : 2;
}
