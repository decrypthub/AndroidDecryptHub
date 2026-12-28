// JNI_OnLoad discovery/hook/invocation for already-loaded native modules.
// Load-time interception is intentionally out of scope here: this module can enumerate,
// patch, and manually invoke an exported JNI_OnLoad after the module is mapped.
#include "jni_onload.h"
#include "../bootstrap/runtime_control.h"
#include "dlopen_watch.h"

#include "../bootstrap/agent_internal.h"
#include "../capture/capture.h"
#include "../runtime/jni.h"
#include "../hook/got.h"
#ifdef ADH_HAVE_INLINE_HOOK
#include "../hook/native_inline.h"
#endif

#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef jint (*jni_onload_fn)(JavaVM *, void *);
#define JNI_ONLOAD_MAX_MODULES 512

static pthread_mutex_t g_onload_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_onload_installed = 0;
static int g_onload_active = 0;
static void *g_onload_target = NULL;
static void *g_onload_original = NULL;
static void *g_onload_handle = NULL;
static char g_onload_module[128] = "";
static char g_onload_path[512] = "";
static unsigned long long g_onload_hits = 0;
static jint g_onload_last_ret = 0;
// Load-time watch (v4.30): armed by `jni_onload watch`, consumed by the dlopen wrapper when the
// matching module appears, so JNI_OnLoad is patched BEFORE ART calls it.
static int g_watch_armed = 0;
static uint64_t g_watch_epoch,g_onload_epoch;
static int g_watch_skip_original = 0;
static jint g_watch_return_value = 0;
static char g_watch_module[128] = "";
static int g_watch_fired = 0;
static char g_watch_error[192] = "";
// Real unhook support: the bytes under the patch are snapshotted at install time and written back
// by `unhook`, so the onload hook slot is genuinely freed (the soft version kept the patch and
// blocked the next watch). Restored addresses are remembered because Dobby still believes they are
// hooked - re-hooking one is refused loudly instead of silently not patching.
static unsigned char g_onload_prologue[24];
static unsigned char g_onload_installed_bytes[24];
static int g_onload_installed_size;
static int g_onload_prologue_len = 0;
#define ADH_ONLOAD_RESTORED_MAX 8
static void *g_onload_restored[ADH_ONLOAD_RESTORED_MAX];
static int g_onload_restored_count = 0;

static int onload_target_restored(void *target) {
    for (int i = 0; i < g_onload_restored_count; i++) if (g_onload_restored[i] == target) return 1;
    return 0;
}
static void remember_onload_restored(void *target) {
    if (onload_target_restored(target)) return;
    if (g_onload_restored_count < ADH_ONLOAD_RESTORED_MAX) g_onload_restored[g_onload_restored_count++] = target;
}
static int snapshot_onload_prologue(void *target) {
    if(adh_mem_read_direct(g_onload_prologue,sizeof(g_onload_prologue),(uintptr_t)target)!=sizeof(g_onload_prologue)) return 0;
    g_onload_prologue_len = (int)sizeof(g_onload_prologue);
    return 1;
}
static int restore_onload_prologue(void *target) {
    if (!target || g_onload_prologue_len <= 0) return 0;
    unsigned char live[24];if(g_onload_installed_size!=g_onload_prologue_len||adh_mem_read_direct(live,(size_t)g_onload_prologue_len,(unsigned long long)(uintptr_t)target)!=g_onload_prologue_len||memcmp(live,g_onload_installed_bytes,(size_t)g_onload_prologue_len))return 0;
    if (!adh_patch_code_bytes(target, g_onload_prologue, (size_t)g_onload_prologue_len)) return 0;
    remember_onload_restored(target);
    g_onload_prologue_len = 0;
    return 1;
}
static int g_onload_skip_original = 0;
static jint g_onload_return_value = 0;
static int g_onload_from_watch = 0;
static __thread int g_onload_in_wrapper = 0;

// A wrapper identity is never recycled: a thread paused before entry must still
// forward to the SAME trampoline after unhook and a later install on another SO.
#define ONLOAD_CONTEXTS 8
struct OnloadContext {
    void *original, *handle;
    uint64_t epoch;
    int active, skip, from_watch;
    jint replacement, last_ret;
    unsigned long long hits;
    char module[128];
};
static struct OnloadContext g_onload_contexts[ONLOAD_CONTEXTS];
static int g_onload_context_count, g_onload_current=-1;
static int g_onload_installing;
static jint onload_dispatch(int slot,JavaVM *vm,void *reserved) {
    struct OnloadContext *ctx=&g_onload_contexts[slot];
    jni_onload_fn original=(jni_onload_fn)__atomic_load_n(&ctx->original,__ATOMIC_ACQUIRE);
    if(!original) return JNI_ERR; // never recurse through a patched target
    if(g_onload_in_wrapper || !__atomic_load_n(&ctx->active,__ATOMIC_ACQUIRE) || !adh_controller_epoch_active(ctx->epoch)) return original(vm,reserved);
    g_onload_in_wrapper=1;
    unsigned long long hits=__atomic_add_fetch(&ctx->hits,1,__ATOMIC_RELAXED);
    jint ret=ctx->skip?ctx->replacement:original(vm,reserved);
    __atomic_store_n(&ctx->last_ret,ret,__ATOMIC_RELAXED);
    if(__atomic_load_n(&g_onload_current,__ATOMIC_ACQUIRE)==slot) {
        __atomic_store_n(&g_onload_hits,hits,__ATOMIC_RELAXED);
        __atomic_store_n(&g_onload_last_ret,ret,__ATOMIC_RELAXED);
    }
    char modj[256], json[1024];
    json_escape(ctx->module, modj, sizeof(modj));
    snprintf(json,sizeof(json),"{\"module\":\"%s\",\"retval\":%d,\"hits\":%llu,\"phase\":\"%s\",\"skipped\":%s}",modj,(int)ret,hits,ctx->from_watch?"load":"manual",ctx->skip?"true":"false");
    if(__atomic_load_n(&ctx->active,__ATOMIC_ACQUIRE) && adh_controller_epoch_active(ctx->epoch)) adh_capture_push_text("JNI_ONLOAD",json);
    g_onload_in_wrapper=0; return ret;
}
#define ONLOAD_WRAPPER(N) static jint onload_wrapper_##N(JavaVM *v,void *r){return onload_dispatch(N,v,r);}
ONLOAD_WRAPPER(0) ONLOAD_WRAPPER(1) ONLOAD_WRAPPER(2) ONLOAD_WRAPPER(3)
ONLOAD_WRAPPER(4) ONLOAD_WRAPPER(5) ONLOAD_WRAPPER(6) ONLOAD_WRAPPER(7)
static jni_onload_fn const g_onload_wrappers[ONLOAD_CONTEXTS]={onload_wrapper_0,onload_wrapper_1,onload_wrapper_2,onload_wrapper_3,onload_wrapper_4,onload_wrapper_5,onload_wrapper_6,onload_wrapper_7};

// Consumes one owned dlopen reference. Retention is bounded and intentional: it
// pins executable code for paused pre-entry calls, not an untracked handle leak.
static int install_onload_context(void *target,void *handle,const char *module,int skip,jint value,int watch,void **original) {
#ifdef ADH_HAVE_INLINE_HOOK
    pthread_mutex_lock(&g_onload_lock);
    if(g_onload_installed || g_onload_installing || g_onload_context_count>=ONLOAD_CONTEXTS || !snapshot_onload_prologue(target)) {pthread_mutex_unlock(&g_onload_lock);dlclose(handle);return 0;}
    g_onload_installing=1;
    int slot=g_onload_context_count++;
    struct OnloadContext *ctx=&g_onload_contexts[slot];
    ctx->handle=handle;ctx->epoch=adh_controller_current_epoch();ctx->skip=skip;ctx->replacement=value;ctx->from_watch=watch;
    snprintf(ctx->module,sizeof(ctx->module),"%s",module);
    pthread_mutex_unlock(&g_onload_lock);
    if(!adh_inline_hook(target,(void *)g_onload_wrappers[slot],&ctx->original) || !ctx->original) {
        if(!ctx->original){dlclose(ctx->handle);ctx->handle=NULL;}
        pthread_mutex_lock(&g_onload_lock);g_onload_installing=0;pthread_mutex_unlock(&g_onload_lock);
        return 0;
    }
    *original=ctx->original;
    pthread_mutex_lock(&g_onload_lock);
    g_onload_installed=1;g_onload_target=target;g_onload_original=ctx->original;g_onload_epoch=ctx->epoch;
    g_onload_installing=0;
    __atomic_store_n(&g_onload_current,slot,__ATOMIC_RELEASE);
    __atomic_store_n(&ctx->active,1,__ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_onload_lock);
    return 1;
#else
    (void)target;(void)module;(void)skip;(void)value;(void)watch;(void)original;
    if(handle)dlclose(handle);return 0;
#endif
}

struct ModuleMatch { const char *wanted; char path[512]; uintptr_t base; int found; };

static const char *base_name(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int module_matches(const char *path, const char *wanted) {
    if (!path || !wanted || !wanted[0]) return 0;
    if (strchr(wanted, '/')) return strcmp(path, wanted) == 0;
    return strcmp(base_name(path), wanted) == 0;
}

static int match_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct ModuleMatch *m = (struct ModuleMatch *)data;
    if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
    if (!module_matches(info->dlpi_name, m->wanted)) return 0;
    snprintf(m->path, sizeof(m->path), "%s", info->dlpi_name);
    m->base = (uintptr_t)info->dlpi_addr;
    m->found = 1;
    return 1;
}

static int find_module(const char *wanted, char *path, size_t path_size, uintptr_t *base) {
    struct ModuleMatch m; memset(&m, 0, sizeof(m)); m.wanted = wanted;
    dl_iterate_phdr(match_cb, &m);
    if (!m.found) return 0;
    if (path && path_size) snprintf(path, path_size, "%s", m.path);
    if (base) *base = m.base;
    return 1;
}

static int resolve_onload(const char *module, void **handle_out, void **target_out,
                          char *path_out, size_t path_size) {
    char path[512] = ""; uintptr_t base = 0;
    if (!find_module(module, path, sizeof(path), &base)) return 0;
    void *handle = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
    if (!handle) handle = dlopen(path, RTLD_NOW);
    if (!handle) return 0;
    void *target = dlsym(handle, "JNI_OnLoad");
    if (!target) { dlclose(handle); return 0; }
    if (handle_out) *handle_out = handle;
    if (target_out) *target_out = target;
    if (path_out && path_size) snprintf(path_out, path_size, "%s", path);
    return 1;
}

static void send_action_result(int fd, const char *id, const char *action, int ok,
                               const char *module, const char *error, const char *extra) {
    char idj[64], actionj[32], modulej[256], errorj[512];
    json_escape(id, idj, sizeof(idj));
    json_escape(action ? action : "", actionj, sizeof(actionj));
    json_escape(module ? module : "", modulej, sizeof(modulej));
    json_escape(error ? error : "", errorj, sizeof(errorj));
    char out[8192];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_onload\",\"ok\":%s,"
             "\"action\":\"%s\",\"module\":\"%s\",\"installed\":%s,\"active\":%s,"
             "\"hits\":%llu,\"lastRet\":%d,\"target\":\"0x%llx\",\"error\":\"%s\"%s%s}\n",
             idj, ok ? "true" : "false", actionj, modulej,
             g_onload_installed ? "true" : "false", g_onload_active ? "true" : "false",
             (unsigned long long)g_onload_hits, (int)g_onload_last_ret,
             (unsigned long long)(uintptr_t)g_onload_target, errorj,
             extra && extra[0] ? "," : "", extra ? extra : "");
    send_line(fd, out);
}

struct OnloadEntry { char path[512]; uintptr_t base; };
struct PathState { struct OnloadEntry *entries; int *count; };

static int collect_module_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct PathState *s = (struct PathState *)data;
    if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
    if (!strstr(info->dlpi_name, ".so")) return 0;
    for (int i = 0; i < *s->count; i++)
        if (strcmp(s->entries[i].path, info->dlpi_name) == 0) return 0;
    if (*s->count >= JNI_ONLOAD_MAX_MODULES) return 1;
    snprintf(s->entries[*s->count].path, sizeof(s->entries[0].path), "%s", info->dlpi_name);
    s->entries[*s->count].base = (uintptr_t)info->dlpi_addr;
    (*s->count)++;
    return 0;
}
static void list_onload_modules(int fd, const char *id) {
    static struct OnloadEntry entries[JNI_ONLOAD_MAX_MODULES];
    int count = 0;
    struct PathState state = { entries, &count };
    dl_iterate_phdr(collect_module_cb, &state);
    LOGI("jni_onload list scanned=%d", count);
    for (int i = 0; i < count; i++) {
        if (strstr(entries[i].path, "adh")) LOGI("jni_onload list path[%d]=%s", i, entries[i].path);
    }

    char *out = (char *)malloc(64 * 1024);
    if (!out) { send_oom(fd, id, "jni_onload"); return; }
    char idj[64]; json_escape(id, idj, sizeof(idj));
    size_t len = snprintf(out, 64 * 1024,
                          "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_onload\",\"ok\":true,"
                          "\"action\":\"list\",\"count\":%d,\"modules\":[", idj, count);
    int found = 0;
    for (int i = 0; i < count && found < 128 && len + 1024 < 64 * 1024; i++) {
        void *handle = dlopen(entries[i].path, RTLD_NOW | RTLD_NOLOAD);
        if (!handle) continue;
        void *target = dlsym(handle, "JNI_OnLoad");
        if (target) {
            char pathj[1024], namej[256];
            json_escape(entries[i].path, pathj, sizeof(pathj));
            json_escape(base_name(entries[i].path), namej, sizeof(namej));
            len += snprintf(out + len, 64 * 1024 - len,
                            "%s{\"module\":\"%s\",\"path\":\"%s\",\"base\":\"0x%llx\",\"target\":\"0x%llx\"}",
                            found ? "," : "", namej, pathj,
                            (unsigned long long)entries[i].base, (unsigned long long)(uintptr_t)target);
            found++;
        }
        dlclose(handle);
    }
    snprintf(out + len, 64 * 1024 - len, "],\"found\":%d}\n", found);
    send_line(fd, out); free(out);
}

static void push_onload_watch_miss(const char *base, const char *error) {
    char basej[512], errj[512], miss[1200];
    json_escape(base ? base : "", basej, sizeof(basej));
    json_escape(error ? error : "", errj, sizeof(errj));
    snprintf(miss, sizeof(miss), "{\"module\":\"%s\",\"phase\":\"watch-miss\",\"error\":\"%s\"}", basej, errj);
    adh_capture_push_text("JNI_ONLOAD", miss);
}

// Called by the dlopen watch once a newly loaded module is mapped and BEFORE the VM calls its
// JNI_OnLoad, so the patch is in place for the real load-time call. One-shot per watch command.
static int on_module_loaded_owned(const char *path, void *handle, char *error, size_t error_size) {
#ifndef ADH_HAVE_INLINE_HOOK
    (void)path; (void)handle; (void)error; (void)error_size;
    return 0;
#else
    if (!path || !handle) return 0;
    pthread_mutex_lock(&g_onload_lock);
    int armed = g_watch_armed;
    char wanted[128];
    snprintf(wanted, sizeof(wanted), "%s", g_watch_module);
    int skip = g_watch_skip_original;
    jint ret_value = g_watch_return_value;
    pthread_mutex_unlock(&g_onload_lock);
    if (!armed) return 0;
    const char *base = base_name(path);
    int matches = strchr(wanted, '/') ? strcmp(path, wanted) == 0 : strcmp(base, wanted) == 0;
    if (!matches) return 0;
    void *target = dlsym(handle, "JNI_OnLoad");
    if (!target) {
        snprintf(error, error_size, "%s has no JNI_OnLoad", base);
        pthread_mutex_lock(&g_onload_lock);
        snprintf(g_watch_error, sizeof(g_watch_error), "%s", error);
        g_watch_armed = 0;
        pthread_mutex_unlock(&g_onload_lock);
        push_onload_watch_miss(base, error);
        return 0;
    }
    pthread_mutex_lock(&g_onload_lock);
    if (g_onload_installed && g_onload_target != target) {
        pthread_mutex_unlock(&g_onload_lock);
        snprintf(error, error_size, "another JNI_OnLoad hook is active; watch not applied to %s", base);
        pthread_mutex_lock(&g_onload_lock);
        snprintf(g_watch_error, sizeof(g_watch_error), "%s", error);
        g_watch_armed = 0;
        pthread_mutex_unlock(&g_onload_lock);
        push_onload_watch_miss(base, error);
        return 0;
    }
    g_watch_armed = 0;
    g_watch_fired = 1;
    pthread_mutex_unlock(&g_onload_lock);
    if (onload_target_restored(target)) {
        snprintf(error, error_size, "target was hard-unhooked earlier in this process: restart the target before hooking it again");
        return 0;
    }
    void *original = NULL;
    void *owned_handle=dlopen(path,RTLD_NOW|RTLD_NOLOAD);
    if (!owned_handle || !install_onload_context(target,owned_handle,base,skip,ret_value,1,&original)) {
        snprintf(error, error_size, "JNI_OnLoad inline hook failed for %s", base);
        return 0;
    }
    pthread_mutex_lock(&g_onload_lock);
    g_onload_handle = owned_handle;
    g_onload_target = target;
    g_onload_epoch=adh_controller_current_epoch();
    if(adh_mem_read_direct(g_onload_installed_bytes,sizeof(g_onload_installed_bytes),(unsigned long long)(uintptr_t)target)==sizeof(g_onload_installed_bytes))g_onload_installed_size=sizeof(g_onload_installed_bytes);
    g_onload_original = original;
    g_onload_installed = 1;
    g_onload_active = adh_controller_epoch_active(g_onload_epoch);
    g_onload_hits = 0;
    g_onload_last_ret = 0;
    g_onload_skip_original = skip;
    g_onload_return_value = ret_value;
    g_onload_from_watch = 1;
    snprintf(g_onload_module, sizeof(g_onload_module), "%s", base);
    snprintf(g_onload_path, sizeof(g_onload_path), "%s", path);
    pthread_mutex_unlock(&g_onload_lock);
    adh_controller_resource("jni-onload",base,g_onload_epoch);
    LOGI("jni_onload watch fired for %s (target=%p skip=%d)", base, target, skip);
    return 1;
#endif
}
int adh_jni_onload_on_module_loaded(const char *path,void *handle,char *error,size_t error_size) {
    pthread_mutex_lock(&g_onload_lock);uint64_t epoch=g_watch_epoch;int armed=g_watch_armed;pthread_mutex_unlock(&g_onload_lock);
    if(!armed||!adh_controller_epoch_active(epoch)||!adh_controller_async_begin(epoch))return 0;
    uint64_t previous=adh_controller_context_enter(epoch);int result=on_module_loaded_owned(path,handle,error,error_size);
    adh_controller_context_leave(previous);adh_controller_async_end(epoch);return result;
}
int adh_jni_onload_revoke_owned(uint64_t epoch) {
    int found=0;pthread_mutex_lock(&g_onload_lock);
    if(g_watch_epoch==epoch){g_watch_armed=0;found=1;}
    if(g_onload_epoch==epoch){g_onload_active=0;g_onload_skip_original=0;found=1;}
    for(int i=0;i<g_onload_context_count;i++) if(g_onload_contexts[i].epoch==epoch) __atomic_store_n(&g_onload_contexts[i].active,0,__ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_onload_lock);return found?2:0;
}
void adh_cmd_jni_onload(int fd, const char *id, const char *action, const char *module,
                        int skip_original, int return_value) {
#ifndef ADH_HAVE_INLINE_HOOK
    (void)fd; (void)id; (void)action; (void)module;
    char out[256]; char idj[64]; json_escape(id, idj, sizeof(idj));
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_onload\",\"ok\":false,"
             "\"error\":\"inline hook backend not built\"}\n", idj);
    send_line(fd, out);
#else
    if (!action || !action[0]) { send_action_result(fd, id, action, 0, module, "jni_onload requires action", ""); return; }
    if (strcmp(action, "list") == 0) { list_onload_modules(fd, id); return; }
    if (strcmp(action, "status") == 0) {
        char extra[3072], wmj[1024], wej[1280];
        pthread_mutex_lock(&g_onload_lock);
        json_escape(g_watch_module, wmj, sizeof(wmj));
        json_escape(g_watch_error, wej, sizeof(wej));
        snprintf(extra, sizeof(extra),
                 "\"watch\":{\"armed\":%s,\"fired\":%s,\"module\":\"%s\",\"skipOriginal\":%s,\"returnValue\":%d,\"error\":\"%s\"},\"dlopenWatch\":%d",
                 g_watch_armed ? "true" : "false", g_watch_fired ? "true" : "false", wmj,
                 g_onload_skip_original ? "true" : "false", (int)g_onload_return_value, wej, adh_dlopen_watch_installed());
        pthread_mutex_unlock(&g_onload_lock);
        send_action_result(fd, id, action, 1, g_onload_module, "", extra);
        return;
    }
    if (strcmp(action, "unwatch") == 0) {
        if(!adh_controller_resource_allowed("jni-onload",NULL,adh_controller_current_epoch())){send_action_result(fd,id,action,0,module,"resource belongs to another controller epoch","");return;}
        pthread_mutex_lock(&g_onload_lock);
        char previous_module[128];snprintf(previous_module,sizeof(previous_module),"%s",g_watch_module);
        g_watch_armed = 0;
        g_watch_module[0] = 0;
        pthread_mutex_unlock(&g_onload_lock);
        adh_controller_resource_done("jni-onload-watch",previous_module,adh_controller_current_epoch(),2);
        send_action_result(fd, id, action, 1, "", "", "\"watch\":{\"armed\":false}");
        return;
    }
    if (!module || !module[0]) { send_action_result(fd, id, action, 0, "", "jni_onload requires module", ""); return; }
    if(!adh_controller_install_permitted(adh_controller_current_epoch())||!adh_controller_resource_allowed("jni-onload",NULL,adh_controller_current_epoch())){send_action_result(fd,id,action,0,module,"controller fenced or JNI_OnLoad resource not owned","");return;}
    if (strcmp(action, "watch") == 0) {
        g_watch_epoch=adh_controller_current_epoch();
        char derr[256] = "";
        if (!adh_dlopen_watch_install(derr, sizeof(derr))) {
            send_action_result(fd, id, action, 0, module, derr[0] ? derr : "dlopen watch install failed", "");
            return;
        }
        pthread_mutex_lock(&g_onload_lock);
        if (g_onload_installed && g_onload_active) {
            pthread_mutex_unlock(&g_onload_lock);
            send_action_result(fd, id, action, 0, module,
                               "a JNI_OnLoad hook is already active; unhook it before arming a new watch", "");
            return;
        }
        g_watch_armed = 1;
        g_watch_fired = 0;
        g_watch_error[0] = 0;
        g_watch_skip_original = skip_original;
        g_watch_return_value = (jint)return_value;
        snprintf(g_watch_module, sizeof(g_watch_module), "%s", module);
        int hook_installed = adh_dlopen_watch_installed();
        pthread_mutex_unlock(&g_onload_lock);
        char extra[2048], modj[1024];
        json_escape(module, modj, sizeof(modj));
        snprintf(extra, sizeof(extra),
                 "\"watch\":{\"armed\":true,\"module\":\"%s\",\"skipOriginal\":%s,\"returnValue\":%d},\"dlopenWatch\":%d",
                 modj, skip_original ? "true" : "false", return_value, hook_installed);
        send_action_result(fd, id, action, 1, module, "", extra);
        adh_controller_resource("jni-onload-watch",module,g_watch_epoch);
        return;
    }
    if (strcmp(action, "hook") == 0) {
        char path[512] = ""; void *handle = NULL, *target = NULL;
        if (!resolve_onload(module, &handle, &target, path, sizeof(path))) {
            send_action_result(fd, id, action, 0, module, "JNI_OnLoad not found in loaded module", ""); return;
        }
        pthread_mutex_lock(&g_onload_lock);
        if (g_onload_installed && g_onload_target == target) {
            if(g_onload_epoch!=adh_controller_current_epoch()){pthread_mutex_unlock(&g_onload_lock);dlclose(handle);send_action_result(fd,id,action,0,module,"retained JNI_OnLoad trampoline belongs to old controller epoch","");return;}
            if(g_onload_current>=0) __atomic_store_n(&g_onload_contexts[g_onload_current].active,1,__ATOMIC_RELEASE);
            g_onload_active = 1; __atomic_store_n(&g_onload_hits,0,__ATOMIC_RELAXED); pthread_mutex_unlock(&g_onload_lock); dlclose(handle);
            send_action_result(fd, id, action, 1, g_onload_module, "", ""); return;
        }
        if (g_onload_installed) {
            pthread_mutex_unlock(&g_onload_lock); dlclose(handle);
            send_action_result(fd, id, action, 0, module, "another JNI_OnLoad hook is active", ""); return;
        }
        pthread_mutex_unlock(&g_onload_lock);
        if (onload_target_restored(target)) {
            dlclose(handle);
            send_action_result(fd, id, action, 0, module, "target was hard-unhooked earlier in this process: restart the target before hooking it again", "");
            return;
        }
        void *original = NULL;
        if (!install_onload_context(target,handle,base_name(path),0,0,0,&original)) {
            send_action_result(fd, id, action, 0, module, "JNI_OnLoad inline hook failed or retained context capacity exhausted", ""); return;
        }
        pthread_mutex_lock(&g_onload_lock);
        g_onload_handle = handle; g_onload_target = target; g_onload_original = original;
        g_onload_epoch=adh_controller_current_epoch();
        if(adh_mem_read_direct(g_onload_installed_bytes,sizeof(g_onload_installed_bytes),(unsigned long long)(uintptr_t)target)==sizeof(g_onload_installed_bytes))g_onload_installed_size=sizeof(g_onload_installed_bytes);
        g_onload_installed = 1; g_onload_active = adh_controller_epoch_active(g_onload_epoch); g_onload_hits = 0; g_onload_last_ret = 0;
        snprintf(g_onload_module, sizeof(g_onload_module), "%s", base_name(path));
        snprintf(g_onload_path, sizeof(g_onload_path), "%s", path);
        pthread_mutex_unlock(&g_onload_lock);
        adh_controller_resource("jni-onload",g_onload_module,g_onload_epoch);
        send_action_result(fd, id, action, 1, g_onload_module, "", ""); return;
    }
    if (strcmp(action, "unhook") == 0) {
        pthread_mutex_lock(&g_onload_lock);
        if (!g_onload_installed || !g_onload_target) { pthread_mutex_unlock(&g_onload_lock); send_action_result(fd, id, action, 0, module, "JNI_OnLoad hook is not installed", ""); return; }
        void *hooked_target = g_onload_target;
        g_onload_active=0;
        if(g_onload_current>=0) __atomic_store_n(&g_onload_contexts[g_onload_current].active,0,__ATOMIC_RELEASE);
        char hooked_module[128];
        snprintf(hooked_module, sizeof(hooked_module), "%s", g_onload_module);
        pthread_mutex_unlock(&g_onload_lock);
        if (!restore_onload_prologue(hooked_target)) {
            send_action_result(fd, id, action, 0, hooked_module, "failed to restore the original JNI_OnLoad bytes (hook stays patched)", "");
            return;
        }
        pthread_mutex_lock(&g_onload_lock);
        if(g_onload_current>=0) __atomic_store_n(&g_onload_contexts[g_onload_current].active,0,__ATOMIC_RELEASE);
        g_onload_installed = 0; g_onload_active = 0;
        // Keep target/original and every context's owned handle for paused callers.
        g_onload_skip_original = 0; g_onload_from_watch = 0;
        pthread_mutex_unlock(&g_onload_lock);
        LOGI("jni_onload restored original bytes for %s", hooked_module);
        adh_controller_resource_done("jni-onload",hooked_module,adh_controller_current_epoch(),1);
        send_action_result(fd, id, action, 1, hooked_module, "", ""); return;
    }
    if (strcmp(action, "call") == 0) {
        char path[512] = ""; void *handle = NULL, *target = NULL;
        pthread_mutex_lock(&g_onload_lock);
        if (g_onload_installed && g_onload_target && module_matches(g_onload_path,module)) target = g_onload_target;
        pthread_mutex_unlock(&g_onload_lock);
        if (!target && !resolve_onload(module, &handle, &target, path, sizeof(path))) {
            send_action_result(fd, id, action, 0, module, "JNI_OnLoad not found", ""); return;
        }
        int did_attach = 0; JNIEnv *env = adh_jni_attach(&did_attach); JavaVM *vm = adh_jni_get_vm();
        if (!env || !vm) { adh_jni_detach(did_attach); if (handle) dlclose(handle); send_action_result(fd, id, action, 0, module, "JavaVM unavailable or attach failed", ""); return; }
        jint ret = ((jni_onload_fn)target)(vm, NULL);
        adh_jni_detach(did_attach);
        pthread_mutex_lock(&g_onload_lock); g_onload_last_ret = ret; pthread_mutex_unlock(&g_onload_lock);
        if (handle) dlclose(handle);
        char extra[128]; snprintf(extra, sizeof(extra), "\"retval\":%d", (int)ret);
        send_action_result(fd, id, action, 1, module, "", extra); return;
    }
    send_action_result(fd, id, action, 0, module, "jni_onload action must be list|hook|unhook|call|status", "");
#endif
}
