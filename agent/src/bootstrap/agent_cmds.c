// ---- report + command loop (split from agent_main.c) ----------------------

#include <jni.h>
#include <pthread.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <limits.h>
#include <ctype.h>
#include <sys/system_properties.h>
#include "../hook/got.h"
#include "../capture/capture.h"
#include "../runtime/actions.h"
#include "../runtime/art.h"
#include "../runtime/inspection.h"
#include "../runtime/jni.h"
#include "../runtime/jni_hooks.h"
#include "../runtime/jni_env_hooks.h"
#include "../runtime/jni_onload.h"
#include "../runtime/dlopen_watch.h"
#include "../runtime/java_enum.h"
#include "../trace/commands.h"
#include "../trace/qbdi_trace.h"
#include "../hook/native_hooks.h"
#include "../hook/hw_watch.h"
#include "../hook/stealth_pool.h"
#include "../hook/site_hooks.h"
#include "../hook/java_lsplant.h"
#include "../hook/ssl_bypass.h"
#include "../hook/java_crypto.h"
#include "../script/script_eval.h"
#include "agent_internal.h"
#include "process_identity.h"
#include "agent_cmds_internal.h"
#include "runtime_control.h"

// ---- report + command loop ------------------------------------------------

// ---- capability manifest ----------------------------------------------------------------
// What this build can ACTUALLY do, sent right after the hello. A client plans from this list
// instead of guessing (or reading the docs of a different build); daemon/test/agent_caps.test.ts
// parses both this array and the strcmp dispatch chain below and fails when they disagree, so an
// op cannot ship advertised-but-unhandled (or handled-but-invisible).
static const char *ADH_AGENT_OPS[] = {
    "maps", "read", "write", "jni_hook", "jni_onload", "jni_env_hook",
    "java_hook", "java_enum", "java_call", "java_call_result", "hw_watch", "native_hook",
    "native_call", "got_enum", "stealth", "javahook_probe", "gothook_selftest", "capture_start",
    "capture_stop", "trigger", "load_so", "file_probe", "qbdi_trace", "qbdi_read",
    "compat_probe", "object_inspect", "object_set", "object_invoke", "art_dexfiles", "list_dir",
    "read_file", "scan_magic", "mem_backend", "search", "frame_echo", "ping", "module_watch", "capture_policy", "capture_methods", "java_capture",
    "bulk_prepare", "bulk_release", "script_eval",
};

int adh_command_known(const char *op) {
    for(size_t i=0;i<sizeof(ADH_AGENT_OPS)/sizeof(ADH_AGENT_OPS[0]);i++)
        if(!strcmp(op,ADH_AGENT_OPS[i]))return 1;
    return 0;
}
static const struct {const char *op,*action;} ADH_CONTROLLED_PURE_ACTIONS[]={
    {"jni_hook","status"},{"jni_hook","list"},
    {"jni_onload","status"},{"jni_onload","list"},
    {"jni_env_hook","status"},{"java_hook","status"},
    {"native_hook","status"},{"hw_watch","status"},{"hw_watch","hit"},
    {"stealth","status"},{"module_watch","status"},
    {"capture_policy","status"},{"capture_methods","status"},{"java_capture","status"}
};
/* This is the authoritative purity table, not a client-controlled mode hint.
 * Everything not listed defaults to an effect, including complex probes and
 * all background installers. Action bytes are canonicalized before dispatch. */
int adh_command_mode(const char *op,const char *action,int releases) {
    if(!adh_command_known(op))return ADH_MODE_UNKNOWN;
    if(!strcmp(op,"ping")||!strcmp(op,"maps")||!strcmp(op,"read")||
       !strcmp(op,"list_dir")||!strcmp(op,"read_file"))return ADH_MODE_SAFE_READ;
    if(!strcmp(op,"java_call_result")||!strcmp(op,"frame_echo"))return ADH_MODE_CONTROLLED_READ;
    if(!strcmp(op,"qbdi_read")&&!releases)return ADH_MODE_CONTROLLED_READ;
    for(size_t i=0;i<sizeof(ADH_CONTROLLED_PURE_ACTIONS)/sizeof(ADH_CONTROLLED_PURE_ACTIONS[0]);i++)
        if(!strcmp(op,ADH_CONTROLLED_PURE_ACTIONS[i].op)&&action&&!strcmp(action,ADH_CONTROLLED_PURE_ACTIONS[i].action))return ADH_MODE_CONTROLLED_READ;
    return ADH_MODE_EFFECT;
}
char *adh_command_controller_manifest(void) {
    char *out=malloc(6144);if(!out)return NULL;
    size_t n=(size_t)sprintf(out,"{\"protocol\":\"adh.controller/1\",\"defaultLeaseMs\":60000,\"maxLeaseMs\":120000,\"operationCache\":256,\"effectDefault\":true,\"controlledOps\":[");
    int first=1;
    for(size_t i=0;i<sizeof(ADH_AGENT_OPS)/sizeof(ADH_AGENT_OPS[0]);i++) {
        int mode=adh_command_mode(ADH_AGENT_OPS[i],"",1);
        if(mode==ADH_MODE_SAFE_READ)continue;
        n+=(size_t)sprintf(out+n,"%s\"%s\"",first?"":",",ADH_AGENT_OPS[i]);first=0;
    }
    n+=(size_t)sprintf(out+n,"],\"controlledReadOps\":[\"java_call_result\",\"frame_echo\"],\"controlledReadPredicates\":{\"qbdi_read\":{\"release\":false}},\"controlledReadActions\":{");first=1;
    for(size_t i=0;i<sizeof(ADH_AGENT_OPS)/sizeof(ADH_AGENT_OPS[0]);i++) {
        int actions=0;
        for(size_t j=0;j<sizeof(ADH_CONTROLLED_PURE_ACTIONS)/sizeof(ADH_CONTROLLED_PURE_ACTIONS[0]);j++) {
            if(strcmp(ADH_AGENT_OPS[i],ADH_CONTROLLED_PURE_ACTIONS[j].op))continue;
            if(!actions){n+=(size_t)sprintf(out+n,"%s\"%s\":[",first?"":",",ADH_AGENT_OPS[i]);first=0;}
            n+=(size_t)sprintf(out+n,"%s\"%s\"",actions?",":"",ADH_CONTROLLED_PURE_ACTIONS[j].action);actions++;
        }
        if(actions)n+=(size_t)sprintf(out+n,"]");
    }
    sprintf(out+n,"},\"brokerIdentity\":\"%s\"}",adh_controller_peer_identity_mode());return out;
}



// Protocol self-test (WS-D): echo how many bytes of the inbound command frame the
// agent actually received, plus a `tail` sentinel that the daemon places AFTER a large
// `pad` field. If inbound framing still had the old 8192 single-line cap, a >8192-byte
// command would be truncated and `tail` (which sits past byte 8192) would come back
// empty. Pure protocol diagnostic — carries no target knowledge, no sandbox coupling.
static void cmd_frame_echo(int fd, const char *id, const char *line) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    char tail[64] = ""; json_get_str(line, "tail", tail, sizeof(tail));
    char tailj[80]; json_escape(tail, tailj, sizeof(tailj));
    long long padLen = json_get_num(line, "padLen");
    size_t recv = strlen(line);   // whole inbound frame payload the reader delivered
    char out[256];
    snprintf(out, sizeof(out),
        "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"frame_echo\",\"ok\":true,"
        "\"recvBytes\":%zu,\"tail\":\"%s\",\"padLen\":%lld}\n",
        idj, recv, tailj, padLen);
    send_line(fd, out);
    LOGI("frame_echo: recvBytes=%zu tail=%s padLen=%lld", recv, tail, padLen);
}

// Probe the optional LSPlant backend without installing a Java hook. This proves the
// static linkage and ART initialization state, and keeps startup footprint unchanged.
static void cmd_javahook_probe(int fd, const char *id) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
#ifdef ADH_HAVE_LSPLANT
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) {
        char out[240];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"javahook_probe\",\"ok\":false,\"available\":true,\"error\":\"no JavaVM\"}\n", idj);
        send_line(fd, out);
        return;
    }
    int init_ok = adh_javahook_init(env);
    const char *err = adh_javahook_last_error();
    if (did_attach) adh_jni_detach(did_attach);
    char errj[512];
    json_escape(err ? err : "", errj, sizeof(errj));
    char out[1024];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"javahook_probe\",\"ok\":%s,\"available\":true,"
             "\"initOk\":%s,\"jitTracking\":%s,\"backend\":\"art\",\"version\":\"%s\",\"error\":\"%s\"}\n",
             idj, init_ok ? "true" : "false", init_ok ? "true" : "false",
             adh_javahook_jit_tracking() ? "true" : "false", ADH_LSPLANT_VERSION, errj);
    send_line(fd, out);
    LOGI("javahook_probe: init=%d error=%s", init_ok, err ? err : "");
#else
    char out[240];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"javahook_probe\",\"ok\":false,\"available\":false,"
             "\"error\":\"java hook backend not built in this build\"}\n", idj);
    send_line(fd, out);
#endif
}
// Generic single Java-method hook command. All target identity comes from the command;
// the agent has no sandbox/package/class constants.
// Keep the optional thread ID wide until its syntax and int range are proven.
static int cmd_hw_watch_tid(const char *line, int *tid) {
    *tid = 0;
    const char *p = strstr(line, "\"tid\"");
    if (!p) return 1;
    p += 5;
    while (isspace((unsigned char)*p)) ++p;
    if (*p++ != ':') return 0;
    while (isspace((unsigned char)*p)) ++p;
    if (*p < '0' || *p > '9') return 0;
    errno = 0;
    char *end = NULL;
    long long value = strtoll(p, &end, 10);
    if (errno == ERANGE || value < 0 || value > INT_MAX) return 0;
    while (isspace((unsigned char)*end)) ++end;
    if (*end != ',' && *end != '}') return 0;
    *tid = (int)value;
    return 1;
}

static void cmd_java_hook(int fd, const char *id, const char *action, const char *class_name,
                          const char *method_name, const char *params, int skip_original,
                          const char *override_return, long long arg_index, const char *arg_value,
                          long long requested_hook_id, int capture_stack_flag, long long max_hooks,
                          const char *filter, long long max_events, long long throttle_ms) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
#ifdef ADH_HAVE_LSPLANT
    if (strcmp(action, "crypto") == 0 || strcmp(action, "bypass") == 0) {
        if(!strcmp(action,"crypto")&&!adh_controller_resource_allowed("java-capture-control","registry",adh_controller_current_epoch())) {
            char denied[256];snprintf(denied,sizeof(denied),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_hook\",\"ok\":false,\"error\":\"RESOURCE_OWNERSHIP\"}",idj);send_line(fd,denied);return;
        }
        if (strcmp(action, "crypto") == 0) adh_java_crypto_arm();
        else {
            adh_ssl_bypass_set_enabled(1);
            int accepted = adh_ssl_bypass_try_arm();
            int status = adh_ssl_bypass_status();
            int ok = accepted && status > 0;
            char out[320];
            snprintf(out, sizeof(out),
                     "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_hook\",\"ok\":%s,"
                     "\"action\":\"bypass\",\"status\":%d,\"error\":\"%s\"}\n",
                     idj, ok ? "true" : "false", status,
                     ok ? "" : accepted ? "SSL_BYPASS_FAILED" : "SSL_BYPASS_ARM_REJECTED");
            send_line(fd, out);
            LOGI("java_hook: bypass accepted=%d status=%d", accepted, status);
            return;
        }
        char out[240];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_hook\",\"ok\":true,\"action\":\"%s\"}\n",
                 idj, action);
        send_line(fd, out);
        LOGI("java_hook: action=%s armed", action);
        return;
    }
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) {
        char out[220];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_hook\",\"ok\":false,\"error\":\"no JavaVM\"}\n", idj);
        send_line(fd, out);
        return;
    }

    char error[512] = "";
    int ok = 0;
    int new_hook_id = 0;
    int hook_ids[ADH_JAVA_HOOK_MAX];
    int hook_id_count = 0;
    int matched_count = 0;
    int collect_capped = 0;
    int applied_limit = 0;
    int batch_partial = 0;
    int ids_truncated = 0;
    if (strcmp(action, "hook") == 0) {
        if (!class_name[0] || !method_name[0]) {
            snprintf(error, sizeof(error), "hook requires className and method");
        } else {
            ok = adh_javahook_hook_method(env, class_name, method_name, params, skip_original,
                                             override_return, (int)arg_index, arg_value, capture_stack_flag, 0,
                                             &new_hook_id, error, sizeof(error));
            if (ok && new_hook_id > 0 && ((filter && filter[0]) || max_events > 0 || throttle_ms > 0)) {
                adh_javahook_configure_filter(env, new_hook_id, filter, (int)max_events, (int)throttle_ms);
            }
        }
    } else if (strcmp(action, "hook_all") == 0) {
        if (!class_name[0]) {
            snprintf(error, sizeof(error), "hook_all requires className");
        } else {
            applied_limit = (int)((max_hooks > 0 && max_hooks <= ADH_JAVA_HOOK_MAX) ? max_hooks : ADH_JAVA_HOOK_MAX);
            ok = adh_javahook_hook_all(env, class_name, method_name, params, skip_original,
                                       override_return, (int)arg_index, arg_value, capture_stack_flag,
                                       applied_limit, hook_ids, ADH_JAVA_HOOK_MAX, &matched_count,
                                       &collect_capped, error, sizeof(error));
            hook_id_count = ok > 0 ? ok : 0;
            new_hook_id = hook_id_count > 0 ? hook_ids[0] : 0;
            if (hook_id_count > 0 && ((filter && filter[0]) || max_events > 0 || throttle_ms > 0)) {
                for (int hi = 0; hi < hook_id_count; hi++) {
                    adh_javahook_configure_filter(env, hook_ids[hi], filter, (int)max_events, (int)throttle_ms);
                }
            }
            // A batch that installed fewer hooks than it matched is either truncated by the slot
            // limit or partially failed - both must be visible, not inferred from the numbers.
            if (ok > 0 && hook_id_count < matched_count) batch_partial = 1;
            if (error[0]) batch_partial = 1;
        }
    } else if (strcmp(action, "unhook") == 0) {
        ok = adh_javahook_unhook_id(env, (int)requested_hook_id, error, sizeof(error));
        if (ok) {
            if (requested_hook_id > 0) new_hook_id = (int)requested_hook_id;
            char key[32];
            snprintf(key, sizeof(key), "%d", (int)requested_hook_id);
            adh_controller_resource_done_prefix("java-", key, adh_controller_current_epoch(), 2);
        }
    } else if (strcmp(action, "status") == 0) {
        ok = 1;
    } else {
        snprintf(error, sizeof(error), "java_hook requires action: hook | hook_all | unhook | status | crypto | bypass");
    }

    char *status = (char *)malloc(65536);
    if (!status) {
        if (did_attach) adh_jni_detach(did_attach);
        send_oom(fd, idj, "java_hook");
        return;
    }
    status[0] = 0;
    adh_javahook_status_json(env, status, 65536);
    if (did_attach) adh_jni_detach(did_attach);

    char errj[768];
    json_escape(error, errj, sizeof(errj));
    size_t out_len = strlen(status) + 2048;
    char *out = (char *)malloc(out_len);
    if (!out) {
        free(status);
        send_oom(fd, idj, "java_hook");
        return;
    }
    // hook_all reports every id it installed plus how many methods matched, so a slot-limited or
    // partially failed batch is visible rather than looking like a complete one.
    char ids_json[512] = "";
    if (hook_id_count > 0) {
        size_t used = (size_t)snprintf(ids_json, sizeof(ids_json), ",\"hookIds\":[");
        int written = 0;
        for (int i = 0; i < hook_id_count; i++) {
            int n = snprintf(ids_json + used, sizeof(ids_json) - used, "%s%d", i ? "," : "", hook_ids[i]);
            if (n <= 0 || (size_t)n >= sizeof(ids_json) - used) { ids_truncated = 1; break; }
            used += (size_t)n;
            written++;
        }
        if (written < hook_id_count) ids_truncated = 1;
        size_t tail = strnlen(ids_json, sizeof(ids_json));
        snprintf(ids_json + tail, sizeof(ids_json) - tail, "],\"matched\":%d,\"limit\":%d%s%s%s",
                 matched_count, applied_limit,
                 collect_capped ? ",\"matchedCapped\":true" : "",
                 ids_truncated ? ",\"hookIdsTruncated\":true" : "",
                 batch_partial ? ",\"partial\":true" : "");
    }
    char actj[64];
    json_escape(action ? action : "", actj, sizeof(actj));
    snprintf(out, out_len,
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_hook\",\"ok\":%s,\"action\":\"%s\","
             "\"hookId\":%d%s,\"error\":\"%s\",\"status\":%s}\n",
             idj, ok ? "true" : "false", actj, new_hook_id, ids_json, errj, status);
    send_line(fd, out);
    free(status);
    free(out);
    LOGI("java_hook: action=%s ok=%d error=%s", action, ok, error);
#else
    (void)action; (void)class_name; (void)method_name; (void)params; (void)skip_original;
    (void)override_return; (void)arg_index; (void)arg_value; (void)requested_hook_id;
    char out[240];
    snprintf(out, sizeof(out),
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_hook\",\"ok\":false,"
             "\"error\":\"java hook backend not built in this build\"}\n", idj);
    send_line(fd, out);
#endif
}
static void cmd_java_enum(int fd, const char *id, const char *class_name) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) {
        char out[220];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_enum\",\"ok\":false,\"error\":\"no JavaVM\"}\n", idj);
        send_line(fd, out);
        return;
    }
    char error[512] = "";
    char *json = NULL;
    int ok = adh_java_enum_json(env, class_name, &json, error, sizeof(error));
    if (did_attach) adh_jni_detach(did_attach);
    if (ok && json) {
        size_t len = strlen(json) + 512;
        char *out = (char *)malloc(len);
        if (!out) {
            adh_java_enum_free(json);
            send_oom(fd, idj, "java_enum");
            return;
        }
        snprintf(out, len,
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_enum\",\"ok\":true,\"result\":%s}\n",
                 idj, json);
        send_line(fd, out);
        free(out);
        adh_java_enum_free(json);
    } else {
        char errj[768];
        json_escape(error, errj, sizeof(errj));
        char out[1024];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_enum\",\"ok\":false,\"error\":\"%s\"}\n",
                 idj, errj);
        send_line(fd, out);
        if (json) adh_java_enum_free(json);
    }
}
static void cmd_java_call(int fd, const char *id, const char *class_name, const char *method_name,
                          const char *params, const char *field_name, const char *args_json,
                          int detach) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    // Detached: start the invocation on its own thread and answer at once. See java_enum.cpp —
    // a blocking target method used to hold the command channel until the daemon timed out.
    if (detach) {
        char derror[512] = "";
        int call_id = adh_java_call_async_start(class_name, method_name, params, field_name, args_json,
                                                derror, sizeof(derror));
        char out[1024];
        if (call_id > 0) {
            snprintf(out, sizeof(out),
                     "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call\",\"ok\":true,\"detached\":true,\"callId\":%d,"
                     "\"state\":\"running\",\"note\":\"poll with java_call_result; the call runs on its own thread\"}\n",
                     idj, call_id);
        } else {
            char errj[768];
            json_escape(derror, errj, sizeof(errj));
            snprintf(out, sizeof(out),
                     "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call\",\"ok\":false,\"error\":\"%s\"}\n",
                     idj, errj);
        }
        send_line(fd, out);
        return;
    }
    int did_attach = 0;
    JNIEnv *env = adh_jni_attach(&did_attach);
    if (!env) {
        char out[220];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call\",\"ok\":false,\"error\":\"no JavaVM\"}\n", idj);
        send_line(fd, out);
        return;
    }
    char error[512] = "";
    char *json = NULL;
    int ok = adh_java_call_json(env, class_name, method_name, params, field_name, args_json,
                                &json, error, sizeof(error));
    if (did_attach) adh_jni_detach(did_attach);
    if (ok && json) {
        size_t len = strlen(json) + 512;
        char *out = (char *)malloc(len);
        if (!out) {
            adh_java_enum_free(json);
            send_oom(fd, idj, "java_call");
            return;
        }
        snprintf(out, len,
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call\",\"ok\":true,\"result\":%s}\n",
                 idj, json);
        send_line(fd, out);
        free(out);
        adh_java_enum_free(json);
    } else {
        char errj[768];
        json_escape(error, errj, sizeof(errj));
        char out[1024];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call\",\"ok\":false,\"error\":\"%s\"}\n",
                 idj, errj);
        send_line(fd, out);
        if (json) adh_java_enum_free(json);
    }
}
// Poll a detached java_call. callId > 0 answers one job (running / done / failed, with the same
// result shape a synchronous java_call returns); callId 0 lists every retained job, which is the
// answer to "what happened to my call" when the id was lost.
static void cmd_java_call_result(int fd, const char *id, int call_id) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    char *json = call_id > 0 ? adh_java_call_async_status(call_id) : adh_java_call_async_list();
    if (!json) {
        char out[360];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call_result\",\"ok\":false,"
                 "\"error\":\"unknown callId %d (only the last 16 jobs are kept; poll while it runs)\"}\n",
                 idj, call_id);
        send_line(fd, out);
        return;
    }
    size_t len = strlen(json) + 400;
    char *out = (char *)malloc(len);
    if (!out) {
        adh_java_enum_free(json);
        send_oom(fd, idj, "java_call_result");
        return;
    }
    if (call_id > 0) {
        snprintf(out, len, "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call_result\",\"ok\":true,\"call\":%s}\n",
                 idj, json);
    } else {
        snprintf(out, len, "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_call_result\",\"ok\":true,\"calls\":%s}\n",
                 idj, json);
    }
    send_line(fd, out);
    free(out);
    adh_java_enum_free(json);
}
static void cmd_native_hook(int fd, const char *id, const char *action, const char *mode,
                            const char *module, const char *symbol, const char *addr,
                            int skip_original, const char *return_value, long long arg_index,
                            const char *arg_value, long long requested_id, int hard, int max_sites,
                            const char *sites_scope, int allow_writable_slots, int want_backtrace,
                            int throttle_ms, const char *mem_spec, int write_reg, int write_off,
                            const char *write_hex, int set_errno, const char *after_spec,
                            const char *filter_spec, int trace_insns, const char *trace_from,
                            const char *trace_watch, int max_events, int sample_every,
                            int tid_filter, int exclude_main_thread, const char *return_address,
                            const char *return_address_range, const char *caller_module,
                            const char *mem_filter, const char *thread_name,
                            const char *exclude_thread_name) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    char error[512] = "";
    int ok = 0;
    int new_id = 0;
    if (strcmp(action, "hook") == 0) {
        if (arg_index < -1 || arg_index > 7) {
            snprintf(error, sizeof(error), "argIndex must be -1 (off) or 0..7");
        } else {
            ok = adh_native_hook_install_v2(mode, module, symbol, addr, skip_original, return_value[0] ? 1 : 0,
                                    (uint64_t)strtoull(return_value, NULL, 0), (int)arg_index,
                                    (uint64_t)strtoull(arg_value, NULL, 0), max_sites, sites_scope,
                                    allow_writable_slots, want_backtrace, throttle_ms, mem_spec,
                                    write_reg, write_off, write_hex, set_errno, after_spec, filter_spec,
                                    trace_insns, trace_from, trace_watch,
                                    max_events, sample_every, tid_filter, exclude_main_thread, return_address,
                                    return_address_range, caller_module, mem_filter,
                                    thread_name, exclude_thread_name,
                                    &new_id, error, sizeof(error));
        }
    } else if (strcmp(action, "unhook") == 0) {
        ok = adh_native_hook_unhook((int)requested_id, hard, error, sizeof(error));
        if (ok) {
            if (requested_id > 0) new_id = (int)requested_id;
            char key[32];
            snprintf(key, sizeof(key), "%d", (int)requested_id);
            adh_controller_resource_done_prefix("native-", key, adh_controller_current_epoch(), 2);
        }
    } else if (strcmp(action, "status") == 0) {
        ok = 1;
    } else {
        snprintf(error, sizeof(error), "native_hook requires action: hook | unhook | status");
    }
    char *status = (char *)malloc(65536);
    if (!status) {
        send_oom(fd, idj, "native_hook");
        return;
    }
    status[0] = 0;
    adh_native_hook_status_json(status, 65536);
    char errj[768];
    json_escape(error, errj, sizeof(errj));
    size_t out_len = strlen(status) + 1024;
    char *out = (char *)malloc(out_len);
    if (!out) {
        free(status);
        send_oom(fd, idj, "native_hook");
        return;
    }
    char actj[64];
    json_escape(action ? action : "", actj, sizeof(actj));
    snprintf(out, out_len,
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"native_hook\",\"ok\":%s,\"action\":\"%s\","
             "\"hookId\":%d,\"error\":\"%s\",\"status\":%s}\n",
             idj, ok ? "true" : "false", actj, new_id, errj, status);
    send_line(fd, out);
    free(out);
    free(status);
    LOGI("native_hook: action=%s ok=%d id=%d error=%s", action, ok, new_id, error);
}
static void cmd_got_enum(int fd, const char *id, const char *module, const char *filter, const char *match_mode, int offset, int limit) {
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    char error[512] = "";
    char *json = NULL;
    int ok = adh_got_enum_json_paged_ex(module, filter, match_mode, offset, limit, &json, error, sizeof(error));
    if (ok && json) {
        size_t len = strlen(json) + 512;
        char *out = (char *)malloc(len);
        if (!out) {
            free(json);
            send_oom(fd, idj, "got_enum");
            return;
        }
        snprintf(out, len,
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"got_enum\",\"ok\":true,\"result\":%s}\n",
                 idj, json);
        send_line(fd, out);
        free(out);
        free(json);
    } else {
        char errj[768];
        json_escape(error, errj, sizeof(errj));
        char out[1024];
        snprintf(out, sizeof(out),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"got_enum\",\"ok\":false,\"error\":\"%s\"}\n",
                 idj, errj);
        send_line(fd, out);
        if (json) free(json);
    }
}
// ONE production command dispatcher serves both the legacy Host stream and the
// opt-in local read channel. The lock protects static command scratch buffers and
// process-global command state; it is not a cross-client Hook ownership lease.
static pthread_mutex_t g_command_lock = PTHREAD_MUTEX_INITIALIZER;
void adh_commands_lock(void) { pthread_mutex_lock(&g_command_lock); }
void adh_commands_unlock(void) { pthread_mutex_unlock(&g_command_lock); }

static int dispatch_unlocked(int fd, const char *line) {
    if (strstr(line, "\"t\":\"cmd\"")) {
        char id[64] = "", op[32] = "";
        json_get_str(line, "id", id, sizeof(id));
        json_get_str(line, "op", op, sizeof(op));
        if (strcmp(op, "maps") == 0) {
            long long moff = json_get_num(line, "offset");
            long long mlim = json_get_num(line, "limit");
            char mpath[512] = "", mperm[16] = "", maddr[32] = "", mexec[8] = "", manon[8] = "";
            json_get_str(line, "path", mpath, sizeof(mpath));
            json_get_str(line, "perm", mperm, sizeof(mperm));
            json_get_str(line, "addr", maddr, sizeof(maddr));
            json_get_str(line, "exec", mexec, sizeof(mexec));
            json_get_str(line, "anon", manon, sizeof(manon));
            int exec_only = (strcmp(mexec, "1") == 0 || strcmp(mexec, "true") == 0 || strstr(line, "\"exec\":true") != NULL) ? 1 : 0;
            int anon_only = (strcmp(manon, "1") == 0 || strcmp(manon, "true") == 0 || strstr(line, "\"anon\":true") != NULL) ? 1 : 0;
            cmd_maps(fd, id, moff > 0 ? (int)moff : 0, mlim > 0 ? (int)mlim : 0, mpath, mperm, maddr, exec_only, anon_only);
        } else if (strcmp(op, "read") == 0) {
            char addr[40] = "", via[16] = "";
            json_get_str(line, "addr", addr, sizeof(addr));
            json_get_str(line, "via", via, sizeof(via));
            long long size = json_get_num(line, "size");
            cmd_read(fd, id, addr, size, via);
        } else if (strcmp(op, "write") == 0) {
            // 4096-byte payload cap (advertised as limits.writeMax) = 8192 hex chars.
            static char waddr[40] = "", whex[9216] = "", wforce[8] = "";
            json_get_str(line, "addr", waddr, sizeof(waddr));
            json_get_str(line, "hex", whex, sizeof(whex));
            json_get_str(line, "force", wforce, sizeof(wforce));
            cmd_write(fd, id, waddr, whex,
                      strcmp(wforce, "true") == 0 || strcmp(wforce, "1") == 0);
        } else if (strcmp(op, "jni_hook") == 0) {
            char jaction[16] = "";
            json_get_str(line, "action", jaction, sizeof(jaction));
            adh_cmd_jni_hook(fd, id, jaction);
        } else if (strcmp(op, "jni_onload") == 0) {
            char oaction[16] = "", omodule[160] = "", oskip[8] = "", oreturn[32] = "";
            json_get_str(line, "action", oaction, sizeof(oaction));
            json_get_str(line, "module", omodule, sizeof(omodule));
            json_get_str(line, "skipOriginal", oskip, sizeof(oskip));
            json_get_str(line, "returnValue", oreturn, sizeof(oreturn));
            int oskip_original = (strcmp(oskip, "true") == 0 || strcmp(oskip, "1") == 0);
            int oreturn_value = oreturn[0] ? (int)strtol(oreturn, NULL, 0) : 0;
            adh_cmd_jni_onload(fd, id, oaction, omodule, oskip_original, oreturn_value);
        } else if (strcmp(op, "jni_env_hook") == 0) {
            char eaction[16] = "", efunction[512] = "", esetval[48] = "";
            char ecallerrange[64] = "", ecallermod[96] = "";
            json_get_str(line, "action", eaction, sizeof(eaction));
            json_get_str(line, "function", efunction, sizeof(efunction));
            json_get_str(line, "setValue", esetval, sizeof(esetval));
            json_get_str(line, "returnAddressRange", ecallerrange, sizeof(ecallerrange));
            json_get_str(line, "callerModule", ecallermod, sizeof(ecallermod));
            if (strlen(efunction) >= sizeof(efunction) - 1) {
                char idj[64], e[256];
                json_escape(id, idj, sizeof(idj));
                snprintf(e, sizeof(e),
                         "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_env_hook\",\"ok\":false,"
                         "\"error\":\"jni_env_hook function list too long (max 510 chars)\"}\n", idj);
                send_line(fd, e);
                return -1;
            }
            long long etid = json_get_num(line, "tid");
            int etid_filter = etid == -1 ? 0 : (etid >= 0 && etid <= 2147483647 ? (int)etid : -1);
            // setValue rewrites what a Set<Type>Field hook stores. Parsed into both an integer
            // and a double so the slot wrapper can use the one its field type needs.
            int eov_active = 0; long long eov_i = 0; double eov_d = 0;
            if (esetval[0]) {
                // Strict: the WHOLE string must be a number. strtoll/strtod with a NULL endptr
                // would turn a typo into 0 and silently rewrite the field (the same bug class
                // the v4.53 review caught in object_set). A value that only the float parser
                // accepts (like 1e3) is also mirrored into the integer slot so an int field
                // does not get a truncated 1.
                char *end_i = NULL, *end_d = NULL;
                errno = 0;
                eov_i = strtoll(esetval, &end_i, 0);
                int int_ok = (errno == 0 && end_i != esetval && *end_i == '\0');
                errno = 0;
                eov_d = strtod(esetval, &end_d);
                int dbl_ok = (errno == 0 && end_d != esetval && *end_d == '\0');
                if (!int_ok && !dbl_ok) {
                    char idj[64]; json_escape(id, idj, sizeof(idj));
                    char ej[128]; json_escape(esetval, ej, sizeof(ej));
                    char e[256];
                    snprintf(e, sizeof(e),
                             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"jni_env_hook\",\"ok\":false,"
                             "\"error\":\"setValue must be a number, got '%s'\"}\n", idj, ej);
                    send_line(fd, e);
                    return -1;
                }
                if (int_ok) eov_d = (double)eov_i;
                else eov_i = (long long)eov_d;
                eov_active = 1;
            }
            adh_cmd_jni_env_hook(fd, id, eaction, efunction, eov_active, eov_i, eov_d,
                                 etid_filter, ecallerrange, ecallermod);
        } else if (strcmp(op, "java_hook") == 0) {
            char jaction[16] = "", jcls[256] = "", jmethod[128] = "", jparams[512] = "";
            char jskip[8] = "", jreturn[512] = "", jargvalue[512] = "", jstack[8] = "";
            char jfilter[256] = "";
            json_get_str(line, "action", jaction, sizeof(jaction));
            long long jmax_hooks = json_get_num(line, "limit");
            json_get_str(line, "className", jcls, sizeof(jcls));
            json_get_str(line, "method", jmethod, sizeof(jmethod));
            json_get_str(line, "params", jparams, sizeof(jparams));
            json_get_str(line, "skipOriginal", jskip, sizeof(jskip));
            json_get_str(line, "returnValue", jreturn, sizeof(jreturn));
            json_get_str(line, "argValue", jargvalue, sizeof(jargvalue));
            json_get_str(line, "stack", jstack, sizeof(jstack));
            json_get_str(line, "filter", jfilter, sizeof(jfilter));
            long long jhook_id = json_get_num(line, "hookId");
            long long jmax_events = json_get_num(line, "maxEvents");
            long long jthrottle_ms = json_get_num(line, "throttleMs");
            int skip_original = (strcmp(jskip, "true") == 0 || strcmp(jskip, "1") == 0);
            long long jarg_index = json_get_num(line, "argIndex");
            // Opt-in per-hook caller chain (the Java analogue of the native backtrace).
            int jcapture_stack = (strcmp(jstack, "true") == 0 || strcmp(jstack, "1") == 0) ? 1 : 0;
            if (strstr(line, "\"stack\":true") != NULL) jcapture_stack = 1;
            cmd_java_hook(fd, id, jaction, jcls, jmethod, jparams, skip_original, jreturn, jarg_index, jargvalue, jhook_id, jcapture_stack, jmax_hooks, jfilter, jmax_events, jthrottle_ms);
        } else if (strcmp(op, "java_enum") == 0) {
            char jcls[256] = "";
            json_get_str(line, "className", jcls, sizeof(jcls));
            cmd_java_enum(fd, id, jcls);
        } else if (strcmp(op, "java_call") == 0) {
            // 16 KiB of args JSON, not 2 KiB: replaying a protocol dispatcher means handing it
            // the payload the target itself used (Bridge.entry's signing input is ~1.5 KB, and
            // as {"$bytesHex":…} it doubles). A 2 KiB buffer truncated it mid-string and the
            // reply was "unterminated JSON string" — a parser error that reads like bad input.
            static char jargs[16384];
            char jcls[256] = "", jmethod[128] = "", jparams[512] = "", jfield[128] = "";
            char jdetach[8] = "";
            json_get_str(line, "className", jcls, sizeof(jcls));
            json_get_str(line, "method", jmethod, sizeof(jmethod));
            json_get_str(line, "params", jparams, sizeof(jparams));
            json_get_str(line, "field", jfield, sizeof(jfield));
            json_get_str(line, "args", jargs, sizeof(jargs));
            json_get_str(line, "detach", jdetach, sizeof(jdetach));
            int jdet = (strcmp(jdetach, "true") == 0 || strcmp(jdetach, "1") == 0);
            cmd_java_call(fd, id, jcls, jmethod, jparams, jfield, jargs, jdet);
        } else if (strcmp(op, "java_call_result") == 0) {
            cmd_java_call_result(fd, id, (int)json_get_num(line, "callId"));
        } else if (strcmp(op, "hw_watch") == 0) {
            // Hardware watchpoint: either an absolute address now, or "arm when native hook
            // N returns" (the only moment a function's output buffer is both known and
            // live). One shot per arm; the hit is served by action:"status".
            char hact[16] = "", haddr[32] = "", hmode[8] = "", hbody[4096] = "", hspec[32] = "";
            json_get_str(line, "action", hact, sizeof(hact));
            json_get_str(line, "addr", haddr, sizeof(haddr));
            json_get_str(line, "mode", hmode, sizeof(hmode));
            json_get_str(line, "spec", hspec, sizeof(hspec));
            long long hlen = json_get_num(line, "len");
            long long hslot = json_get_num(line, "slot");
            long long hhook = json_get_num(line, "hookId");
            char hidj[64];
            json_escape(id, hidj, sizeof(hidj));
            int htid = 0;
            if (!cmd_hw_watch_tid(line, &htid)) {
                snprintf(hbody, sizeof(hbody),
                         "{\"ok\":false,\"error\":\"tid must be an integer in [0, INT_MAX]\"}");
            } else if (strcmp(hact, "after") == 0) {
                adh_hw_watch_config_after((int)hhook, hspec, hbody, sizeof(hbody));
            } else {
                adh_hw_watch_cmd_tid(hact, haddr, (int)(hlen > 0 ? hlen : 8), hmode, (int)hslot, htid,
                                 hbody, sizeof(hbody));
            }
            // Mirror result.ok and result.error at top level so runtime_control / runtime_gateway
            // never misclassify hw_watch failures as "failed without detail" while keeping result:{...}.
            int hok = (strstr(hbody, "\"ok\":false") == NULL) ? 1 : 0;
            char herr[512] = "", herrj[768] = "";
            if (!hok) {
                json_get_str(hbody, "error", herr, sizeof(herr));
                if (herr[0]) json_escape(herr, herrj, sizeof(herrj));
            }
            char hresp[5200];
            if (hok) {
                snprintf(hresp, sizeof(hresp),
                         "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"hw_watch\",\"ok\":true,\"result\":%s}\n",
                         hidj, hbody);
            } else {
                snprintf(hresp, sizeof(hresp),
                         "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"hw_watch\",\"ok\":false,\"error\":\"%s\",\"result\":%s}\n",
                         hidj, herrj[0] ? herrj : "hw_watch failed", hbody);
            }
            send_line(fd, hresp);
        } else if (strcmp(op, "native_hook") == 0) {
            char naction[16] = "", nmode[16] = "", nmodule[128] = "", nsymbol[160] = "", naddr[32] = "";
            char nskip[8] = "", nreturn[64] = "", nargvalue[64] = "";
            json_get_str(line, "action", naction, sizeof(naction));
            json_get_str(line, "mode", nmode, sizeof(nmode));
            json_get_str(line, "module", nmodule, sizeof(nmodule));
            json_get_str(line, "symbol", nsymbol, sizeof(nsymbol));
            json_get_str(line, "addr", naddr, sizeof(naddr));
            json_get_str(line, "skipOriginal", nskip, sizeof(nskip));
            json_get_str(line, "returnValue", nreturn, sizeof(nreturn));
            json_get_str(line, "argValue", nargvalue, sizeof(nargvalue));
            long long nid = json_get_num(line, "hookId");
            long long nargindex = json_get_num(line, "argIndex");
            int nskip_original = (strcmp(nskip, "true") == 0 || strcmp(nskip, "1") == 0);
            char nhard[8] = "";
            json_get_str(line, "hard", nhard, sizeof(nhard));
            int nhard_flag = (strcmp(nhard, "true") == 0 || strcmp(nhard, "1") == 0);
            char nscope[96] = "", nslotsrw[8] = "";
            json_get_str(line, "scope", nscope, sizeof(nscope));
            json_get_str(line, "slotsWritable", nslotsrw, sizeof(nslotsrw));
            long long nsites = json_get_num(line, "sites");
            // Clamp instead of dropping a too-large request back to the default: silently
            // installing a different number than asked for is exactly what this tool must not do.
            int nsites_flag = nsites > 64 ? 64 : (nsites > 0 ? (int)nsites : 0);
            // Accept a JSON boolean too: the daemon sends the string "true"/"false", but a
            // direct HTTP caller may send a real boolean, and silently treating that as
            // false would install less than the caller asked for.
            int slots_writable_flag = (strcmp(nslotsrw, "true") == 0 || strcmp(nslotsrw, "1") == 0) ? 1 : 0;
            if (strstr(line, "\"slotsWritable\":true") != NULL) slots_writable_flag = 1;
            // Opt-in per-hook caller chain (x30 + x29 walk) for the host backtrace tool.
            char nbt[8] = "";
            json_get_str(line, "backtrace", nbt, sizeof(nbt));
            int backtrace_flag = (strcmp(nbt, "true") == 0 || strcmp(nbt, "1") == 0) ? 1 : 0;
            if (strstr(line, "\"backtrace\":true") != NULL) backtrace_flag = 1;
            // Per-hook event throttle (v4.48): at most one event per window, so a hot site
            // (read/write/futex) cannot flood the ring. Absent or negative means off
            // (json_get_num answers -1 for a missing key); a too-large window is clamped to
            // the same ceiling the agent applies, and status echoes the effective value.
            long long nthrottle = json_get_num(line, "throttleMs");
            int nthrottle_ms = nthrottle > ADH_NATIVE_THROTTLE_MAX_MS ? ADH_NATIVE_THROTTLE_MAX_MS
                               : (nthrottle > 0 ? (int)nthrottle : 0);
            // Hit-time windows (mem before the call, memAfter after it), the pointer write
            // and the errno neutralization: parsed here, validated again by the install.
            char nmem[256] = "", nafter[64] = "", nwritehex[600] = "", nfilter[48] = "";
            json_get_str(line, "mem", nmem, sizeof(nmem));
            json_get_str(line, "memAfter", nafter, sizeof(nafter));
            json_get_str(line, "writeHex", nwritehex, sizeof(nwritehex));
            json_get_str(line, "filter", nfilter, sizeof(nfilter));
            long long nwreg = json_get_num(line, "writeReg");
            long long nwoff = json_get_num(line, "writeOff");
            long long nerrno = json_get_num(line, "errno");
            // In-hook trace (v117): 0/absent = off, so an old daemon's payload installs
            // exactly as before. The install validates the range and the register name.
            long long ntrinsns = json_get_num(line, "traceInsns");
            // Check in the wire integer width BEFORE narrowing. Only a missing
            // field gets a default; explicit negative values must not turn off
            // a requested mutation or wrap into a valid register/offset.
            const char *range_error = NULL;
            if (nwreg < -1 || nwreg > 8) range_error = "writeReg must be -1 (off) or 0..8";
            else if (nwoff < (strstr(line, "\"writeOff\":") ? 0 : -1) || nwoff > ADH_MEM_WIN_OFF_MAX)
                range_error = "writeOff must be 0..65535";
            else if (nerrno < (strstr(line, "\"errno\":") ? 0 : -1) || nerrno > 4095)
                range_error = "errno must be 0 (off) or 1..4095";
            else if (ntrinsns < (strstr(line, "\"traceInsns\":") ? 0 : -1) || ntrinsns > ADH_QTRACE_INHOOK_MAX)
                range_error = "traceInsns must be 0 (off) or 1..65536";
            else if (nargindex < -1 || nargindex > 7) range_error = "argIndex must be -1 (off) or 0..7";
            if (range_error) {
                char idj[64], out[256]; json_escape(id, idj, sizeof(idj));
                snprintf(out, sizeof(out), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"native_hook\",\"ok\":false,\"error\":\"%s\"}\n", idj, range_error);
                send_line(fd, out); return 0;
            }
            char ntrfrom[8] = "";
            json_get_str(line, "traceFrom", ntrfrom, sizeof(ntrfrom));
            char ntrwatch[48] = "";
            json_get_str(line, "traceWatch", ntrwatch, sizeof(ntrwatch));
            long long nmaxevents = json_get_num(line, "maxEvents");
            long long nsample = json_get_num(line, "sampleEvery");
            long long ntid = json_get_num(line, "tid");
            char nexmain[8] = "";
            json_get_str(line, "excludeMainThread", nexmain, sizeof(nexmain));
            int exclude_main_flag = (strcmp(nexmain, "true") == 0 || strcmp(nexmain, "1") == 0) ? 1 : 0;
            if (strstr(line, "\"excludeMainThread\":true") != NULL) exclude_main_flag = 1;
            char ncaller[32] = "", ncallerrange[64] = "", ncallermod[96] = "", nmemfilter[160] = "";
            char nthreadname[64] = "", nexthreadname[64] = "";
            json_get_str(line, "returnAddress", ncaller, sizeof(ncaller));
            json_get_str(line, "returnAddressRange", ncallerrange, sizeof(ncallerrange));
            json_get_str(line, "callerModule", ncallermod, sizeof(ncallermod));
            json_get_str(line, "memFilter", nmemfilter, sizeof(nmemfilter));
            json_get_str(line, "threadName", nthreadname, sizeof(nthreadname));
            json_get_str(line, "excludeThreadName", nexthreadname, sizeof(nexthreadname));
            // Keep wide values invalid instead of wrapping them into a different valid
            // setting. Missing numeric keys answer -1; defaults preserve old callers.
            int max_events = nmaxevents == -1 ? 0 :
                             (nmaxevents >= 0 && nmaxevents <= ADH_NATIVE_EVENT_LIMIT_MAX ? (int)nmaxevents : -1);
            int sample_every = nsample == -1 ? 1 :
                               (nsample >= 1 && nsample <= ADH_NATIVE_EVENT_LIMIT_MAX ? (int)nsample : -1);
            int tid_filter = ntid == -1 ? 0 : (ntid >= 0 && ntid <= 2147483647 ? (int)ntid : -1);
            cmd_native_hook(fd, id, naction, nmode, nmodule, nsymbol, naddr, nskip_original,
                            nreturn, nargindex, nargvalue, nid, nhard_flag, nsites_flag,
                            nscope, slots_writable_flag, backtrace_flag, nthrottle_ms,
                            nmem, (int)nwreg, (int)(nwoff > 0 ? nwoff : 0), nwritehex,
                            (int)(nerrno > 0 ? nerrno : 0), nafter, nfilter,
                            (int)(ntrinsns > 0 ? ntrinsns : 0), ntrfrom, ntrwatch,
                            max_events, sample_every, tid_filter, exclude_main_flag, ncaller, ncallerrange, ncallermod, nmemfilter,
                            nthreadname, nexthreadname);
        } else if (strcmp(op, "native_call") == 0) {
            char cmodule[128] = "", csymbol[160] = "", caddr[32] = "", cargs[256] = "";
            json_get_str(line, "module", cmodule, sizeof(cmodule));
            json_get_str(line, "symbol", csymbol, sizeof(csymbol));
            json_get_str(line, "addr", caddr, sizeof(caddr));
            json_get_str(line, "args", cargs, sizeof(cargs));
            adh_cmd_native_call(fd, id, cmodule, csymbol, caddr, cargs);
        } else if (strcmp(op, "got_enum") == 0) {
            char gmodule[128] = "", gfilter[160] = "", gmatch[16] = "";
            json_get_str(line, "module", gmodule, sizeof(gmodule));
            json_get_str(line, "filter", gfilter, sizeof(gfilter));
            json_get_str(line, "match", gmatch, sizeof(gmatch));
            long long goffset = json_get_num(line, "offset");
            long long glimit = json_get_num(line, "limit");
            cmd_got_enum(fd, id, gmodule, gfilter, gmatch, goffset > 0 ? (int)goffset : 0, glimit > 0 ? (int)glimit : 512);
        } else if (strcmp(op, "stealth") == 0) {
            char saction[16] = "";
            json_get_str(line, "action", saction, sizeof(saction));
            adh_cmd_stealth(fd, id, saction);
        } else if (strcmp(op, "javahook_probe") == 0) {
            cmd_javahook_probe(fd, id);
        } else if (strcmp(op, "gothook_selftest") == 0) {
            adh_cmd_gothook_selftest(fd, id);
        } else if (strcmp(op, "module_watch") == 0) {
            // The dlopen watch was implemented and documented but never WIRED: the daemon's
            // module_watch tool called this op and got "unknown op" back, so the MCP tool was
            // dead while docs/mcp-tools.md advertised it (v87 caught it). Both directions of the
            // manifest (this branch and ADH_AGENT_OPS) are asserted by agent_caps.test.ts.
            char waction[16] = "";
            json_get_str(line, "action", waction, sizeof(waction));
            adh_cmd_module_watch(fd, id, waction);
        } else if (strcmp(op, "java_capture") == 0) {
    #ifdef ADH_HAVE_LSPLANT
            {
                char jact[16] = ""; json_get_str(line, "action", jact, sizeof(jact));
                if (strcmp(jact, "status") != 0 && strcmp(jact, "stop") != 0 && strcmp(jact, "off") != 0) {
                    adh_capture_try_bind_reporter();
                }
            }
            adh_cmd_java_capture(fd, id, line);
    #else
            char idj[128], out[256]; json_escape(id,idj,sizeof(idj));
            snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"java_capture\",\"ok\":false,\"error\":\"JAVA_BACKEND_UNAVAILABLE\"}",idj);send_line(fd,out);
    #endif
        } else if (strcmp(op, "capture_methods") == 0) {
            adh_cmd_capture_methods(fd, id, line);
        } else if (strcmp(op, "capture_policy") == 0) {
            char flags[64]="",action[16]="",idj[128];json_get_str(line,"families",flags,sizeof(flags));json_get_str(line,"action",action,sizeof(action));json_escape(id,idj,sizeof(idj));
            int valid=strlen(flags)==27;
            const char *keys="dhsatey";for(int i=0;i<7&&valid;i++)if(flags[i*4]!=keys[i]||flags[i*4+1]!='='||(flags[i*4+2]!='0'&&flags[i*4+2]!='1')||(i<6&&flags[i*4+3]!=','))valid=0;
            if(strcmp(action,"status")==0)valid=1;else if(valid){if(!adh_controller_resource_allowed("java-capture",NULL,adh_controller_current_epoch())||!adh_controller_resource_allowed("capture",NULL,adh_controller_current_epoch()))valid=0;else{extern void adh_agent_set_policy(const char*);adh_agent_set_policy(flags);}}
            char reply[256];snprintf(reply,sizeof(reply),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_policy\",\"ok\":%s,\"policy\":\"%s\"}",idj,valid?"true":"false",g_policy[0]?g_policy:"d=1,h=1,s=1,a=1,t=1,e=1,y=0");send_line(fd,reply);
        } else if (strcmp(op, "capture_start") == 0) {
            char cmod[64] = "", fmod[64] = "", smod[512] = "";
            json_get_str(line, "cryptoModule", cmod, sizeof(cmod));
            json_get_str(line, "fileModule", fmod, sizeof(fmod));
            json_get_str(line, "sysModule", smod, sizeof(smod));
            adh_cmd_capture_start(fd, id, cmod, fmod, smod);
        } else if (strcmp(op, "capture_stop") == 0) {
            adh_cmd_capture_stop(fd, id);
        } else if (strcmp(op, "trigger") == 0) {
            char tcls[200] = "", tm[80] = "";
            json_get_str(line, "className", tcls, sizeof(tcls));
            json_get_str(line, "method", tm, sizeof(tm));
            long long lv = json_get_num(line, "level");
            adh_cmd_trigger(fd, id, tcls, tm, lv > 0 ? (int)lv : 1);
        } else if (strcmp(op, "load_so") == 0) {
            char lpath[400] = "", lsym[96] = "";
            json_get_str(line, "path", lpath, sizeof(lpath));
            json_get_str(line, "symbol", lsym, sizeof(lsym));
            adh_cmd_load_so(fd, id, lpath, lsym);
        } else if (strcmp(op, "file_probe") == 0) {
            adh_cmd_file_probe(fd, id);
        } else if (strcmp(op, "qbdi_trace") == 0) {
            // ADH-18: enlarged buffers so full Android .so paths (85-130B), C++ mangled symbols,
            // and 16-entry onlyAtPcs / 8-entry pcRanges & instrumentRanges are never silently truncated.
            char sl[384] = "", sy[256] = "", targs[256] = "", taddr[40] = "";
            char paged[8] = "", recmem[8] = "", recregs[8] = "", tmode[16] = "", trigger[32] = "", force_s[8] = "";
            char onlypcs[2048] = "", pcranges[1024] = "", instrranges[1024] = "";
            json_get_str(line, "symLib", sl, sizeof(sl));
            json_get_str(line, "symbol", sy, sizeof(sy));
            json_get_str(line, "args", targs, sizeof(targs));
            json_get_str(line, "addr", taddr, sizeof(taddr));
            json_get_str(line, "paged", paged, sizeof(paged));
            json_get_str(line, "mode", tmode, sizeof(tmode));
            json_get_str(line, "trigger", trigger, sizeof(trigger));
            json_get_str(line, "force", force_s, sizeof(force_s));
            json_get_str(line, "recordMem", recmem, sizeof(recmem));
            json_get_str(line, "recordRegs", recregs, sizeof(recregs));
            json_get_str(line, "onlyAtPcs", onlypcs, sizeof(onlypcs));
            json_get_str(line, "pcRanges", pcranges, sizeof(pcranges));
            json_get_str(line, "instrumentRanges", instrranges, sizeof(instrranges));
            int rec_mem_flag = (strcmp(recmem, "true") == 0 || strcmp(recmem, "1") == 0 || strstr(line, "\"recordMem\":true") != NULL) ? 1 : 0;
            int rec_regs_flag = (strcmp(recregs, "true") == 0 || strcmp(recregs, "1") == 0 || strstr(line, "\"recordRegs\":true") != NULL) ? 1 : 0;
            int force_flag = (strcmp(force_s, "true") == 0 || strcmp(force_s, "1") == 0 || strstr(line, "\"force\":true") != NULL) ? 1 : 0;
            long long skip_raw = json_get_num(line, "skipInsns");
            unsigned long long skip_insns = skip_raw > 0 ? (unsigned long long)skip_raw : 0ULL;
            long long rec_ms_raw = json_get_num(line, "recordTimeMs");
            int rec_time_ms = rec_ms_raw > 0 ? (int)rec_ms_raw : 0;
            adh_cmd_qbdi_trace(fd, id, sl, sy, targs, taddr,
                strcmp(paged, "true") == 0, (int)json_get_num(line, "budget"),
                (int)json_get_num(line, "timeMs"), rec_time_ms, (int)json_get_num(line, "capacity"),
                rec_mem_flag, rec_regs_flag, skip_insns, onlypcs, pcranges, tmode, instrranges, trigger, force_flag);
        } else if (strcmp(op, "qbdi_read") == 0) {
            char release[8] = "", fmt[16] = "";
            json_get_str(line, "release", release, sizeof(release));
            json_get_str(line, "format", fmt, sizeof(fmt));
            adh_cmd_qbdi_read(fd, id, (unsigned long long)json_get_num(line, "traceId"),
                (int)json_get_num(line, "offset"), (int)json_get_num(line, "limit"), strcmp(release, "true") == 0, fmt);
        } else if (strcmp(op, "compat_probe") == 0) {
            adh_cmd_compat_probe(fd, id);
        } else if (strcmp(op, "object_inspect") == 0) {
            char cls[160] = "", fld[64] = "";
            json_get_str(line, "className", cls, sizeof(cls));
            json_get_str(line, "field", fld, sizeof(fld));
            adh_cmd_object_inspect(fd, id, cls, fld);
        } else if (strcmp(op, "object_set") == 0) {
            char scls[256] = "", sholder[128] = "", sfield[128] = "", svalue[512] = "";
            json_get_str(line, "className", scls, sizeof(scls));
            json_get_str(line, "field", sholder, sizeof(sholder));
            json_get_str(line, "targetField", sfield, sizeof(sfield));
            json_get_str(line, "value", svalue, sizeof(svalue));
            // json_get_str truncates silently, and writing a TRUNCATED value into a live
            // target while reporting ok:true is worse than refusing: a full buffer means the
            // parser had to cut it, so fail loud instead.
            if (strlen(scls) >= sizeof(scls) - 1 || strlen(sholder) >= sizeof(sholder) - 1 ||
                strlen(sfield) >= sizeof(sfield) - 1 || strlen(svalue) >= sizeof(svalue) - 1) {
                char idj[64]; json_escape(id, idj, sizeof(idj));
                char e[192];
                snprintf(e, sizeof(e),
                         "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"object_set\",\"ok\":false,"
                         "\"error\":\"argument too long (the parser would have truncated it)\"}\n", idj);
                send_line(fd, e);
            } else {
                adh_cmd_object_set(fd, id, scls, sholder, sfield, svalue);
            }
        } else if (strcmp(op, "object_invoke") == 0) {
            char cls[160] = "", fld[64] = "", mth[64] = "";
            json_get_str(line, "className", cls, sizeof(cls));
            json_get_str(line, "field", fld, sizeof(fld));
            json_get_str(line, "method", mth, sizeof(mth));
            adh_cmd_object_invoke(fd, id, cls, fld, mth);
        } else if (strcmp(op, "art_dexfiles") == 0) {
            long long aoff = json_get_num(line, "offset");
            long long alim = json_get_num(line, "limit");
            adh_cmd_art_dexfiles_paged(fd, id, aoff > 0 ? (int)aoff : 0, alim > 0 ? (int)alim : 256);
        } else if (strcmp(op, "list_dir") == 0) {
            char path[2048] = ""; json_get_str(line, "path", path, sizeof(path));
            cmd_list_dir(fd, id, path);
        } else if (strcmp(op, "read_file") == 0) {
            char path[2048] = ""; json_get_str(line, "path", path, sizeof(path));
            cmd_read_file(fd, id, path);
        } else if (strcmp(op, "scan_magic") == 0) {
            char lo[24] = "", hi[24] = "";
            json_get_str(line, "minAddr", lo, sizeof(lo));
            json_get_str(line, "maxAddr", hi, sizeof(hi));
            cmd_scan_magic(fd, id, strtoull(lo, NULL, 16), strtoull(hi, NULL, 16));
        } else if (strcmp(op, "mem_backend") == 0) {
            char mb[32] = ""; json_get_str(line, "backend", mb, sizeof(mb));
            cmd_mem_backend(fd, id, mb);
        } else if (strcmp(op, "search") == 0) {
            char pat[520] = "", lo[24] = "", hi[24] = "", perm[16] = "", anon_s[8] = "";
            json_get_str(line, "pat", pat, sizeof(pat));
            json_get_str(line, "minAddr", lo, sizeof(lo));
            json_get_str(line, "maxAddr", hi, sizeof(hi));
            json_get_str(line, "perm", perm, sizeof(perm));
            json_get_str(line, "anonOnly", anon_s, sizeof(anon_s));
            int anon_only = (strcmp(anon_s, "true") == 0 || strcmp(anon_s, "1") == 0 || strstr(line, "\"anonOnly\":true") != NULL) ? 1 : 0;
            long long lim = json_get_num(line, "limit");
            cmd_search(fd, id, pat, (int)lim, strtoull(lo, NULL, 16), strtoull(hi, NULL, 16), perm, anon_only);
        } else if (strcmp(op, "bulk_prepare") == 0) {
            adh_cmd_bulk_prepare(fd,id,line);
        } else if (strcmp(op, "bulk_release") == 0) {
            adh_cmd_bulk_release(fd,id,line);
        } else if (strcmp(op, "script_eval") == 0) {
            adh_cmd_script_eval(fd, id, line);
        } else if (strcmp(op, "frame_echo") == 0) {
            cmd_frame_echo(fd, id, line);
        } else if (strcmp(op, "ping") == 0) {
            char idj[64]; json_escape(id, idj, sizeof(idj));
            char pong[128];
            snprintf(pong, sizeof(pong), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"ping\",\"ok\":true}\n", idj);
            send_line(fd, pong);
        }
    }
    return 0;
}

void adh_cmd_capture_snapshot(int fd,const char *id) {
    struct AdhControllerObservation before,after;
    char idj[128],out[2048],switches[512]="null";json_escape(id,idj,sizeof(idj));
    if(!adh_controller_observe(&before)) {
        snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_snapshot\",\"ok\":false,\"error\":\"SNAPSHOT_BUSY\"}",idj);
        send_line(fd,out);return;
    }
    int changing=before.changing;
    if(!pthread_mutex_trylock(&g_command_lock)) {
        struct AdhCaptureSwitchState native,java={0};int java_changing=0,known=1;
        adh_capture_switch_state(&native);
#ifdef ADH_HAVE_LSPLANT
        known=adh_java_capture_switch_state(&java,&java_changing);
#endif
        if(known)snprintf(switches,sizeof(switches),"{\"native\":{\"on\":%s,\"authorized\":%s,\"activeFamilies\":%u,\"uncertainFamilies\":%u},\"java\":{\"on\":%s,\"authorized\":%s,\"activeFamilies\":%u,\"uncertainFamilies\":%u}}",
            native.on?"true":"false",native.authorized?"true":"false",native.active_families,native.uncertain_families,
            java.on?"true":"false",java.authorized?"true":"false",java.active_families,java.uncertain_families);
        changing|=java_changing||!known;
        adh_commands_unlock();
    }else changing=1;
    if(!adh_controller_observe(&after)) { after=before;changing=1;strcpy(switches,"null"); }
    if(before.resource_version!=after.resource_version||before.controller_version!=after.controller_version||before.sequence!=after.sequence) {
        changing=1;strcpy(switches,"null");
    }
    changing|=after.changing;
    snprintf(out,sizeof(out),"{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"capture_snapshot\",\"ok\":true,\"snapshot\":{\"schemaVersion\":1,\"sampledAtUptimeMs\":\"%llu\",\"resourceVersion\":\"%llu\",\"changing\":%s,\"switches\":%s,\"controller\":{\"state\":\"%s\",\"epoch\":\"%llu\",\"version\":\"%llu\"}}}",
        idj,(unsigned long long)after.sampled_ms,(unsigned long long)after.resource_version,changing?"true":"false",switches,
        after.unresolved?"unresolved":after.held?"held":after.epoch?"expired":"available",(unsigned long long)after.epoch,(unsigned long long)after.controller_version);
    send_line(fd,out);
}

int adh_command_dispatch(int fd, const char *line) {
    // Safe local file calls own their buffers; other handlers share the nonblocking guard.
    if (adh_fs_local_scope_active()) {
        char op[32] = ""; json_get_str(line,"op",op,sizeof(op));
        if (!strcmp(op,"read_file") || !strcmp(op,"list_dir")) return dispatch_unlocked(fd,line);
    }
    if (pthread_mutex_trylock(&g_command_lock) != 0) return ADH_COMMAND_BUSY;
    int rc = dispatch_unlocked(fd,line);
    adh_commands_unlock();
    return rc;
}
