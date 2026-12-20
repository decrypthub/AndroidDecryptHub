#ifndef ADH_AGENT_CAPTURE_H
#define ADH_AGENT_CAPTURE_H

#include <jni.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void adh_cmd_file_probe(int fd, const char *id);
void adh_cmd_capture_start(int fd, const char *id, const char *crypto_module, const char *file_module, const char *sys_module);
void adh_cmd_capture_stop(int fd, const char *id);
void adh_cmd_capture_methods(int fd, const char *id, const char *request);
/* Fixed scalar observation; no catalog/discovery, JNI attach or installer. */
struct AdhCaptureSwitchState { int on, authorized; unsigned active_families, uncertain_families; };
void adh_capture_switch_state(struct AdhCaptureSwitchState *out); /* command guard held */
int adh_java_capture_switch_state(struct AdhCaptureSwitchState *out, int *changing);
void adh_cmd_capture_snapshot(int fd, const char *id);
int adh_capture_register_reporter(JNIEnv *env, const char *report_class);
void adh_capture_set_reporter_binder(void (*binder)(void));
void adh_capture_try_bind_reporter(void);
// Push a bounded, target-generated text event (for example a Java hook callback) into the existing capture ring.
void adh_capture_push_text(const char *func, const char *text);
// Push a bounded binary blob chunk tagged with func + path metadata into the existing capture ring.
void adh_capture_push_blob(const char *func, const char *path, const unsigned char *data, int len);
// Per-package hook policy (which families the target's process is allowed to see installed).
// Applied by the NEXT install, whoever issues it: the agent has no module name of its own to arm
// with (see the note above adh_cmd_capture_start in capture.c).
void adh_capture_set_families(int digest, int hmac, int symmetric, int asymmetric, int tls, int aead, int system);
void adh_capture_get_families(int *digest, int *hmac, int *symmetric, int *asymmetric, int *tls, int *aead, int *system);
// Java Cipher/Mac/MessageDigest/Signature hooks report through the same rich-capture records
// as a target-supplied nReport. Observe-only: the caller already ran the original method.
void adh_capture_java(JNIEnv *env, jstring algo, jstring op, jbyteArray key, jbyteArray iv, jbyteArray in, jbyteArray out);
// Exact bridge call identity is observation metadata, never a runtime authorization handle.
// The six-argument target-supplied nReport registration remains unchanged.
void adh_capture_java_origin(JNIEnv *env, jstring algo, jstring op, jbyteArray key, jbyteArray iv,
                             jbyteArray in, jbyteArray out, const char *target, int hook_id, int target_truncated);
struct AdhJcaEvidence {
    uint64_t object_id,flow_id,total,output_total,aad_total;
    int updates,aad_updates,flags,key_total,iv_total,family,key_present,iv_present;
};
void adh_capture_java_chain(JNIEnv *env,jstring algo,jstring op,jbyteArray key,jbyteArray iv,
    jbyteArray in,jbyteArray out,jbyteArray aad,const char *target,int hook_id,int target_truncated,const struct AdhJcaEvidence *evidence);
#define ADH_CAPTURE_TEXT_UTF8 1
// Shared bounded record text codec, internal/hidden (not a loader export).
// mutf8 accepts JNI Modified UTF-8, including surrogate pairs and encoded NUL.
int adh_capture_text_copy(char *out, size_t cap, const char *in, int mutf8,
                          int *truncated, int *invalid);
int adh_capture_text_json(char *out, size_t cap, const char *in, size_t length);
#ifdef ADH_AGENT_LOCAL_RUNTIME
#define ADH_LOCAL_EVENTS_CAPACITY 16
#define ADH_LOCAL_EVENTS_MAX_PAGE 8
#define ADH_BULK_EVENTS_CAPACITY 128
// Independent, stateless local observer. Never drains/resets the legacy queues.
void adh_cmd_events_read(int fd, const char *id, const char *after_seq, int limit);
void adh_cmd_bulk_events_read(int fd, const char *id, const char *after_seq, int limit,
                              const char *stream_id);
size_t adh_capture_events_allocated_bytes(void);
#endif

#ifdef __cplusplus
}
#endif

#endif
