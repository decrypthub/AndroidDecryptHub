#ifndef ADH_AGENT_CAPTURE_H
#define ADH_AGENT_CAPTURE_H

#include <jni.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void adh_cmd_file_probe(int fd, const char *id);
void adh_cmd_capture_start(int fd, const char *id, const char *crypto_module, const char *file_module, const char *sys_module);
void adh_cmd_capture_stop(int fd, const char *id);
void adh_cmd_capture_methods(int fd, const char *id, const char *request);
void adh_cmd_capture_drain(int fd, const char *id);
// capture_start arms a bounded sender on the same agent socket; command-loop teardown and
// capture_stop own its lifecycle so pushed records are either delivered or counted as dropped.
void adh_capture_sender_start(int fd);
void adh_capture_sender_stop(int terminate_io);
int adh_capture_sender_revoke_epoch(unsigned long long epoch);
int adh_capture_register_reporter(JNIEnv *env, const char *report_class);
// Push a bounded, target-generated text event (for example a Java hook callback) into the existing capture ring.
void adh_capture_push_text(const char *func, const char *text);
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
#endif

#ifdef __cplusplus
}
#endif

#endif
