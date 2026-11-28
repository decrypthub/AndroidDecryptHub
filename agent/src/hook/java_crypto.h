#ifndef ADH_AGENT_JAVA_CRYPTO_H
#define ADH_AGENT_JAVA_CRYPTO_H

// Hook the JCA entry points (Cipher, Mac, MessageDigest, Signature) in an injected
// process and record algorithm, operation, key, iv, input and output. The original
// method still runs. Families the policy turned off are not installed.

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct AdhJavaCapturePermit { uint64_t epoch, generation; int enabled; };

uint64_t adh_java_crypto_jca_generation(int family);
void adh_java_crypto_arm(void);
void adh_java_crypto_set_families(unsigned families);
int adh_java_crypto_stop(void); // 0 = all owned observation disabled and memo cleared
void adh_cmd_java_capture(int fd, const char *id, const char *request);
int adh_java_crypto_running(void); // lock-free producer gate, includes target-provided reporters
struct AdhJavaCapturePermit adh_java_crypto_permit_snapshot(void);
int adh_java_crypto_permit_valid(const struct AdhJavaCapturePermit *permit);
int adh_java_crypto_started(void);
int adh_java_crypto_finished(void);

#ifdef __cplusplus
}
#endif

#endif
