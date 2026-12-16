#ifndef ADH_RUNTIME_CONTROL_H
#define ADH_RUNTIME_CONTROL_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Identity has already been structurally checked by runtime_local.  No field in
 * command.args is permitted to select any of these values. */
struct AdhControllerRequest {
    const char *principal_id, *controller_id, *epoch, *token;
    const char *operation_id, *operation_seq, *fingerprint, *expected_version;
    const char *expected_resource_version;
    const char *cleanup, *disposition;
    uint32_t lease_ms;
    int acknowledge;
};
enum AdhCommandMode { ADH_MODE_UNKNOWN=0, ADH_MODE_SAFE_READ=1,
    ADH_MODE_CONTROLLED_READ=2, ADH_MODE_EFFECT=3 };
/* Observation only: no expire(), liveness renewal, token, principal or operation result. */
struct AdhControllerObservation {
    uint64_t resource_version, controller_version, epoch, sequence, sampled_ms;
    int changing, held, unresolved;
};
int adh_controller_observe(struct AdhControllerObservation *out);
int adh_command_mode(const char *op, const char *action, int releases);
int adh_command_known(const char *op);
char *adh_command_controller_manifest(void);
int adh_controller_peer_begin(pid_t pid, uid_t uid);
void adh_controller_peer_end(void);
const char *adh_controller_peer_identity_mode(void);
int adh_controller_proof_valid(const struct AdhControllerRequest *request);
int adh_controller_random_token(char out[65]);
int adh_controller_control(int fd, const char *id, const char *op,
                           const struct AdhControllerRequest *request);
int adh_controller_dispatch(int fd, const char *id, const char *command_op,
                            const char *command_action, int releases,
                            const char *canonical_command, const char *dispatch_line,
                            const struct AdhControllerRequest *request);
uint64_t adh_controller_current_epoch(void);
uint64_t adh_controller_context_enter(uint64_t epoch);
void adh_controller_context_leave(uint64_t previous);
int adh_controller_install_permitted(uint64_t epoch);
int adh_controller_epoch_active(uint64_t epoch);
/* Epoch zero is live only before the first controller claim or recovery. */
int adh_controller_bootstrap_active(void);
void adh_controller_set_wake_fd(int fd);
int adh_controller_maintenance_timeout_ms(void);
void adh_controller_maintenance(void);
int adh_controller_async_begin(uint64_t epoch);
void adh_controller_async_end(uint64_t epoch);
void adh_controller_resource(const char *kind, const char *key, uint64_t epoch);
void adh_controller_resource_done(const char *kind, const char *key, uint64_t epoch,
                                  int restored);
int adh_controller_resource_allowed(const char *kind_prefix, const char *key, uint64_t epoch);
void adh_controller_resource_done_prefix(const char *kind_prefix, const char *key,
                                         uint64_t epoch, int state);
void adh_controller_bootstrap_effect(const char *source);
/* Implemented by the resource adapter; 1=revoked/restored, 2=inert retained,
 * 0=unconfirmed.  It is invoked only for the exact resource/epoch snapshot. */
int adh_controller_cleanup_resource(const char *kind, const char *key, uint64_t epoch);
void adh_controller_hash(const void *bytes, size_t size, char out[65]);

#ifdef __cplusplus
}
#endif
#endif
