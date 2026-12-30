#ifndef ADH_RUNTIME_LOCAL_H
#define ADH_RUNTIME_LOCAL_H

#include <stddef.h>

#define ADH_RUNTIME_LOCAL_MAX_IN 163840u
#define ADH_RUNTIME_LOCAL_MAX_OUT 786432u
#define ADH_RUNTIME_LOCAL_TIMEOUT_MS 5000
#define ADH_RUNTIME_LOCAL_MAX_CONNECTIONS 4

// Internal bootstrap API. Built/called only when ADH_AGENT_LOCAL_RUNTIME=ON.
// No additional exported ABI, HTTP/MCP, collector or command implementation.
enum AdhRuntimeStartState {ADH_RUNTIME_START_INITIAL=0,ADH_RUNTIME_START_WAITING=1,
    ADH_RUNTIME_START_READY=2,ADH_RUNTIME_START_FATAL=3,ADH_RUNTIME_START_TIMEOUT=4};
struct AdhRuntimeLocalStartup {int state,error,worker_active;unsigned attempts,workers_created;char stage[32];};
int adh_runtime_local_start(void);
// Queue one bounded, non-blocking bootstrap; only an unpublished transient kernel
// identity is retried. No legacy dialler and no new exported ABI.
int adh_runtime_local_bootstrap(void);
int adh_runtime_local_startup_status(struct AdhRuntimeLocalStartup *out);
int adh_runtime_local_socket_name(char *out, size_t cap);
int adh_runtime_local_listener_count(void);

#endif
