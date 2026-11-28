#ifndef ADH_RUNTIME_LOCAL_H
#define ADH_RUNTIME_LOCAL_H

#include <stddef.h>

#define ADH_RUNTIME_LOCAL_MAX_IN 65536u
#define ADH_RUNTIME_LOCAL_MAX_OUT 786432u
#define ADH_RUNTIME_LOCAL_TIMEOUT_MS 5000
#define ADH_RUNTIME_LOCAL_MAX_CONNECTIONS 4

// Internal bootstrap API. Built/called only when ADH_AGENT_LOCAL_RUNTIME=ON.
// No additional exported ABI, HTTP/MCP, collector or command implementation.
int adh_runtime_local_start(void);
int adh_runtime_local_socket_name(char *out, size_t cap);

#endif
