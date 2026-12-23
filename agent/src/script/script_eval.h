#ifndef ADH_AGENT_SCRIPT_EVAL_H
#define ADH_AGENT_SCRIPT_EVAL_H

#ifdef __cplusplus
extern "C" {
#endif

// Execute a bounded, isolated in-process JavaScript snippet using QuickJS-ng
// when compiled with ADH_HAVE_QUICKJS=1. Always creates and destroys a fresh
// JSRuntime per call (zero resident threads/memory) and enforces memory, stack,
// wall-clock timeout, and output size bounds.
void adh_cmd_script_eval(int fd, const char *id, const char *line);

#ifdef __cplusplus
}
#endif

#endif
