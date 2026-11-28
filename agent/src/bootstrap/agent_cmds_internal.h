#ifndef ADH_AGENT_CMDS_INTERNAL_H
#define ADH_AGENT_CMDS_INTERNAL_H

// Shared state between agent_main.c (lifecycle) and agent_cmds.c
// (report + command handlers + command loop).

extern const char *adh_early_status_json(void);
extern char g_entry[16];
extern char g_package[512];
extern char g_policy[64];
// Returns BUSY without executing when another command is active.
// A serialization guard is NOT a controller/Hook ownership lease.
#define ADH_COMMAND_BUSY 1
int adh_command_dispatch(int fd, const char *line);
void adh_commands_lock(void);
void adh_commands_unlock(void);

#endif
