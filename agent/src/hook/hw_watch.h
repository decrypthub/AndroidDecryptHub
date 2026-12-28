#ifndef ADH_AGENT_HOOK_HW_WATCH_H
#define ADH_AGENT_HOOK_HW_WATCH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Hardware watchpoints, set from inside the target with perf_event_open(PERF_TYPE_BREAKPOINT).
//
// Why this exists: "who wrote this buffer" is not answerable by hooking known functions (the writer
// is usually a non-exported VM handler) and not by an instruction trace of a 0x11000-byte flattened
// function (millions of instructions, and the interesting one is a single store). A watchpoint is
// the surgical instrument: arm it on the address, trigger the target once, and the kernel reports
// the faulting instruction + call chain.
//
// Requirements: perf events must be permitted (kernel.perf_event_paranoid <= 0 for an app), which
// is NOT the default on Android — the command fails loud with the errno instead of pretending.
#define ADH_HW_WATCH_MAX 4

// action: "set" (addr, len 1|2|4|8, mode "w"|"rw"|"x") / "clear" (slot) / "status".
// out receives a JSON object. Returns 0 on success, -1 on failure with a reason in out.
int adh_hw_watch_cmd(const char *action, const char *addr_hex, int len, const char *mode,
                     int slot, char *out, size_t outsz);
// tid == 0 watches the arming thread; a positive tid selects that thread explicitly.
int adh_hw_watch_cmd_tid(const char *action, const char *addr_hex, int len, const char *mode,
                         int slot, int tid, char *out, size_t outsz);

// Arm one watchpoint at an address computed inside a hook's after-stub.
// Configured with adh_hw_watch_config_after(hook uid, "x0:8"). The x0 spec names the function's
// RETURN VALUE (retval), while x1..x8 name the saved entry registers. Configuration is one-shot:
// consuming it clears the after slot so repeated hook returns cannot leak watch slots/threads.
// Returns the slot, or -1.
int adh_hw_watch_arm_for_hook(int hook_uid, uint64_t retval, const uint64_t *regs);
int adh_hw_watch_config_after(int hook_uid, const char *spec, char *out, size_t outsz);
int adh_hw_watch_revoke_after(int hook_uid,uint64_t epoch);
int adh_hw_watch_revoke_owned(const char *resource,uint64_t epoch);

#ifdef __cplusplus
}
#endif

#endif
