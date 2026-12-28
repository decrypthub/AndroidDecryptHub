# Capability platform acceptance matrix

Scope: M1 read-only base slice. The table below is an acceptance requirement, not a completion statement. Relevant tests are primary; do not run all existing device scripts and do not clean user data.

| ID | Input/scenario | Expected |
|---|---|---|
| V01 | Default build, old Host connection | Old schema/behavior compatible, local entry off by default |
| V02 | Explicitly enable independent Agent, no desktop Host | Local trusted client handshake, ping/maps etc. actually succeed |
| V03 | Same Device implementation via local SDK/remote Host/CLI | Same target/capability semantics consistent, source traceable |
| V04 | Non-root local connection/wrong socket peer | Command not executed, explicit rejection |
| V05 | Wrong device/boot/APP/PID/UID/starttime/instance | Each item rejected before dispatch; PID reuse does not accept old proof |
| V06 | Disallowed APP/missing read permission | No target read, no bypass via root |
| V07 | args override t/id/op/target, nested obfuscation, unknown op/action | Rejected, does not enter wrong production handler |
| V08 | Request/response over-limit, invalid type, partial frame/disconnect/timeout | Bounded failure, not truncated into success, no automatic replay |
| V09 | Local request and PC command occur simultaneously | No shared static buffer race; local send is not starved by unbounded backpressure |
| V10 | Any Hook/trace/capture write or POP/release request | M1 always unsupported/rejected; old Host consumer not stolen |
| V11 | Old/not-enabled Agent or old Device service | Explicitly not enabled/unsupported; no silent fallback to ADB |
| V12 | Real isolated Daemon + real Agent + local SDK | Local capability is not proven by a simulated backend; 8088 not involved |
| V13 | Actual CLI → isolated Host → real device service | End-to-end result real; current reverse/original app not modified |
| V14 | Disconnect/reconnect, roster generation change, foreign mapping | Retain existing generation and ownership protection; do not take over an unfamiliar device |
| V15 | Independent subagent with no implementation context consumes contract | Can use per docs; defects return to lead for fix and re-verification |

## Raw results and rollback

Retain every command, input, literal stdout/stderr/exit code, source, and build hash. Existing four-role artifacts are only extended, not replaced; source baseline → candidate → independent rollback copy use the same input, and after restored bytes hash identically, re-apply the target. Reports must distinguish physical device, protocol fixtures, compilation, and unverified scope.

Phone acceptance uses only own isolated fixtures, with service socket/state/bootstrap/scope and ports explicitly isolated; automatic scanning/creating reverse by the standard index cannot be treated as isolation. If upgrading production DeviceDaemon/modules/restarting the phone is needed, separately check site and authorization; do not assume all devices are operable just because the plan was approved.

## Follow-up gates that M2/M3 must not omit

Agent controller lease, old Host write isolation, cross-caller handles that cannot delete each other, hold/revoke policy after disconnect, unknown writes not replayed, independent consumer cursor/backlog/loss description, control/data channel traffic isolation, long-term resource budget. Without these evidence items, local Hook writes are not opened, and M1 is not called a complete platform delivery.


## Additional M1E acceptance (does not replace original M1)

- E01: Real production sources native capture_keyed and Java-rich still retain independently after old ring full/POP/reset/stop; producer busy-lock does not wait.
- E02: Two stateless cursors can repeatedly read the same retained event; sequence string uint64, paging, future/overflow, overwrite gap and busy gap are real, and response JSON/byte limits are effective.
- E03: SDK/Device/Host/CLI share the contract; missing extension, wrong generation, unauthorized access, fake generic event op, and bad page/count are explicitly rejected; CLI business failure is non-zero.
- E04: Real phone own fixture generates events via existing EarlyPlanWire + GOT getpid; first seen by local SDK without desktop Host, then desktop CLI sees the same target/seq/payload. No test export, MCP phone service, or old Native crypto presets are added.
- E05: Final actually mapped SO hash equals the final packaged ELF; production 8088 uptime/old Demo PID/scope/reverse/boot unchanged. Report by actual physical online count; do not substitute JVM synthetic endpoints for physical devices.
