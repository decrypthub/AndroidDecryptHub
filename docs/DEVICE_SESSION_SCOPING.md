# Device, Session, and Record Attribution

This round's implementation fixes the Agent connection's ADB serial, transport_id, independent Host listen port, device boot_id and PID/UID/starttime with `AgentSession.deviceBinding`. The device Agent port and Host listen port no longer need to be the same number. Host uses the 5037 protocol and does not start an adb subprocess.

## Boundaries

- This is trusted local ADB routing and root procfs verification, not DeviceRpc key authentication, and cannot defend against a malicious local ADB server. When Windows devpath is unknown, it classifies based on the existing Windows ADB roster and marks `linkEvidence: windows-adb-roster` in the binding, without falsely claiming it came from USB hardware attestation.
- Agent reverse occupied by other entries is not overwritten. Empty mappings use no-rebind; only old listeners actually held by this process are migrated. On close it verifies the mapping and start identity, and only removes its own mapping. ADB provides no CAS across external writers, and before/after verification is not atomic CAS.
- Unverified old entries can remain visible and drain existing records, without automatically installing new Hooks. Unknown-source history is not attributed back to the current phone or current session; a later explicit old-history entry is needed.
- Browser requests fix the target via `x-adh-device-serial` / `x-adh-package`, and async execution continues using the same request scope. When the same package name comes from multiple devices, omitting the target rejects rather than guessing the first one. Transport only accepts the cmdResult corresponding to this session.
- New captures carry an immutable source; paging, detail, export, delete and memory/disk retention are isolated by source. Unknown history is kept in an independent bucket. Device-scoped event/artifact cleanup is temporarily explicitly rejected, not disguised as device cleanup using global deletion.
- Switching device on the page switches data identity; late app/record requests cannot overwrite the next phone. Other devices' WebSocket records do not squeeze out current records. Device naming can be shared across tabs, while the current selection is not shared through a Host global variable.

## Executed Verification (Not Final Product Acceptance)

- Targeted tests cover same-package dual phones, async scope, cross-session rejection, PID generation, routing alias/change, raw data retention, real store/API code, the 5037 service name and forged cmdResult.
- Two authorized real devices use independent reverse channels in the same Host module process and self-load the same isolated test package. Per device it verifies actual Agent SHA, PID, UID/starttime, separately enables one real JCA digest reload, and verifies SHA-256 input/output with different markers. Stopping one does not stop the other. At test end it removes the own package/upload/mapping; original Host sessions, scope/module/endpoint hashes and reverse mappings are identical before and after.
- The real-device test only proves this self-load path and does not mean Zygisk, all algorithms, Web/Manager or the full feature matrix passed.

## Still To Be Completed Later

Final integration of all HTTP entries and the device list, per-device persistent Hook configuration transactions, Web/Manager two-level settings, real UI experience, the complete dual-device matrix, context-free sub-agent independent experience and fixes, and finally converging old logic. Do not treat this round's basic tests as the entire task book being completed.
