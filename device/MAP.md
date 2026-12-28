# Device — current capabilities and Manager

> Current connection policy (2026-11-30): after the phone explicitly enables it, the computer connects directly by IP + port, with no computer pairing code / approval / public-key enrollment and no ADB dependency; old authorization material is historical only. Current entry points are in the [connections topic](../docs/implementation/CONNECTIONS.md). Target generation, necessary write protection, and unknown-no-replay remain.

> Route to this page from the [documentation index](../docs/INDEX.md) first; when responsibilities or entry points change, maintain this MAP and the machine index in the same commit.

| Module | Responsibility |
|---|---|
| :core | Device/Runtime, scope, identity and data-frame contracts; `AdhProtocol.VERSION` defines the current Binder |
| :daemon | Root `app_process`: authentication, identity / process generation, DeviceOperations, scope / certificates / files (`files.list/read/writeText` sandbox-scoped), Agent routing/controller/bulk proxy, runtime diagnostics (`/proc` inspection, Mode-0 out-of-process maps/memory reads, explicit `cgroup.freeze` thaw), fixed-SHA root collector, early/hook-plan cache |
| :manager | Compose management UI (four bottom tabs: Home / Apps / Connections / Certificates), calls Device over Binder; does not read `/data/adb`, does not run `su`, does not host analysis; the `hookPlanState`/`revokeHookPlan` pipeline reaches the Repository but is not wired into the UI |
| :p5sandbox / p5Fixture | Explicitly enabled isolated acceptance, outside the normal product graph |

Manager → DaemonBinderProvider → current IAdhScopeService → RootScopeBinder → DeviceOperations.
USB and opt-in LAN RPC also enter the same DeviceOperations.

- Binder 24 does not keep the historical transaction layout; Manager/Device Daemon are updated as a pair and a protocol mismatch is explicitly unavailable.
- ManagerDeviceRequests uses paginated `applications.list` and `process.control` with a full process snapshot, not `legacy.*`.
- Manager only does package-only scope CAS: observe scopeRevision/stateRevision first, preserve Host policy; do not retry on conflict or unknown, and do not overwrite the whole document.
- Removed: old scopeJson/setScopeJson, get/setHostEndpoint, and the version feature-floor matrix. Host webpage probing only provides browser addresses and does not generate an Agent callback address.
- The release Binder accepts only root; business calls continue to verify UID, package name, and signature. The shell appCatalog/appIcon bypass is deleted.
- Certificate import and user-confirmed restart remain; restart is Manager-only and is not advertised to remote RPC.
- Manager does not call Runtime analysis; the phone does not host Host HTTP/MCP/databases/heavy analysis.

## Native LAN first connection

Once the phone enables LAN debugging, only IP + port direct connect is used; RootScopeBinder only handles the local switch and connection state. There is no computer pairing/authorization window; closing the listener disconnects all LAN control and data connections. See the [connections topic](../docs/implementation/CONNECTIONS.md).

## Verification and deployment

### Wave 4A resource and CAS boundaries (local JVM verification at the time; not yet deployed then)

- Persistent LAN/USB sessions are capped at 16 each, 5 s handshake, 30 s idle; actual RPC shares an independent 4-slot gate, and DATA has an additional 2-slot bulk limit. Idle sessions do not occupy RPC slots.
- Agent local connections are pooled by PID/UID/starttime/bulk: at most 8 idle, 2 per generation, 2 s reclaim, 16 borrow upper bound. Kernel identity and health-check failures are discarded; a closed cached connection is replaced only before sending, and send or response errors are never replayed.
- Agent raw wire-frame limits are separate from Android JSON re-serialization size; a 64 KiB decoded bulk can pass through a 1 MiB Device frame after AOSP escaping. The final UTF-8 scope document write is limited to 512 KiB; large receipts keep CAS metadata.
- `DeviceOperations.writeReserved` 32 KiB summary is disk-only; synchronous receipts keep the full result; the summary also keeps bounded target identity. Full synchronous envelopes are still subject to the 1 MiB frame limit; over-limit results are not replayed and query the original durable settlement. Regression in `DeviceLiveReceiptTest`.
- Device effects are still reserved/executed serially; remote I/O does not hold the ledger lock; the absolute monotonic deadline is checked immediately after reservation fsync. An expired receipt is failed / DEADLINE_EXCEEDED / mayHaveExecuted=false; it is not executed and not classified as unknown.
- After a successful controller claim/recover, old-generation handles for the same process are evicted and expired handles are cleaned up; historical operation evidence is not deleted. Renewal is independent of slow effects.
- Manager dirty draft pins the original scopeRevision; refresh does not rebase; only after explicit discard and reload can a new baseline be adopted. ScopeWriter performs Binder save on the IO dispatcher; the certificate stream read limit is one extra byte.
- `files.read/writeText/readback` uniformly use stat generation revision (content SHA is only the sha256 field). `processes.list` defaults to owner user 0 and can explicitly list other userIds; `process.control` currently supports only user 0 and rejects cross-profile snapshots. Inaccessible errors such as EMFILE are not disguised as exit.
- PackageCatalog bounded concurrent drain with a 5 s deadline; revision is derived from catalogue content. Early prepared bytes are cached per package/UID/deployment/Agent+APK stat, invalidated on change or revocation, and returned as a copy.
- New regressions: AgentBulkEscapingTest, Wave4BoundariesTest, DeviceFileRevisionTest, PreparedHookDeliveryTest, BoundedCommandOutputTest, Wave4ManagerTest, plus existing AgentControllers/DeviceNetwork/ProcessCatalog/DaemonScopeRepository tests. Android UDS, Binder, and SELinux physical-device boundaries still awaited deployment acceptance at the time.

Run `:core:testDebugUnitTest`, `:daemon:testDebugUnitTest`, `:manager:testDebugUnitTest` and assembleDebug for both APKs.
`:daemon:writeDeviceRpcFixtureClasspath` generates the Host interop fixture from production Kotlin domain code, without installing packages or connecting to a real phone.
Gradle tests regenerate BuildConfig; for real deployment, rebuild the Daemon after tests with the Manager's actual signer pin and fixed collector SHA, and verify the result inside the APK.
A successful build does not mean the phone has been updated; verify the actual process, disk/mapped bytes, and Binder version. Zygisk/loader updates follow deployment boundaries and do not restart other analyzed apps.

The phone home screen HomeScreen only shows module/device status; the computer CLI loopback-address card and CliConnectionInfo are deleted. Connection information is shown only on ConnectionScreen as the phone's real IP/port, with the direct-connect arguments generated by LanConnectionCommand.
