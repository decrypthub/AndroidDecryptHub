# P5: Host Hook Plans, Early Cache, and Reversible Migration

Subsequent real Android sandbox acceptance and fixes are in [P5_ANDROID_ACCEPTANCE.md](P5_ANDROID_ACCEPTANCE.md). The "unverified" below in the original text is an initial implementation snapshot; later [isolated real-device acceptance of the real Zygisk call chain](P5_ZYGISK_ACCEPTANCE.md) was completed, and default production namespace deployment/upgrade is still not performed.

2026-11-16. Host is the authority for plans and flow; the phone keeps device execution, the verification cache, state and the revocation entry. AI holds control by default, and humans view, edit and take over through the same operation layer. P5 was not deployed to the existing phone, nor did it restart the existing Host.

## Modules and Unified Entry

| Module | Responsibility |
| --- | --- |
| `daemon/src/hook_plans.ts` | Strict plan validation, immutable versions, library CAS, preflight, sequential execution, per-step receipts, observation and limited undo |
| `hook_plan_host.ts`, `http/routes_hook_plans.ts`, MCP `hook_plans` | Unified action dispatcher; reuses P1 persistent tasks, target generation, idempotency key, version, control and unknown |
| `public/hook-plans-panel.js` | Host still serves this file. Since 2026-11-21 the human workbench no longer mounts the plan editor; save, apply and undo go through MCP `hook_plans` and the Python CLI |
| `device/.../HookPlanCache.kt` | Persistent cache and migration ledger, APK/Agent binding, TTL, authorization and scope re-verification |
| `AndroidHookBinding.kt`, `EarlyPlanBroker.kt` | Package identity, Agent SHA/export ABI check; root-only accessible local bounded cache interface |
| `core/EarlyPlanWire.kt`, `agent/src/bootstrap/early_wire.h` | Kotlin encoding and native verification of the same restricted instruction format, content SHA, target and expiry checks |
| `agent/src/bootstrap/early_plan.cpp`, `injector/zygisk/jni/main.cpp` | Zygisk fetches the cache and binds the loaded file; Agent executes the cache first, then starts the Host channel, with the result in hello |
| Manager `HookConfigScreen`, Binder v20 | Fixed Hook editor changed to old policy snapshot, cache state and stopping future cache; scope goes through package list CAS |

MCP: `hook_plans`. REST: `GET/POST /api/hook-plans`. The released Python CLI's existing `adh call hook_plans --arguments ...` (query) and `adh run hook_plans --arguments ...` (persistent write) directly reuse this tool, with no second plan interpreter. `daemon/src/cli.ts` continues to serve the original dedicated commands; the general plan entry uses the Python CLI.

Available actions:

- Query: `list/get/validate/preflight/run/observe`, `early-prepare/early-status/migration-preview`.
- Write: `put/import-legacy/apply/undo`, `early-stage/early-revoke/migration-apply/migration-rollback`.

All writes require P1 `_operation`'s current state version and control generation; persistent `taskId` and `idempotencyKey` are recommended. AI does not automatically seize human control, nor refresh an old version to resend a failed command. The caller submits the params for that call and the version read at that time; after params change, re-read and submit again. Unknown HTTP submissions keep the intent key and only query records. The human workbench does not provide this editor.

## Plans and Versions

```json
{
  "schemaVersion": 1,
  "id": "observe-example",
  "title": "Observe example module",
  "package": "com.example.app",
  "families": {
    "digest": true, "hmac": true, "symmetric": false,
    "asymmetric": false, "tls": false, "aead": false, "system": false
  },
  "steps": [{
    "id": "got-read", "tool": "native_hook",
    "arguments": {"action": "hook", "mode": "got", "module": "libexample.so", "symbol": "read"}
  }]
}
```

All seven families must be explicitly specified, indicating eligibility for subsequent capture installation; they are not installed by themselves. The program supports the existing `native_hook`, `java_hook` (hook/hookAll), `jni_onload` (hook), `module_watch` (start) and `capture_start` primitives; step params are validated by the current MCP schema and cannot override session, device or authorization context. At most 32 steps, 128 KiB; each step has optional `waitMs` (0..600000), and waiting is constrained by task budget and checkpoints. There is no phone-side arbitrary script evaluator.

`capture_start` must specify three module parameters. An empty `cryptoModule` is an explicit all-module scan; empty file/sys means that module group is not enabled. Old primitives omitting parameters can still use the old template; a complete plan does not steal module values from old settings.

`put` uses `expectedLibraryRevision` and returns an immutable SHA-256 digest. Host data is at `hook-plans/library.json`, `versions/<digest>.json`, `runs/<operationId>.json`. Constructing or importing the module does not create a library, clean history, or auto-install; a corrupt index/version refuses reading and is not auto-rebuilt. When writing the library header fails, an orphan immutable version may remain; re-observe the version before doing a new intent.

Saving is not applying. `apply` must explicitly give the digest and an online session; preflight verifies package name, process generation and runtime capabilities such as `capture_policy`. First record the run, then read/set the explicit family policy, then call the existing primitives. Each step saves a real receipt; a Java batch partial install does not become a whole success. For named capture, missing partial symbols return partial per the primitive, with completeness kept in the receipt.

Timeout/cancel returns the factual state from the P1 coordinator: a dispatched command cannot be recalled, with no automatic retry or inferred success. `run.state` is a historical record, and `run/observe` also returns the authoritative Operation; a running file after a Host crash cannot override the Operation's unknown. Disconnect reconciliation continues P4, only attaching device ledger evidence, with no replay.

Undo only supports a verifiable single native/Java Hook ID; first read the current state and verify ownership and policy. partial/unknown runs, batches, watch and persistent capture sets return UNSUPPORTED_UNDO. A historical capture receipt cannot prove the current set still belongs to this plan; it requires reconciliation and explicit capture_stop, and does not degrade to unhook-all or claim to restore the original capture set.

## Actual Boundaries of Early Cache

The phase is **post-specialize / before-agent-start**, not before `.init_array`, not pre-specialize, nor a guarantee before Java class loading. It supports 1..16 steps of named-module `capture_start` and observation-only GOT `native_hook`; it rejects waiting, Java, inline, changing parameters/return values, active calls or replay. This boundary only covers this cache format; complete real-time plans retain the existing primitive freedom.

Early hello's `lastCaptureInstall` only records the bounded raw counts of the last capture_start, does not treat ok:true as success, and is not the Hook list of all steps. Dedicated import arms by family; HMAC/asymmetric share the DigestSign slot, and the callback further filters events by the actual context's family eligibility. A disabled family cannot output data via a shared Hook. Seven-family real sandbox, all-disabled and UID/Agent replacement evidence see [P5_ANDROID_ACCEPTANCE.md](P5_ANDROID_ACCEPTANCE.md).

Flow:

1. `migration-preview` returns the complete original scope text and hash; `import-legacy` generates a Host plan version.
2. `migration-apply` explicitly marks that package's authority as `host-plans/1`, preserving complete old data and backups, without expanding injection scope or installing Hooks.
3. `early-prepare` reads a fresh binding, `cacheRevision` and support state. The binding includes package name, UID, versionCode, APK signer, base/split APK file path/size/inode/mtime, Agent SHA-256 and ELF export `adh_agent_apply_early_v1`.
4. `early-stage` specifies the digest, original prepare binding, `expectedCacheRevision`, second-level `expiresAt` and `offline:"keep-until-expiry"`. It must also carry P3/P4 deviceId, connectionId, bootId, daemonInstanceId, expectedDeviceRevision. TTL is 1..86400 seconds. A new library version does not replace an already staged digest; explicit stage is needed again.
5. USB and LAN call the same DeviceOperations. LAN stage/revoke/migration requires `manage` permission; the cache record includes the source grant and rechecks authorization before consumption. Unmigrated device methods return unsupported, and are not turned into old ADB commands.
6. The root broker checks scope, authority, UID, binding, validity, source authorization and wire SHA for a new process; Zygisk verifies the root peer and takes the SHA of the actually loaded Agent file. Agent then verifies binary content, package/UID/Agent SHA/TTL, consumes at most once in the same process, and stops subsequent steps if the first step install is unconfirmed.

The cache file is root-private bounded JSON (2 MiB, no automatic cleanup); the local socket has no HTTP/MCP or device analysis logic. Content SHA is used for integrity; authorization comes from the existing root trust boundary and P4 TLS/permissions, and SHA is not called a signature or hardware attestation. APK metadata binding does not claim full APK content measurement; it trusts the Android Package Manager and root storage.

`early-status`'s `validated-cache` only means staging verification passed, with `applied:null`. Agent hello's `earlyPlan` lists attempted/confirmed/per-step installed/Hook ID, explicitly `agent-reported`. GOT missing or install failure returns partial-or-failed, and does not report success just because the RPC was accepted. The old target channel is still not bound to device identity; this must not be upgraded to a verified device session.

`early-revoke` only blocks future cache fetch and does not uninstall existing process Hooks; a package already delivered to a starting process cannot be recalled and remains limited by its original TTL. Authorization revocation also takes effect on subsequent broker fetch. It does not automatically start/stop the App to refresh the APK, install a new library or change processes. broker timeout, old Agent, and module not yet loaded all fail closed; there is no retry install or restore to default fixed Hooks.

## Legacy Configuration Migration and Rollback

Migration preserves the old scope's **exact original bytes**, beforeHash, expected afterHash, migrationId and phase; first persist prepared, then CAS-write scope, then record migrated. Unknown/retired/future fields are preserved. Host `import-legacy` puts the complete scope/settings snapshot into version metadata and converts old family/capture modules and compatible startup native Hooks into explicit steps; output filtering and the retired bypass are only archived, not disguised as executed after migration.

`migration-rollback` needs migrationId and the original post-migration scopeRevision, re-verifies the backup and current scope, restores beforeRaw byte-for-byte, and revokes future cache. Later, even another package's scope modification triggers a conflict; the scene is preserved, and AI/human decide a new fix intent based on the latest document, without forced overwrite. Persistent interruption during migration/rollback keeps prepared/unknown evidence, without automatic fix or rerun.

The P5 new injector defaults to all families off, with complete policy provided by an explicit real-time plan or a verified cache. Old policy, startup, module templates and autoDumpDex data are still saved; hello, reconnect and settings.enabled no longer arm or auto-dump by old defaults. Rollback restores configuration data and does not automatically restore retired auto-execution paths; if the software version must be rolled back, first complete the protected configuration rollback and keep backups, then deploy the old version separately.

The phone's fixed family editor has been removed. Manager shows the old snapshot and Host guidance, cache digest/state, and can CAS-revoke future cache; when the old Binder does not support it, it is explicitly unavailable. v20 package list commits use dual scope/state versions and no longer overwrite migrated policy with default family values. Complete JSON plan editing and flow decisions are done in the Host panel, CLI and MCP.

## Isolated Verification

Host test entry `node test/run.mjs` assigns temporary data to each test process. New tests cover plan CAS/immutable versions/primitive receipts/old capability rejection/human takeover/undo conflict, public MCP/REST/Python CLI, real Kotlin RPC cache/migration ledger, and the Kotlin wire → production C++ parse/execute skeleton (including SHA oracle, tamper/UID/Agent/TTL rejection). Manager/core/daemon are verified with offline Gradle JVM tests and debug assemble; Agent and Zygisk use an NDK build, no deploy.

Browser QA uses `test/fixtures/p5_workbench.ts` with a random loopback port, forbids ADB/subprocess calls inside the fixture, and reuses the official pages and handlers. Real-device PackageManager/SELinux/root socket, actual loading timing and Hook hits still need later independent cold-start acceptance; this time these steps were not executed in order to protect the scene. Compilation passing and cache byte verification do not stand in for real-device early-hit proof.

# Isolated Acceptance Record for This Round

Base is P4 `fa98813`, working branch `feat/adh-p5-hook-plans-20261116`. Artifacts were not deployed.

| Verification | Result |
| --- | --- |
| Host typecheck and complete tests (including released Python CLI source path) | PASS, 557/557, 0 skip |
| Offline Android JVM: core / daemon / Manager | PASS, 22 / 18 / 29, 0 skip |
| Device Daemon, Manager debug assemble | PASS, isolated build only |
| NDK Agent, Zygisk | PASS; actual release `.dynsym` and device verifier confirm early export, internal helper symbols not exported |
| MCP registry, generated docs, diff whitespace | PASS, 94 tools |
| Random-port official panel browser acceptance | PASS: save does not apply, concurrent conflict keeps draft, no resend, task results and side-effect entry |
| Scene protection | Original repo, P2/P3/P4 worktrees, adh-cli no new changes; 8088 original PID and start time unchanged; temporary panel closed |

Supplementary boundary: automatic `undo` rejects partial/unknown runs and persistent capture sets, avoiding wrongly stopping a later replacement set based only on a historical Host receipt. Single Hook undo still requires current process, ID, module/symbol and policy verification; unsupported ownership explicitly returns `UNSUPPORTED_UNDO`. The early plan digest uses Host original canonical text and device semantic comparison, avoiding misjudgment caused by Kotlin/JavaScript differences in Unicode and floating-point JSON serialization.
