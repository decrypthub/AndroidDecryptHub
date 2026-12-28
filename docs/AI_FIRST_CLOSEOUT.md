# ADH P0–P5 Closeout Index (2026-11-17)

Latest integration/release status: [AI_FIRST_REMAINING.md](AI_FIRST_REMAINING.md). ADH and CLI have been merged to remote main,
CLI 0.2.0 and desktop components have been released and download-verified; ADH default deployment and formal module release are still incomplete.
The sections below retain their respective closeout points in time; do not mistake the "not pushed / not integrated" status of that time for the current state.

Follow-up progress: the six original formal Zygisk items, capture_start seven families / all disabled, and real LAN grant revocation have been fully measured 15/15 on the new Agent,
with cleanup and original-environment protection passing; see [P5_ZYGISK_EXTENDED_ACCEPTANCE.md](P5_ZYGISK_EXTENDED_ACCEPTANCE.md).
The historical item below, "formal-chain extended coverage not yet measured", has been updated as covered by this designated probe; all algorithm/module combinations remain unverified.

Closeout patch: independent `feat/adh-completion-20261117` branch adds GOT unload ownership protection,
native restore fixture 8/8, cleanup passed; see [NATIVE_GOT_CLOSEOUT.md](NATIVE_GOT_CLOSEOUT.md) for details and un-rerun boundaries.
It did not resolve the GOT overwrite cause in the table below, nor advance default deployment or release; e58f2ba below still refers to the existing formal-chain acceptance baseline.
Regression for this patch: Agent default build, Host typecheck, Host 561/561 (0 skip, including bundled CLI source path),
Android JVM 73/73 (0 skip), native Hook selection gate, and 94-item MCP registry check all passed.

## Original phase closeout record (50b4cda)

The agreed implementation and isolated acceptance are complete; latest code baseline is e58f2ba (2026-11-16). This closeout only verified status, completed the delivery index, and ran Host documentation regression; it did not rerun on-device acceptance, install/restart the phone, or start/stop existing services.

## Delivery locations

AndroidDecryptHub's complete commit chain is on `feat/adh-p5-zygisk-e2e-20261116`, verified to contain all prior commits in the table below; each phase's independent worktree is retained. The companion adh-cli is f086459, branch `feat/adh-p1-operations-20261116`. This session did not merge, push, release, or deploy to the default environment; the original AndroidDecryptHub workspace is still on the P1 branch; the latest isolated branch cannot be equated with a live release.

| Phase | Delivered | Commits and details |
| --- | --- | --- |
| P0 | Scope policy retained, unified settings application, init/data cleanup split | 7f71626, [P0_HOST_STATE.md](P0_HOST_STATE.md) |
| P1 | Shared operation layer, persistent tasks, version and control, timeout/cancel states | be80e29; CLI f086459, [P1_OPERATIONS.md](P1_OPERATIONS.md) |
| P2 | Human task workbench, config conflicts, pause/resume, takeover/hand-back | 91be0f5, [P2_WORKBENCH.md](P2_WORKBENCH.md) |
| P3 | Device domain, stable identity, discovery/capabilities, unified USB RPC | 258e69a, [P3_DEVICE_DOMAIN.md](P3_DEVICE_DOMAIN.md) |
| P4 | LAN TLS, pairing/revocation, disconnect reconciliation, unmigrated capabilities unsupported | fa98813, [P4_LAN_AUTH.md](P4_LAN_AUTH.md) |
| P5 | Host Hook plans, verified early cache, reversible migration | de9d134, [P5_HOOK_PLANS.md](P5_HOOK_PLANS.md) |
| P5 sandbox | Android binding, seven-family representative capture/disable, UID/Agent invalidation, stdio/2 | f7d726e, efe8e78, [P5_ANDROID_ACCEPTANCE.md](P5_ANDROID_ACCEPTANCE.md) |
| P5 formal chain | Real Zygisk callbacks/companion/post-specialize, first call hit and rejection | e58f2ba, [P5_ZYGISK_ACCEPTANCE.md](P5_ZYGISK_ACCEPTANCE.md) |

Most recent executed acceptance: self-load sandbox final two rounds 11/11 each; real Zygisk isolated namespace 6/6; Host 561/561, Android JVM 73/73, all without skip, 94-item MCP gate passed. Dates, raw report entry points, and strict boundaries are governed by the respective acceptance docs; this index does not override failure history.

## Items closable in this round

- No implementation fixes remain to be committed within the agreed scope; test code, acceptance scripts, issue fixes, and progress records have all been committed.
- Closeout read-only check confirmed: no leftover temporary Zygisk module, test package, or self-built test process; isolated ports released; original TCP reverse mapping retained.
- Private raw reports, failure/unknown history, and diagnostic directories are retained per existing conventions, not replayed, not cleared, not committed. Source worktrees are retained for review and integration.

## Follow-up items, not counted as completed in this round

| Item | Current boundary |
| --- | --- |
| Branch integration and release | Not yet executed; requires considering both AndroidDecryptHub and companion adh-cli; no new default runtime version released |
| Default production deployment/upgrade | Original module, Manager, or production Device Daemon not replaced; their startup and pairing-state migration remain unverified |
| Formal-chain extended coverage | capture_start seven families, LAN grant revocation, and all algorithm/module combinations have not been retested through the formal Zygisk chain |
| Other environments | Other ROM/Root/Zygisk/architecture, real business apps, hot upgrade, etc. unverified |
| Unmigrated device RPC capabilities | Hook/memory/Trace/dump and other unmigrated capabilities remain explicitly unsupported; cannot extrapolate this as all analysis features having USB/LAN parity |
| Early timing limits | No promise of hitting before init_array, before arbitrary Java class loading, or when the target module is not yet loaded; Java/inline early remains unsupported |
| GOT overwrite cause | On this ROM the libandroid_runtime/getpid slot is later overwritten; the specific runtime/other-module cause is not localized; audit and limitation records exist, no automatic reinstall. Formal pass uses preloaded libjavacore and verifies the current slot and first-call events |
| Original business algorithm target | This round delivers tooling rework and acceptance, not delivered or verified pure algorithm recovery of Dewu dhw; passing tool tests cannot be taken as business algorithm recovered |

This round closes here; no further expansion of on-device verification or deployment advances.
