# tools — current build and verification navigation

> Route to this page from the [documentation index](../docs/INDEX.md) first; when responsibilities or entry points change, maintain this MAP and the machine index in the same commit.

The current transport is authenticated Device/Runtime; there is no Agent TCP callback port. Scripts do not automatically change reverse forwards or restart the shared Host at the start of a loop.

| Tool | Purpose |
|---|---|
| check_docs_index.mjs / test_docs_index.mjs | Dependency-free local docs index/file/symbol/link checks and rejection counterexamples; do not connect to Host/ADB |
| verify_pick.mjs | Recommends checks for the diff; prints only by default, executes only with `--run` |
| verify_host.sh / verify_all.sh | Host subset / full registry; the exact list is authoritative in `verify_all.sh`; do not maintain a drifting count |
| verify_runtime_reads.sh / .mjs | Explicit SERIAL, own-sandbox maps/real-memory read-only acceptance; no package install, no restart, no port changes |
| lib/verify_common.sh | Environment, real-prerequisite probing, PASS/FAIL/SKIP, existing-process ownership |
| lib/env.sh | SDK/ABI and explicit installation; APK install does not deploy the Agent |
| lib/verify_fetch.mjs | Acceptance HTTP client with version proof; does not retry conflicts or escalate privileges automatically |
| build_agent.sh / build_detect.sh / build_zygisk.sh | Build separately; never silently modify an online device |
| build_bundle.sh / check_release_versions.mjs | Paired signing/pinning and version consistency; does not replace actual deployment checks |
| build_host_release.mjs / test_host_release.mjs | Cross-platform prebuilt Host (Windows x64, macOS arm64/x64, Linux x64/arm64), dependency/private-file gates, and CLI→Host→phone LAN instructions; `--candidate` marks a local candidate; does not publish or install |
| backup_device_upgrade.ts | Private backup outside the source repo with hash verification; protects current `device-rpc/identity.json`; does not depend on retired callback configuration |
| flash_device.sh | Explicit flashing; does not replace individual UI/Host acceptance |
| test_build_capability_bundle.mjs | Build/install contract and retired-switch negative controls |

Sandbox local regression entry: `node sandbox-native/tests/test_critical_balance.mjs` verifies synthetic
JNI copied/direct critical depth and aligned FF memory, without accessing ADB or installing/injecting into a process.

dev_up.sh, verify_v01.sh, verify_v02.sh, verify_v10_events.sh, verify_v37_agent_reconnect.sh, and run_native_fixture.mjs are deleted; do not keep restore switches for them.
maps/memory moved to verify_runtime_reads; event recovery is covered by Host persistence/lifecycle tests; connections/authorization are covered by current Device/Runtime tests; do not restore TCP/POP to run old scripts.

Full mode uses a prepared environment; Host mode does not discover ADB. Device acceptance still rejects daily-use phones and protects scope, existing connections, unresolved unknown, and other apps. Missing environment is recorded as SKIP with a reason; assertion failures exit non-zero and are not masked by later SKIPs.

P5 isolated scripts only operate on temporary packages, device domains, HTTP ports, and files they create; they protect the original installation/device identity and do not depend on an Agent callback port. Specialized acceptance for native GOT, Java, QBDI, and the collector keeps real-execution gates; run only affected entries, not all device scripts by default.

Source gates follow the actual owning modules: runtime_commands, memory_service, capture_service, artifact_service, dump_service, unpack_service; pure shared code lives in `shared/`. Do not pin dependencies on the deleted `service.ts` or old global `state` exports.
