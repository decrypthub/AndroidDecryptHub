# P5: Isolated Acceptance of the Real Zygisk Delivery Chain (2026-11-16)

2026-11-17 follow-up: the latest Agent reran the original six items and added official-chain seven-family capture, all-disabled and LAN grant revocation, with final 15/15, cleanup and original-environment protection passing, see [P5_ZYGISK_EXTENDED_ACCEPTANCE.md](P5_ZYGISK_EXTENDED_ACCEPTANCE.md).
Below retains the original scope and failure history of the 2026-11-16 six items, and does not retroactively alter old records with new results.

Final **6 PASS / 0 FAIL**, `cleanupVerified=true`, `originalHostAndFilesUnchanged=true`. Device is aa165071, which the user explicitly authorized for reboot this round, PGP110 / Android 15 API35 / arm64-v8a / KernelSU, Zygisk Next 1.5.2, SELinux stays enforcing. Used independent `feat/adh-p5-zygisk-e2e-20261116` worktree, base efe8e78.

This is a real measurement of the **real Zygisk callback, companion, Root broker, Agent consumption and hit chain**; it is not a test App actively dlopen-ing the Agent. Deployment/upgrade of the default production directory is still not performed. Earlier self-load sandbox results are retained in [P5_ANDROID_ACCEPTANCE.md](P5_ANDROID_ACCEPTANCE.md).

## Acceptance Scope and Evidence

| Item | Measurement and Determination |
| --- | --- |
| companion fetch | System start really loads the temporary Zygisk module; the framework calls the official companion. Official Root EarlyPlanBroker verifies the root peer and reads the official HookPlanCache. The companion audit includes package name, actual target UID and non-zero wire length; there is no test-side made-up wire |
| post-specialize application | Official pre callback keeps the Agent FD via getModuleDir/openat; post callback copies it to memfd, computes the actual loaded content SHA, calls adh_agent_apply_early_v1, then starts the Agent. Target UID matches PackageManager and Agent hello; the own App debug file keeps the post audit with result=1, before_agent_start=1 |
| Application first test call | The test package does not call bootstrap/early export or load the Agent itself; inside Application.onCreate it brackets android.system.Os.getpid with System.nanoTime. The libjavacore.so/getpid NATIVE_HOOK event must belong to this session, Hook ID and main thread, with tsNs falling within that window; the original return PID matches the service PID. State also requires GOT slotCurrent= replacement, not merely historical hits |
| TTL expiry | Truly waits for cache expiry; the actual companion returns 0 bytes; new process earlyPlan=null and native Hook count 0 |
| Explicit revocation | After CAS revoke, the actual companion returns 0; the new process has no early Hook |
| UID change | Same test APK uninstall/reinstall; actual UID changes while Agent SHA is unchanged; old cache is no longer delivered and the new process has no Hook. Reinstall also changes the APK source path, so it is not claimed that only UID changed at the Root layer |
| Agent file replacement | Only the temporary module's Agent file is replaced (valid ELF with appended test trailer); APK/UID/version/signer/source file metadata unchanged, earlySupported still true, only Agent SHA changed. The real module FD/memfd path still loads the new Agent, and the old cache is rejected with no Hook |
| broker unavailable | A valid cache first proves a hit, then the own Root fixture is closed normally; the actual companion delivers 0 bytes and the new Agent does not enable default Hooks |

Of the six cases, the first combines verification of delivery, application and first-call hit; the latter five verify five rejection types respectively. The positive case is rerun before the binding negative cases, avoiding miscounting "never loaded successfully" as a successful rejection. `earlyPlan` is still an Agent self-reported historical receipt and does not thereby become an authenticated device/session binding.

The jit-cache text in `/proc/self/maps` is only an auxiliary fact; ART itself also uses a same-name memfd, so it cannot alone prove the Agent is loaded. The passes above depend on actual Agent hello, companion/post receipts, Hook events within the precise call window, and the current GOT value.

## Isolation and Side Effects

- The temporary module ID is `adh_p5_<12hex>`, with only the Zygisk so and isolated-port Agent, and no production installer/action/service/post-fs-data scripts. State directory `/data/adb/adh-p5-<12hex>`, broker `adh_p5_<12hex>_early`, Root RPC/data and Host 18088/18761 are all independent; scope contains only com.adh.p5sandbox.
- `injector/zygisk/fixture` compiles the **same main.cpp**, only overriding the state directory and broker name. The default build continues to use `/data/adb/adh` and `adh_early_plans_v1`, unchanged from the Device/core contract; the default target also compiles and verifies the contract string in the real ELF. The final test so rebuilt in the original build directory is byte-identical to the measured so.
- Phone reboot is a new user authorization this round, explicitly different from the earlier "must not reboot the phone" sandbox restriction. Each round reboots once for loading and once for unloading; this terminates the phone's original processes and does not promise preserving their memory scene. Before the first operation the original Host had no online Agent; the desktop's existing Host was never restarted.
- Cleanup uninstalls the own test package, closes the own Host/Root fixture, verifies nonce ownership, then deletes the own temporary module, then reboots the phone to ensure uninstall takes effect. The entry only supports preserving existing TCP reverse; other types are rejected before device writing. Original TCP reverse mappings are restored by original endpoint, and conflicts are not overwritten. Original scope, host.endpoint, Agent, Zygisk so, daemon.apk, module.prop, six files, have identical SHA before and after; original Host PID/start time and mappings are identical, isolated ports released.
- The private nonce diagnostic directory is retained, and Root domain permissions remain private. APK/so, captures, memory addresses, task identity and raw reports are not committed. Throughout, SELinux was never disabled, system freeze policy was unchanged, and no real business package was started/force-stopped.

## Issues Found and Fixes

1. **Temporary module file labels.** Simple mkdir/cp yields adb_data_file, which cannot copy normal module loading assumptions. The fixture sets its own directory to system_file and the so to system_lib_file according to the original module's actual context; it does not expand SELinux allow. The first round received no Agent hello and is not counted as passed.
2. **Logs and probes cannot stand in for hit proof.** This ROM's logcat is empty at that phase; the fixture prepares its own cache directory and uses the existing explicit debug file channel to save post audits. It adds companion bytes/UID and post result/actual UID metadata, without recording cache body. The initial libandroid_runtime.so/getpid GOT subsequent value was already overwritten, so one cannot claim the Application still hits based on early historical hits; later it uses the preloaded libjavacore.so and adds current slot value and precise time-window assertions. The specific ROM/other module cause covered was not located, and Hooks are not automatically reinstalled.
3. **Background freeze causes unconfirmed capture.** In run-03/04, Agent hello/status were received, but capture_drain timed out. The kernel stacks of all threads in the own process were do_freezer_trap, so it cannot be attributed to Agent deadlock or missing hits. The fixture adds an own-only foreground ProbeActivity and screen-on window, with the Service continuing to produce receipts; it does not unfreeze real targets or change global policy. The debuggerd record of frozen process timeout is retained.

Final run-05 passed all six items; run-01/02 failed, run-03/04 partially passed with subsequent capture unconfirmed; all are retained and none counted as whole-round success. Raw report is at local aggregate workspace `.tmp/adh-p5-zygisk-run-05/report.json`, not inside the Git repo. Earlier failure reports are also in sibling private directories.

## Reproduction and Regression

First build `ADH_AGENT_CONNECT_PORT=18761 bash tools/build_agent.sh`, then use `device/gradlew --offline -PadhP5Sandbox=true :daemon:assembleDebug :p5sandbox:assembleDebug` to save daemon.apk and sandbox-v1.apk to a private asset directory. Run explicitly:

```text
node tools/verify_p5_zygisk.ts SERIAL PRIVATE_ASSETS NEW_PRIVATE_OUTPUT --allow-device-reboot
```

The entry rejects a missing reboot opt-in, daily driver a22fecdd, an existing test package, an occupied port, or an original scope containing the test package. The test module is built by build_p5_zygisk.sh in a private output directory, and that build script itself does not call ADB. Running requires a device with root, rebootable and able to start the test package, with prior confirmation that a foreground test window is allowed; it does not use dev_up/verify_all or kill-server.

Regression measurement: Host typecheck, **561/561** (0 skip); Android JVM **73/73** (core26/daemon18/Manager29, 0 skip); default/isolated Agent, default contract/isolated Zygisk, normal/opt-in APK builds; 94 MCP registry and documentation checks passed. The new entry rejection regression verified that when there is no opt-in or the daily driver is selected, it rejects before creating output state or calling ADB.

## Retained Unverified Items

- Deployment/upgrade of the default production namespace, production Device Daemon start and pairing state migration; the original module or Manager was not replaced.
- Other ROMs, architectures, Root/Zygisk implementations, real business Apps and hot upgrades; local results are not extrapolated.
- Hook guarantees before `.init_array`, before arbitrary Java class loading, and when arbitrary modules are not yet loaded; Java/inline early is currently still unsupported.
- capture_start seven families and all algorithm/module combinations in the official Zygisk chain, and LAN grant revocation; earlier self-load/Root broker passing cannot be extrapolated to these combinations already measured.

What this round closes is the official Zygisk call chain and the above six results under this device and isolated namespace.
