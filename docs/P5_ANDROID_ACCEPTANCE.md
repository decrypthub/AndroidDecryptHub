# P5 Android Sandbox Acceptance and Fixes (2026-11-16)

First independent acceptance round **7 PASS / 0 FAIL**; for the final round capture/binding acceptance and sandbox phase closeout see the last section of this document. Device is PGP110, Android 15 / API 35, arm64-v8a, KernelSU, with SELinux staying enforcing. Used an independent worktree; did not install or replace the production Zygisk module, Manager, or Device Daemon, and did not restart the existing service.

After the user later authorized a phone reboot, [isolated real-device acceptance of the real Zygisk call chain](P5_ZYGISK_ACCEPTANCE.md) was completed. This document's "no reboot" and "formal chain unverified" are historical boundaries of that round's self-load sandbox, and do not mean subsequent acceptance was not executed. Default production deployment/upgrade remains unverified.

## Measured Evidence and Boundaries

| Item | Measured Result |
| --- | --- |
| Android installation binding | Official `AndroidHookBinding` verifies PackageManager UID, version, APK signer, source file info, actual Agent SHA and release export; support state is true |
| Early GOT hit | New package `com.adh.p5sandbox` first loads the test so and Agent, calls the official early-plan export, then calls the test so's getpid, and only then starts the Agent channel. Receipt attempted=confirmed=1, installed=1, Hook ID=1; official native status hits=1, return value is still this process's PID |
| Cache expiry | Truly waited for the second-level TTL to expire; official root broker returns 0 bytes; new sandbox process has no early receipt and no Hook |
| Binding invalidation | Actually updated the same test APK from versionCode 1 to 2; Android APK path and version changed; old cache is no longer delivered and the new process has no Hook |
| Authorization revocation | Temporarily staged cache via real LAN TLS 1.3 and a pairing grant, first proved it really hits; then revoked that grant via USB; subsequent broker returns 0 bytes and new process has no Hook |
| Explicit cache revocation | After CAS revocation, subsequent broker returns 0 bytes and new process has no Hook |
| Old configuration rollback | Own scope's unknown/retired fields are preserved. After concurrently adding a package, rollback is rejected with STALE_SCOPE; after explicitly restoring this test's post-migration version, rollback succeeds and the actual file SHA-256 is byte-identical to the original text |

"Early" in this acceptance only means **after real Android sandbox self-load, before Agent connects to Host**. Tests call the official Agent consumption function; the broker uses the official root LocalSocket service; cache/task/RPC/pairing/TLS all use the official implementation. The sandbox only provides deterministic call order and a getpid trigger, and does not act as another Hook implementation.

The following remain unverified:

- The full path of the official Zygisk module fetching and delivering cache in pre/post-specialize, and the actual SELinux permission and timing for this companion; this time no module was flashed and the phone was not rebooted.
- Hit guarantees before `.init_array` and before Java class loading; these are also not commitments of the current cache protocol.
- Full device reboot, production module updates, real business Apps, and Java/inline early steps. The latter two steps are currently explicitly unsupported.
- Other ROMs, and all algorithm/module/boolean combinations. This round filled in seven-family representative real probes, UID and Agent replacement negative cases, see the last section; this does not mean exhaustive coverage.

## Issues Found and Fixed

1. **Wrong GOT install parameter.** The early consumer passed the errno default as -1, while the official native primitive only accepts 0..4095. The real sandbox therefore rejected installation; earlier tests that only covered the encode/parse skeleton did not catch it. It is now changed to 0, and a bounded, JSON-escaped native reason is preserved in partial-failure receipts; the positive case is proven by real calls and hits.
2. **Android LAN signature escaping difference.** Android `org.json` escapes `/`, whereas the challenge text of the JVM fixture and Host `JSON.stringify` differed. The new `DeviceRpc.lanProof` fixes the wire compact JSON bytes, covering slash, backslash, control characters, Unicode and lone surrogates; it does not change existing persistent operation hashes. Real Android TLS pairing authentication and revocation passed.
3. **USB forward rejected under enforcing.** Kernel audit explicitly recorded adbd → su Unix socket connectto denial. Added explicit `devices connect transport=adb usbMode=stdio`: the root byte relay connects to the same UDS, still using `adh.device/1`, the same bootstrap token, signed identity, device generation, task and dedup ledger. Default forward is retained; no automatic fallback, retry, relaxed SELinux or new network listener.

stdio keeps a bidirectional raw stream via `adb shell -T`. Before connecting it checks su help read-only; it only selects KernelSU `-W` when the implementation explicitly provides `--no-wrapper`. The Android relay uses a raw FileDescriptor rather than System.out, which app_process redirects to logcat; LocalSocket sets the timeout only after connecting. The first-round bootstrap stdioVersion=1 only adds a transport capability marker (upgraded to 2 in the final round, see the last section), preserving the original identity and credentials; when an old device does not declare it, the result is unsupported.

## Isolation Facilities and Reproduction

- `device/p5sandbox` is an opt-in Gradle module, only included with `-PadhP5Sandbox=true`. The self-load entry uses a new package name and a foreground Service, without starting an Activity; the later real Zygisk entry separately uses its own Activity to stay foreground/screen-on, applicable to this round's user phone operation authorization.
- `device/daemon/src/p5Fixture` is only compiled into the test APK when the same opt-in property is enabled; it does not enter the normal bundle. It runs an independent root process, publishes no Binder, does not use AndroidDeviceBackend, and cannot call production start/stop/certificates/host settings.
- Each run creates `/data/local/tmp/adh-p5-<random>`, with independent data and UDS name; identity/authorization/migration ledgers are in the root private domain directory. Host uses independent data and ports 18088/18761. Official 8088/8761 mappings are not rewritten.
- The dedicated Agent build compiles the default connect port as 18761; before running it verifies CMakeCache and the actual Agent SHA inside the APK, preventing a new sandbox from mistakenly connecting to the official Host. `build_agent.sh` refuses to push a custom-port Agent with `--deploy`.
- `tools/verify_p5_device.ts` explicitly accepts serial, transportId, build asset directory and a new output directory. It rejects an existing same-name package and an occupied port; it does not default to the first device. At test start and end it verifies the original session ID/PID/process generation, original root daemon and business PIDs, module/configuration hashes and ADB reverse mapping. On failure it also records unknown, and does not rename late success in the device ledger as confirmed success.
- Tests only stop/uninstall their own new package, close their own Host/connection and root fixture, and delete reverse mappings they created themselves; private raw reports and failure diagnostics stay in `.tmp` outside the workspace and are not committed. The device UUID directory is kept for inspection and contains no business capture data; production directories are not automatically cleaned.

Build order (examples run in Windows Git Bash / PowerShell using the existing SDK path):

1. `ADH_AGENT_CONNECT_PORT=18761 bash tools/build_agent.sh`; the independent artifact is at `agent/build-isolated-18761/`, auto-staged to `device/p5sandbox/src/main/jniLibs/arm64-v8a/`; it does not overwrite the canonical normal-port artifact.
2. `device/gradlew --offline -PadhP5Sandbox=true :daemon:assembleDebug :p5sandbox:assembleDebug`. Save daemon.apk and versionCode 1 sandbox-v1.apk; then build with `-PadhP5SandboxVersion=2` and save sandbox-v2.apk. Only save to your own asset directory; do not flash modules.
3. `node tools/verify_p5_device.ts SERIAL TRANSPORT_ID PRIVATE_ASSETS NEW_PRIVATE_OUTPUT`. Asset filenames are daemon.apk, sandbox-v1.apk, sandbox-v2.apk. Must ensure SERIAL is the authorized dedicated root machine; the script does not install to the daily driver.

Host auto regression is registered into the existing host gates through `tools/verify_v132_p5_stdio.sh`, covering real Kotlin dispatcher stdio authentication, long binary frames and old capability rejection. The real-device script remains an explicit entry, avoiding verify_all automatically restarting the shared sandbox and disrupting the scene.

The final raw report is at `.tmp/adh-p5-android-run-24/report.json` outside the local workspace, containing 7 real cases and sceneUnchanged=true; run-23 also 7/7. Earlier failure reports are retained and not counted as passed. It is dated acceptance evidence this time and cannot replace re-selecting the device and checking the scene on the next run.

Closeout regression: Host typecheck and **558/558** passed; Android JVM **70/70** (core23, daemon18, Manager29); normal and opt-in Android builds passed; the normal APK's DEX is confirmed to exclude P5 fixture and include the production stdio relay. Native normal/isolated port builds, v132, 94 MCP registrations and generated documentation check passed.

## Final Round: capture_start and Cache Binding (2026-11-16)

On `feat/adh-p5-final-sandbox-20261116`, base f7d726e, completed the limited scope. Still an independent Android self-load sandbox; the official Zygisk module and existing service were not updated. The seven families are enabled one by one, all seven probes execute each time, plus an all-disabled control, UID change, and Agent replacement, for 10 in-scope cases, plus a 256-round-trip real stdio/2 regression, 11 items total.

| Capture family | Actual trigger and capture evidence |
| --- | --- |
| digest | AndroidOpenSSL SHA-256; EVP_DigestUpdate matches this round's unique plaintext |
| hmac | HmacSHA256; HMAC_Update matches unique plaintext |
| symmetric | AES/CBC/PKCS5Padding encrypt/decrypt round trip; EVP_CipherUpdate matches plaintext |
| asymmetric | SHA256withECDSA sign/verify; local machine goes through EVP_DSignUpdate_asym, matching signing input; also observes Final/Verify callbacks |
| tls | Only connects to the independent Root domain temporary loopback TLS port; SSL_write matches this round's request, SSL_read returns AUTH_FAILED, no authorization or business operation |
| aead | AES/GCM/NoPadding encrypt/decrypt round trip; EVP_AEAD_seal_pt/open_pt matches plaintext |
| system | Independent libp5target.so calls access to check a nonexistent unique path; hits the access record, no system modification |

Each new process first warms the real system JCA provider, then applies the early cache, and executes all probes **before Agent start/connect**; the test receipt verifies operation round-trip/sign-verify success. Match records are read by exact session and unique marker, checking the full window, cumulative dropped/jdropped=0, backlog=0, complete=true. All disabled families' dedicated GOT install counts are <= 0, and their corresponding probes have no records; when all disabled the install total is 0 and records are empty, with the early state faithfully partial-or-failed—unconditional ok:true is not counted as install success.

DigestSign Init/Update/Final/Verify is an import shared by the HMAC and asymmetric families: when either family is enabled, the shared base Hook can be installed for it, so one cannot describe the shared slot as "the other family has absolutely no physical Hook". What this round requires and measures is that disabled families' dedicated Hooks are not installed and shared callbacks produce no disabled-family records; when both families are off, the shared slot is not installed either.

The first round found that enabling only HMAC still leaked ECDSA DigestSign records; fixed the actual family eligibility check of four shared data callbacks in `capture.c`, keeping the original calls and return values. Agent hello adds bounded `lastCaptureInstall`, preserving the last capture_start's raw install counts (not a success determination), and correspondingly expands the bounded status/hello buffer. This field does not represent all previous capture steps or a complete Hook list.

Cache negative cases are verified at two layers:

- **UID**: A valid cache first proves GOT getpid install/hit; save the old wire, uninstall/reinstall the same test APK, confirm the OS assigns a new UID and Agent hash is unchanged. Official broker refuses delivery (0 bytes); feed the old wire into the new process, and the official Agent rejects based on actual getuid, with native Hook count 0. Reinstall also changes the APK source path, so it is not claimed that the Root layer only changed UID; the Agent wire layer's package name/Agent hash/validity are unchanged.
- **Agent file**: A new cache first proves a hit; only replace libadh_agent.so in the extraction directory of the stopped own test package (valid ELF with appended test trailer, machine code/ABI unchanged), without updating the APK. AndroidHookBinding confirms UID, version, signer and APK metadata are completely identical, with only the real Agent SHA changed and earlySupported still true. Broker refuses delivery; after loading the new file and re-taking its actual SHA, consuming the old wire is rejected and produces no native Hook. The test package JNI does not trust the hash provided by startup arguments.

Reproduction: build the isolated-port Agent and opt-in APK per the previous section; assets only need `daemon.apk`, `sandbox-v1.apk`. Run `node tools/verify_p5_device.ts SERIAL TRANSPORT_ID PRIVATE_ASSETS NEW_PRIVATE_OUTPUT final`. Explicit `final` mode reuses the same isolated prechecks, official MCP/shared executor and cleanup; default mode is still the previous 7 items. Tests only read-only sample their own Host's cumulative ring metadata, not production capture contents.

Raw reports are kept at `.tmp/adh-p5-final-run-*` outside the local aggregate workspace; raw captures, APKs, so or private identity are not committed. run-01 reproduced the family-leak failure; run-02 after the fix was 10/10 with sceneUnchanged=true; subsequent RPC timeouts in run-03/04/05/06 all retained unknown, were not resent, and were not counted as passed; the Root private ledger shows execution completed, and the main thread stack shows waiting for the next request. run-07 had a new fixture assertion field picked wrong; it was fixed and also not counted as passed.

### Final Closeout

Another actual defect was local **Windows ADB shell stdout text conversion**: even with `shell -T` and KernelSU `-W`, the actual response frame header `00 00 09 0a` becomes `00 00 09 0d 0a`; using the existing CRLF in the test wire as a read-only control, exec-out keeps raw bytes while shell adds CR, and `-x` does not solve it either. Frame length corruption causes Host to wait for missing bytes, so the business completed but can only report unknown. This conclusion comes from our own test stream and does not infer all ADB/platforms are the same; [ADB source's shell output and exec-out paths](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/client/commandline.cpp) also handle these paths separately.

Fixed as explicit `stdioVersion=2`: both ends Base64 line-wrap the complete, bounded adh.device/1 raw frames; the read side only allows line-ending CRLF/LF, verifies length, canonical Base64, non-ASCII/half-frame/over-limit, and rejects anomalies. USB authentication, signed identity, CAS, task ledger and error states are unchanged. Old/missing stdioVersion=1 is explicitly unsupported, with no automatic downgrade, reconnect or replay. The device only upgrades the capability marker, preserving the original identity and credentials; this time only the new code ran in our own fixture process, and the existing production bootstrap was not modified. JVM interop regression passed the official Kotlin codec and simulated Windows LF expansion on the Host side; additionally covered the 1 MiB limit and fragmentation/control bytes.

**Final measurement**: run-08 and run-09 each **11 PASS / 0 FAIL / 0 UNKNOWN**; both rounds `sceneUnchanged=true`, `cleanupVerified=true`. Own root fixture exited, package uninstalled, 18088/18761 released, own mappings removed; original online session/process generation, business/root daemon PIDs, module/configuration SHA and original mappings identical before and after. Raw reports are at local aggregate directory `.tmp/adh-p5-final-run-08/report.json` and the same path for run-09, both outside the git repo. All failure records are retained.

Host typecheck and **560/560** (0 skip), Android JVM **73/73** (core26, daemon18, Manager29, 0 skip); default/isolated Agent builds, normal/opt-in Device APK, v132, 94 MCP registrations and generated documentation check completed. **P5 sandbox phase is closed within the agreed scope**. Still unverified: official Zygisk pre/post-specialize full chain, full device reboot/production upgrade, other ROMs/real business Apps, and all algorithm/module/boolean combinations; Java/inline early steps remain unsupported. The self-load before-agent-start passing does not replace these verifications.
