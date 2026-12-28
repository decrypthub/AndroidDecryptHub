# P5 Official Zygisk Extended Acceptance (2026-11-17)

Final **15 PASS / 0 FAIL**, `cleanupVerified=true`, `originalHostAndFilesUnchanged=true`.
Used independent `feat/adh-completion-20261117`, Agent source baseline 0ad72ef, including the GOT uninstall ownership fix.
Test fixtures and scripts are this commit. Device is still the authorized rebootable aa165071, PGP110 / API35 / arm64-v8a / KernelSU / Zygisk Next1.5.2, SELinux enforcing.

Deployment/upgrade of the official default namespace has not yet been performed; this temporary module uses the same Zygisk main.cpp, real framework callbacks, companion, Root broker, cache verification and Agent consumption path, with independent state directory/broker/Host port and scope only the test package.
Each round reboots once for loading and once for unloading; the six files in the default production directory have identical SHA and the original reverse mapping is identical before and after.
At the start and end of this round the original 8088 Host was not listening; the original service was not started or restarted to satisfy fixture preconditions.

## Eight Measured Items of the Official Capture Chain

Each new process enables only one capture family, with all seven family representative probes still running; finally all are disabled.
The cache is delivered via the real companion, and the Agent executes capture_start in post-specialize, before start;
probes are initiated inside Application.onCreate, neither loading the Agent from the App nor calling early export, with no pre-enable warmup.
This ROM's libjavacrypto/libssl/libjavacore are already preloaded by Zygote; this does not claim the ability to hook early when a module is not loaded.

| Enabled family | Representative input and actual event | Marker hits for this family |
| --- | --- | --- |
| digest | SHA-256 / EVP_DigestUpdate | 1 |
| hmac | HmacSHA256 / HMAC_Update or EVP_DigestSignUpdate | 1 |
| symmetric | AES-CBC / EVP_CipherUpdate | 1 |
| asymmetric | SHA256withECDSA / signing plaintext or computed digest of ECDSA_sign_digest | 1 |
| tls | Test package → private Root loopback TLS / unique marker in SSL_write | 1 |
| aead | AES-GCM / AEAD plaintext | 2 |
| system | android.system.Os.access / unique access path | 1 |
| All disabled | All seven probes still succeed | 0, and the whole-session capture count is also 0 |

Each item also verifies: the enabled family's actual install count > 0, and other families are not armed; the shared DigestSign symbol is only armed when HMAC/signature needs it; other families' unique marker hits are 0. Hits must belong to this session, fall within the nanoTime window of this Application probe's start and end, and match the actual executing TID. TLS runs in its own worker thread created and awaited by the Application, with its TID recorded separately; other explicit probes are on the main thread. All session windows are read completely, with dropped/jdropped/backlog all 0 and complete=true. The "0" here refers to the designated probe markers of disabled families; it does not claim an enabled family will not capture other initialization traffic.
When all are disabled, install confirmed=0 and the receipt is partial-or-failed; zero install is not packaged as applied.

## Remaining Seven Measured Items

- Original official chain six items rerun: delivery/application/first GOT call window hit; real TTL expiry; explicit cache revocation; uninstall/reinstall producing an actual UID change; only the temporary module's Agent file bytes/SHA changing; Root broker unavailable. All rejections go through the real companion, with new process earlyPlan=null and native Hook count 0; there is a successful positive case before the binding negative cases.
- Added real Wi-Fi LAN authorization revocation: after USB pairing, staging via an actual TLS connection, the cache sourceGrant matches that grant, first proving the official Zygisk hit; after revoking the grant via USB, the existing process's same GOT slotOwned is still true, with no automatic uninstall or reinstall; then cold-starting the test package, the real companion rejects the old cache, earlyPlan=null, no Hook.

LAN revocation verifies future cache delivery and does not promise that revocation rolls back an already running process.
The GOT positive case also verifies the latest Agent's slotOwned=true and current slot=replacement; one cannot rely only on historical hits.
The GOT uninstall conflict RPC was still not triggered in this round; the underlying recovery function's 8/8 measurement is retained in [NATIVE_GOT_CLOSEOUT.md](NATIVE_GOT_CLOSEOUT.md).

## Failure History, Cleanup and Regression

In the first round expanded-01, the first three items passed, and the capture item failed because the test Application performed a network request on the main thread, triggering NetworkOnMainThreadException; reading its own crash record confirmed this, and it was not attributed to an Agent capture problem. It was fixed to use the test App's own thread, without modifying system or business App thread policy. The first round's cleanupVerified=false also came from the fixture misjudging a Host terminated by signal with exitCode=null as not exited; it was fixed to check both exitCode/signalCode. The module/test package was uninstalled, port release and original-file identity were independently verified, and the first round results were not retroactively altered.

Cleanup was changed so each step separately records failure and continues with other independent steps, preventing failure to uninstall the package from skipping own module cleanup; nonce ownership, the original Host having no online session and original process identity checks still constrain module deletion/reboot, rather than going green by ignoring exceptions. The original Host may not exist; if it exists it must be queryable, have no online session, and identity is rechecked before reboot.

The final expanded-02 report and per-family window evidence are retained in the aggregate workspace private `.tmp/adh-p5-zygisk-expanded-02/`; the failure report is retained in expanded-01, and APKs/so/captures are not committed.
Regression: default and isolated Agent builds, opt-in APK build, Host typecheck, Host 561/561 (0 skip, explicit CLI source path), entry rejection gate passed. The earlier Android JVM 73/73 remains a measurement of the same production Kotlin code; this round did not rerun the JVM suite.

Still unverified: default module/Manager/production RootDaemon deployment and upgrade, other ROMs/Root/architectures, real business Apps, all algorithm/module combinations, hot upgrades, guarantees before init_array. Java/inline early remains explicitly unsupported. The specific cause of the earlier libandroid_runtime/getpid being overwritten later was also not located by this round.
