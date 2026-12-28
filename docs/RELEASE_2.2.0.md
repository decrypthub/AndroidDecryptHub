# ADH v2.2.0 local LAN candidate bundle

**Local candidate, not publicly released / not verified on a physical device in this round.** It is not a GitHub Release, a completed online update, or acceptance on a user's current installation. The formal public version remains v2.1.1; the local `update.json` only reserves candidate version information, does not mean resources already exist at a remote URL, and must not be used for online updates.

## Scope and identity

- Based on the existing LAN implementation in main at `f64b4c3f8a4222f613114f5bef1a4f1d4355ba44`; the isolated branch only adjusts version and packaging notes, without re-implementing direct connection or modifying adh-cli.
- Phone module / Manager / Device Daemon / Agent / Host are all **2.2.0**, phone versionCode **37**; Manager and Device Daemon are updated as a pair, Binder **24**. The network uses `adh.device/1`, TLS `lan-open`; the APP still uses the current authenticated local Runtime UDS and does not retain the legacy pairing protocol of public v2.1.1.
- The phone support scope follows the existing arm64-v8a, root + Zygisk environment; minSdk 26 is a build boundary, not a promise for every ROM. Historical wireless sandbox evidence covers only PGP110/API35 and is not treated as installation verification for this round.
- The desktop package is Windows x64 with built-in Node 24, prebuilt Panel, production dependencies, an optional USB ADB adapter, and a standalone **0.2.1 source-built CLI**. The CLI source and hash are in the package manifest; no claim is made that 0.2.1 is published on PyPI. Compatibility evidence for run/tasks on the already-published 0.2.0 follows the earlier user-journey report.

## Local delivery inventory

External delivery directory for this round: `<local-delivery>/2026-11-30-adh-lan-candidate-f64b4c3/`.

| File | Purpose |
|---|---|
| `packages/adh-bundle-v2.2.0.zip` | Local installation via the phone root manager; includes Zygisk, Agent, pinned collector, Device Daemon, and matching Manager |
| `packages/manager-v2.2.0.apk` | Original-byte Manager extracted from the same bundle; install under the original signature only if automatic installation fails |
| `packages/adh-host-v2.2.0-windows-x64.zip` | Complete portable distribution package of the desktop Host and CLI |
| `PACKAGE-MANIFEST.json` / `PACKAGE-LIST.txt` | Absolute path, byte count, SHA256, source commit, version/protocol, and origin of each package |
| `VERIFICATION.txt` / `commands/` | Raw commands, stdout/stderr, exit codes, package content and signature checks, and unexecuted items |
| `MODIFIED_FILE.zip` / `DIFF_FILE.patch` / `ROLLBACK.sh` | Version/packaging/documentation differences for this round and isolated-source rollback; not an automatic phone rollback tool |

## Installation and usage order (not executed in this round)

1. Privately keep backups of the original module, Manager, Host package, and original data; the candidate directory contains no user data or credentials. Do not clear or migrate old identities, scope, pauses, or unknown. Stop the old Host first; two Hosts must not share a database.
2. Install the bundle from a local file in a supported KernelSU/SukiSU/Magisk manager, retaining the existing Manager signature; reboot according to the original module procedure. If automatic Manager installation fails, install the matching Manager extracted from this package. All phone components are upgraded as a pair; do not mix an old Daemon with a new Manager. This step does not require USB first-time pairing; obtain the local package through the user's existing trusted file-transfer method.
3. Fully extract the Host on the desktop; during upgrades explicitly set the original `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`. For pure LAN, you can first set `ADH_LAN_ONLY=1` and then run `start.cmd`; do not restart or replace other shared Hosts.
4. On the phone, open ADH Manager → Connection → enable "LAN debugging", confirm the trusted-network risk, and read the actual IP + port. Any client that can reach the port can debug; TLS does not independently authenticate the peer on first contact, so do not expose it to the public internet. Turning the switch off closes existing LAN streams.
5. Run the following commands in the desktop `cli.cmd` terminal; use on-site returned values for `PHONE_IP`, `OPERATION_ID`, etc., not preset identities.

```bash
adh connect 127.0.0.1:8088
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

The code block above is for Git Bash; the bundled `cli.cmd` uses the Windows Command Prompt, so the connection command uses the following quoting (the Host package README also provides this form):

```cmd
adh run devices --arguments "{\"action\":\"connect\",\"transport\":\"lan\",\"address\":\"PHONE_IP\",\"port\":8762}" --json
```

`adh connect` points at the **desktop Host HTTP**, not the phone's 8762. Query the same operation until `state=succeeded` with a LAN `connectionId` to consider the connection complete; queued, help, health, or an empty list does not mean full debugging success. After selecting an injected and running authorized target in the same connection, existing operations such as `process_list` and `maps_query` can be used. unknown only tracks the original operation and is not automatically resent.

## Original-package fallback and verification boundary

Candidate build source commit: `0ff13f25740af091890b20897c261cfd8821860a` (local isolated branch only, not pushed); subsequent documentation verification closeout does not change the source identity inside the package. The phone ZIP, Manager, and Windows Host ZIP completed CRC / SHA256 and actual content checks, and the Host's 244 manifest files matched one by one; Manager keeps the legacy signer, and the Manager signer pin in the Daemon DEX and the pinned collector SHA were verified against actual bytes. The Windows Host keeps the ZIP distribution boundary without an Authenticode signature.

Offline testing also covered the in-package Node + CLI executables, the README's Windows cmd command, production Host routes, and production Kotlin fixtures: a brand-new LAN-only Host has no USB/registration files, and after run the original task was queried to succeeded with transport=lan, TLS1.3, and device.info matching the same fixture identity. This check does not pass off health or an empty list as debugging success; it did not connect to a real Android device or verify target maps. Commands and exit codes are in `PACKAGED-CLI-PROOF.json` and the raw `commands/`. The first-round JVM 142 items included 2 SKIPs, and the ABI retest after building native libraries was 2/2; a symlink fixture SKIP does not count as a pass.

Original phone package: `injector/zygisk/dist/adh-bundle-v2.1.1.zip`. Original desktop package: `<local-artifacts>/release-2.1.0-desktop-20261129/publish/adh-host-v2.1.1-windows-x64.zip`. The actual bytes, SHA256, and extracted Manager location of the rollback assets were rechecked in this round's manifest; the old package restores the old pairing protocol, **does not meet the new LAN first-connection requirement**, and cannot be mixed with Binder24. Downgrading may require the root manager/Android's existing procedures; overwriting downgrade with a normal APK is not guaranteed to succeed, and signature or version protection must not be bypassed by uninstalling and clearing data.

This round covered only automated/offline protocol, build, signing, and content verification; it did not connect to a phone, install/start/stop/restart any device, read user data, update the public feed/latest, create public tags, upload Release/PyPI, or merge/push to main. Real LAN → non-empty maps_query verification on a running authorized target for the new candidate is left for separate authorization.
