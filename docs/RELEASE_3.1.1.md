# ADH v3.1.1 — Complete module uninstall cleanup flow

> Release date: 2026-12-16 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.1.1** (`versionCode 40`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.4.0**

## Fixes in this release

- **Complete the module `uninstall.sh` full uninstall loop**:
  - When the ADH module is uninstalled in KernelSU / SukiSU / Magisk and the phone reboots, `uninstall.sh` runs automatically:
    1. Precisely stop any leftover `adh-device-daemon` by PID + `/proc/<pid>/cmdline`;
    2. Thoroughly clean `/data/adb/adh/` (including `scope.json`, `cacerts/`, runtime logs, PID, supervisor lock, and device ledger) and `/data/local/tmp/adh-ca-apex`, `/data/local/tmp/adh-ca-system`;
    3. After system boot completes (`sys.boot_completed=1`) and the module is confirmed not reinstalled, automatically uninstall the ADH Manager App on the home screen via `pm uninstall --user 0 com.adh.manager` (reinstall protection: skip if the module directory has reappeared, never accidentally deleting a newer Manager).
  - `customize.sh` and `tools/build_zygisk.sh` now include `uninstall.sh` in the required payload and permission check (`0755`), and `tools/test_module_scripts.mjs` was added to the CI gate.

## Upgrade notes

- **Phone**: update online or flash `adh-bundle-v3.1.1.zip` in KernelSU / SukiSU / Magisk and reboot.
- **Desktop**: download the matching `adh-host-v3.1.1-{windows-x64,darwin-arm64,linux-x64}.zip` (or update the source to `v3.1.1`); the CLI remains `android-decrypt-hub 0.4.0`.
