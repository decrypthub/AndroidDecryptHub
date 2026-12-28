# ADH v3.1.2 — Install / update / uninstall pipeline hardening and physical-device closed-loop verification

> Release date: 2026-12-16 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.1.2** (`versionCode 41`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.4.0**

## Fixes and hardening in this release

### 1. Install pipeline (`customize.sh` / `service.sh` / `action.sh`)
- **Architecture check**: the `customize.sh` install entry adds an `arm64-v8a` check to block silent wrong installation on unsupported architectures.
- **Streaming-install fallback and real errors**: when `pm install --user 0 -r "$apk"` fails, `customize.sh` and `action.sh` automatically fall back to streaming installation `pm install --user 0 -r -S "$apk_size" < "$apk"`, and output the actual failure reason instead of swallowing the error.
- **First-boot self-healing**: after a Recovery / non-`BOOTMODE` flash or a flash-time `pm install` failure, a one-shot marker `.manager_install_pending` is written; `service.sh` automatically verifies SHA-256 after the first boot reaches `sys.boot_completed=1`, installs Manager, and clears the marker.
- **Fewer disk writes**: `service.sh`'s `module.prop` status refresh is deduplicated so it writes only on state change, avoiding 300 repeated disk writes on every boot.

### 2. Update pipeline (Manager `UpdateJson` / `HomeScreen`)
- Fixed the defect where one manual refresh tap in `HomeScreen` permanently bypassed the 5-minute update cache.
- Added `runCatching` protection around update-link navigation to prevent `ActivityNotFoundException` crashes on stripped test devices with no browser.
- `UpdateJson.fetch` now adds `User-Agent`, HTTP `200` status validation, and `finally { conn.disconnect() }`.

### 3. Uninstall pipeline (`uninstall.sh`)
- During uninstall, **first** verify and stop the possibly still-running `service.sh` watchdog, then stop `adh-device-daemon`, and then thoroughly clean `/data/adb/adh/` and `/data/local/tmp/adh-ca-{apex,system}`, preventing the watchdog from reviving processes and recreating directories during a simultaneous uninstall.
- Explicitly use `/system/bin/getprop` (with compatible fallback to `getprop`), raise the boot wait limit to 180 seconds; background cleanup uses a double subshell detach + `trap '' HUP` + closed standard streams to avoid blocking `post-fs-data`.
- Uninstalling the home-screen **ADH Manager** prefers `pm uninstall com.adh.manager` (covering multi-user / dual-app), falling back to `pm uninstall --user 0 com.adh.manager` on failure, and keeps reinstall protection.

## Physical-device closed-loop verification (PGP110 / Android 15 / SukiSU Ultra)

- **In-place overwrite update (`v3.1.0/39 → v3.1.2/41`)**: Manager automatically synced its version; after reboot, `scope.json` and the custom CA certificate were fully preserved, and Zygisk and `adh-device-daemon` ran normally.
- **Full uninstall**: after uninstalling the module and rebooting, `/data/adb/modules/adh`, `/data/adb/adh`, `/data/local/tmp/adh-ca-*`, `com.adh.manager`, and background processes were all gone with no residue.
- **Fresh manual install**: manually flashed `adh-bundle-v3.1.2.zip` and rebooted; Manager installed automatically, `scope.json` initialized fresh, `action.sh` started normally, and the desktop Host `3.1.2` + MCP `quick_triage` and `devices connect` live connection passed.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.1.2.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.1.2-{windows-x64,darwin-arm64,linux-x64}.zip` (or update the source to `v3.1.2`); the CLI remains `android-decrypt-hub 0.4.0`.
