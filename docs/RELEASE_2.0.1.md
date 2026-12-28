# ADH v2.0.1

## Bundled deliverables
- Phone: `adh-bundle-v2.0.1.zip`, arm64-v8a, module and Manager versionCode 34; includes the Agent, Zygisk companion, Device Daemon, non-debuggable Manager, and pinned collector.
- Desktop: `adh-host-v2.0.1-windows-x64.zip`, includes Node 24, ADB, the built panel, and standalone version 0.2.1 CLI; no need to install Node/npm/Python. Other systems use the source at the same tag.
- Each ZIP ships with a SHA-256. The desktop package has no Windows Authenticode signature, so the first run may show a system security prompt.

## Main changes in this round
- Current Device/Runtime architecture and redundancy cleanup; no restoration of legacy TCP/POP or protocol-compatibility branches.
- MessageDigest, HMAC, AES segmented input and streaming output correlation; GCM AAD, key/IV/mode, and integrity boundaries are explicit.
- Panel page-switch/read skeleton, slow requests, and retry on failure; unpacking, SO, and Maps master/detail views.
- The phone home screen now shows the CLI connection address and copy command `adh connect 127.0.0.1:8088`, to be run in a desktop terminal running the Host. Removed legacy web-address discovery and LAN scanning; no false claim that the Host is online.
- Update manifest uses a downloadable versioned ZIP and a readable Markdown description.

## Upgrade order and preserved data
1. Privately back up the original Host data/capture directories and the phone's `/data/adb/adh/`; do not upload this data.
2. Stop the old Host, extract the desktop package, and point `ADH_DATA_DIR` / `ADH_CAPTURES_DIR` at the original directories; two Hosts must not share the same database.
3. Update ADH on the KernelSU/SukiSU or Magisk module page, confirm the installation output and Manager version, then reboot the phone. Older modules without `updateJson` must be installed locally once.
4. Start the matching Host and run `adh connect 127.0.0.1:8088` on the desktop to explicitly connect and select a device. KernelSU does not update the desktop side.

Keep the original Manager signature; in-place installation is supported and there is no need to uninstall or clear Manager. The module installer preserves the existing injection scope and pairing identity. If the installer reports an APK installation failure, do not mistake a successful module installation for a fully successful upgrade.

## Verification boundary
arm64-v8a is supported; the physical release verification in this round used the existing SukiSU Ultra manager (KernelSU family) on a dedicated PGP110/API35 device and does not mean every KernelSU/Magisk version or ROM was tested. Historical unknown entries are not replayed automatically, and environment skips do not count as passes. The Windows package is x64; no claim is made that macOS/Linux are build-free.
