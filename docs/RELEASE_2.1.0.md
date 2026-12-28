# ADH v2.1.0

## Bundled deliverables
- Phone module: `adh-bundle-v2.1.0.zip`, arm64-v8a, module, Manager, and Device Daemon versionCode 35.
- Desktop: `adh-host-v2.1.0-windows-x64.zip`, contains Node 24, ADB, the built panel, and standalone version 0.2.1 of the `adh` CLI. All ZIPs ship with a SHA-256; the Windows package has no Authenticode signature.

## Changes in this round
- Capture snapshots can be read through a dedicated observation interface without holding control; the panel separately shows capture live state and freshness, control ownership, and the last operation result.
- Observation does not request or renew a control lease, does not perform discovery, does not create capture workers, and does not expand event or bulk permissions. When only cached data exists, it is marked as historical and does not pass as real-time data.
- An APP control lock affects only the corresponding APP on the same authenticated device; a device-level lock still covers that device, and a Host-level manual pause remains global.
- Pre-write validation, full process generation, control epoch, version checks, and late-write fencing are retained. unknown is not replayed automatically, and it does not become success or not-executed just because the current state matches or no record is found.

## Upgrade
Privately back up the original Host data and the phone's `/data/adb/adh/` first. Stop the old Host and point the matching desktop package's `ADH_DATA_DIR` and `ADH_CAPTURES_DIR` at the original directories; two Hosts must not share a database. Update ADH on the KernelSU/SukiSU or Magisk module page, then reboot the phone. Manager keeps the original signature; no uninstall or data wipe is needed.

Run `start.cmd` on the desktop, then run `adh connect 127.0.0.1:8088` in a desktop terminal to explicitly connect the device and select a target. The phone home screen still shows the CLI connection command and does not restore LAN web-address scanning. KernelSU updates only the phone module; the desktop package must be updated separately. AI clients connect through `adh mcp` stdio and do not configure HTTP `/mcp` directly.

## Verification scope
The capture observation and handover in this round were tested on a dedicated PGP110/API35, an in-house Sandbox, and two independent authorization identities; cross-isolation between two physical devices is covered only by deterministic fixtures, and no claim is made that all ROMs or KernelSU variants were tested. Snapshots do not prove the execution result of old operations and are not guaranteed to be real-time while offline. Specific release installation, reboot, and artifact check results are provided with the Release verification record.
