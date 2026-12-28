# ADH v2.1.1

This release supersedes v2.1.0, includes its control-free capture observation and device/APP control isolation, and fixes the Device operation ledger capacity issue found during release integration testing.

## Fixes
- Preserve all existing operation records and raise the ledger byte limit from 2 MiB to 8 MiB; the 1024-record limit, 32 KiB per-result limit, and unknown side-effect isolation remain unchanged, and old records are not trimmed automatically.
- Before writing, reserve 32 KiB for the final result plus 4 KiB of metadata. When capacity is insufficient, return `LEDGER_FULL` without dispatching business effects or advancing revision, preventing an unknown caused solely by a receipt exceeding the limit after execution succeeded.
- Genuine disk write, rename, or fsync failures are still handled by the existing protections. Existing unknown entries do not become successful because of the expansion and are not replayed automatically; their authoritative record and target state must be checked first, followed by an explicit disposition confirmation.

## Deliverables and upgrade
Phone: `adh-bundle-v2.1.1.zip`, arm64-v8a, versionCode 36. Desktop: `adh-host-v2.1.1-windows-x64.zip`, contains Node 24, ADB, the panel, and standalone version 0.2.1 CLI. ZIPs ship with a SHA-256; the Windows package has no Authenticode signature.

Keep the original Manager signature. Privately back up the original data first; after updating the phone module in KernelSU/SukiSU or Magisk, reboot, and replace the matching Host separately on the desktop, still pointing at the original `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`; two Hosts must not share a database. The phone home screen shows `adh connect 127.0.0.1:8088` to run in a desktop terminal, and AI clients use `adh mcp` stdio.

The observation and control semantics, supported platforms, and two-physical-device verification boundary follow the [v2.1.0 notes](RELEASE_2.1.0.md). The expansion does not make the ledger unlimited; reaching the byte or record limit still requires explicit archiving.
