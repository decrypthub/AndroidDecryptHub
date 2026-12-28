# ADH Development Handoff | Desktop Management Panel and PGP110

**Handoff time: 2026-11-23 16:40 (Shanghai). Delivery judgment: incomplete, not released as a formal version.** The most important current gap is not the APP list, but modifying the current APP's configuration from the same panel, having the phone confirm it, and then proving that different APPs do not affect each other. Do not ask the user to test on your behalf, and do not stitch independent previews together into a delivered product.

## 1. Where to Take Over

- Umbrella directory: `<umbrella-workspace>`, which is not itself a Git repository. First run `status.cmd` in the root directory.
- This work exists only in `<isolated-worktree>/adh-idh-desktop-alignment-20261122`. Branch `codex/adh-idh-desktop-alignment-20261122`, HEAD at handoff `6263d2086abf11053fec67c1c1c3632cf681ae2f`. **HEAD does not contain all working-tree changes**: before this handoff file was written there were 24 Git status entries (including untracked directories). Do not check out only this commit and consider yourself to have taken over the new version, and do not reset, stash, clean, or overwrite the main repo.
- Reading order: main repo `AndroidDecryptHub/BASELINE.md` (historical baseline) → worktree `AGENTS.md` → [panel product conventions](archive/PANEL_PRODUCT.md) → [development progress](PROGRESS.md). Device, version, and session snapshots in old documents do not represent the present.
- Source entry points (relative to the above worktree): `daemon/public/index.html` handles device, APP, settings, and file views; `daemon/src/http/routes_system.ts` provides the APP list; `daemon/src/local_usb_status.ts` distinguishes USB states and reads the current Android user's installed packages; `daemon/src/http/routes_devices.ts` and `daemon/src/owned_app_files.ts` handle authorized directories for the local Demo; `daemon/src/demo_api_observer.ts` provides configuration for the own Demo's fixed API collection points. Do not modify IDH, desktop DecryptHub, or the community site by mistake.

## 2. The Product the User Wants, Not a One-Off Demo

The desktop CLI provides the gateway and web page; one gateway can switch between multiple phones. The phone-side management service, the collection component inside an APP process, and the phone management UI are not the same layer. **USB/LAN connectivity, selecting an APP, configuration saved, configuration in effect, and logs received are five different things.**

1. First select a device, marked USB / LAN. List the APPs installed on the current device without requiring the APP to be running or to have logs. Switching APP only changes the viewing target; it does not automatically enable injection and does not start or restart processes.
2. The user wants the list to allow setting "allow injection" per APP; after entering an APP, then set scope, features, and specific Hooks. Configuration is isolated at least per device and per APP; switching process or session must not carry over old data. "Saved" is shown only when the phone confirms the save, and "in effect" only when the running process reports it.
3. Settings follow IDH and the iOS prototype the user provided: keep the color scheme, sections on the left, categories grouped on the right; group headers show "selected/total" of options, not record counts. Algorithms can be checked individually, expanding to show classes and methods, distinguishing presets from actually received reports. Settings do not contain a stream/log, do not yet show tasks or AI actions, and do not remove the user's existing MCP entry.
4. The system page is an event timeline, and file reads/writes are a system filter; the left column lists only events, with search and filters on the right side of the tab row. The file page is a browser: directories on the left, content on the right; when writable, the save location is explicit. Do not repeatedly pile on device name, package name, large headings, or log jump links. A read failure is not an empty directory. Algorithm input/output needs Base64 (from actual bytes); this is a requirement, not a result verified by this handoff.
5. dump is a separate page. What the user wants is to initiate an operation after selecting a session and see **this run's** artifacts; a list of old artifacts does not mean the feature is complete. The web panel, phone side, and MCP are different entries; do not assume every entry has the same permissions.

## 3. What Actually Ran

| Item | Evidence and conclusion | Does not mean |
|---|---|---|
| Device connection | Rechecked this time: PGP110 over USB, ADB serial `aa165071`. The new page reports USB connected while the original Demo capture is still waiting. The old service mixed session state with USB state. | Does not mean the Agent is connected. Physical LAN switching was not verified. |
| App list | Same physical device, same request: 1 package before the change → 455 after → 1 after rolling back in an independent copy. After the change it matches the phone current user's package manager list item by item (including system packages), and the web page shows 455 items; 15 related tests passed. | 455 is the count at that time, not a fixed acceptance value; a package list does not mean every item has an app name and icon, let alone that capture is authorized. |
| Switching APP | The browser switches from the original Demo to filelab; the original Demo's directory is no longer visible; refresh keeps the selection, and switching back makes the original directory readable again. | This is **view and file isolation**, not a physical-device comparison of algorithm toggles between two APPs. |
| Files | With no capture session, the web page still reads the original Demo's real `files` directory and text. Same input: 409 before the fix → 200 after → 409 on independent rollback. Also verified limited text write-back for the own sandbox and filelab's own external directory on the dedicated file entry. | File reading on 18134 is still read-only; private directories of arbitrary installed APPs were not verified, and this is not generic file write-back. |
| Fixed API settings | Own `com.adh.sandbox.apilab`: both collection points off, only MessageDigest.digest on, only CRC32.update on; phone records change with the toggles. After taking over on 2026-11-23, the same 18134 panel can also read back, modify, and keep changes across refreshes, and no longer shows these toggles when switching to `com.adh.sandbox` / `filelab`. | Still collection points declared by the Demo. Not generic injection, nor a comparison of injection or algorithm configuration between two APPs. `filelab` and the original Demo have no writable collection point on this entry. |
| Versions | Read from PGP110 this time: `com.adh.manager` versionName **0.8.0**. | Agent, module, and CLI versions cannot be inferred from this; "the whole device upgraded to 1.0.0" has no verification evidence. |

### Live Entries (Historical Development Processes, Not Formal Install or Delivery Entries)

| Port | Purpose |
|---|---|
| 8088 | Existing shared service. At handoff the old interface's app list was empty and did not report an independent USB state. Do not restart it for verification. |
| 18134 | New USB panel, path `/com.adh.sandbox`. Device list, APP switching, and original Demo file reading have been actually tested. Does not accept the Agent and does not write injection scope. When `com.adh.sandbox.apilab` is selected, the two collection points declared by that Demo can be modified, and state is taken only from the phone receipt. |
| 18131 / 18132 | Respectively the original Demo's standalone file entry and filelab's dedicated external directory entry. They are not one unified service. |
| 18133 | Fixed API configuration experiment entry for the own apilab. Not a control interface for arbitrary APPs. |

The ports are all on the host loopback address and may become unavailable when a process exits. On takeover, read health status and the device list first; do not assert versions or features just because a port is reachable. Do not arbitrarily restart existing services, change USB forwarding, force-stop existing APPs, or run full device scripts just to restore a preview. At handoff time no device, forwarding, or phone configuration was changed. Later, to make 18134 load the save path for declared collection points, only that preview process was replaced; 8088, USB forwarding, and other entries were untouched. The old preview data directory remains in place, and the new process uses a separate empty directory.

## 4. Incomplete Items and Next Verification

**Entry capability has been checked.** 18134 is still not a paired device entry that can manage injection for arbitrary APPs. It only sends option IDs and the previous version for two declared collection points when the own `apiLab` is selected, and takes the phone receipt as authoritative. Browser localStorage cannot indicate that something is saved. The master injection switch still cannot be written from here.

- Not delivered: the complete configuration loop in the desktop panel for per-APP master injection switches, scope, and specific Hooks. The user's original requirements must be preserved; do not re-record them as "only wants to filter logs". Diagnostic capabilities declared by own APPs can continue to be verified; that is not the same deliverable as generic injection / arbitrary function control for arbitrary APPs. The latter is still not implemented.
- Not verified: real-time capture of the original Demo on the new entry, physical-device comparison of two APPs' algorithm toggles in the same panel, actual LAN, generating a new dump from the current session, and the complete release package or upgrade. Do not extrapolate isolated experiment results to the formal release. Base64 and the MCP interface the user asked to keep must also be checked item by item on site.
- Second test package: the first designated one is `com.adh.sandbox`; `com.adh.sandbox.apilab` and `com.adh.sandbox.filelab` are both installed. apilab is the previously proposed second-package candidate; **the user has not yet confirmed using it for the formal two-APP comparison**. The earlier filelab switching test did not change that APP's injection or algorithm settings.
- Formal verification must use the same product entry: A changes settings → phone save receipt received → refresh and read back → run own Demo to verify actual behavior → switch to B and confirm B's original configuration is unchanged → change B and switch back to A → restore the pre-test configuration. Testing is limited to user-confirmed APPs; do not use other sessions to gather logs. Device disconnected, not selected, cannot read, and no data are stated separately; they must not all be written as "offline".
- Delivery method: after completing a feature, click through the full flow yourself first and record the device, APP, receipt, and real result; if it cannot be completed, state the boundary clearly. **Do not open yet another port and ask the user to verify after every small local experiment.**

## 5. Where the Evidence Is

The above conclusions are compiled in this file; raw machine logs, patches, and rollback copies are in a host temporary directory, may be cleaned by the system, and cannot be the only project memory. Do not commit raw phone files, complete app lists, capture content, or credentials to the repository.

Temporary evidence root: `<temp-dir>/adh-owned-file-browser`. Relative to that root:

- App list: `gateway-transport-status-20261123/app-inventory/`. Panel snapshot `after/daemon/public/index.html`; full changes `GATEWAY-STATUS.patch`; verification `VERIFICATION.txt`; rollback for independent copies only `ROLLBACK.sh`. The patch keeps its historical filename; do not apply it again directly to the shared worktree.
- USB vs. APP session distinction: `gateway-transport-status-20261123/VERIFICATION.txt`.
- File browsing without capture: `gateway-transport-status-20261123/app-files-without-session/VERIFICATION.txt`.
- External directory and fixed API: `external-pgp110-4a54177/VERIFICATION.txt`, `external-pgp110-4a54177/api-observation-preview/VERIFICATION.txt`.

One sentence for the next developer: **Take over from the existing isolated worktree, first get the "same device, same APP, phone-confirmed settings" chain working, and do not start by building another demo page.**
