# ADH v3.0.0 — Agent-First runtime forensics and reverse-engineering platform

> Release date: 2026-12-16 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.0.0** (`versionCode 38`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.3.0**

## Core positioning upgrade

**ADH v3.0.0 fully establishes its Agent-First positioning**: removes the browser workbench (`panel/` and panel implicit write shortcuts) and delivers all runtime forensics, Hook, capture, memory/DEX/ELF reverse-engineering analysis, and hardware tracing capabilities (95 MCP tools + machine API) directly to AI Agents, driven through the `adh` CLI (stdio MCP gateway).

## Main changes in this release

1. **Remove the browser workbench (Breaking)**:
   - Deleted the `panel/` frontend, static pages, and the `panel_intent` implicit write shortcut; `/`, `/index.html`, and `/{package}` return JSON 404.
   - Retained `/mcp`, `/{package}/mcp`, `/api/*`, the `/ws` machine event stream, and all capture, unpacking, indexing, disassembly, and evidence-verification backends.
2. **Waves 1–4 cross-layer security and stability hardening**:
   - **Agent**: hardened local control fencing and explicit recovery, safe memory reads, GOT unique-slot reservation and publication ledger, Java install mutex and JCA lifecycle capture chain, separation of independent safety receipts from full results.
   - **Device Daemon / Manager**: separated 1 MiB real-time full receipts from 32 KiB persistent digests (retaining target generation and CAS metadata), bounded command output and session worker pool, certificate import input validation, precise state feedback.
   - **Host Daemon**: preserved the original text of direct/nested Agent business errors without relaxing target/unknown fences; improved event streaming and history management.
3. **Update-push loop fixes and completion**:
   - **Phone module `action.sh` upgrade fallback fix**: compares the installed `com.adh.manager` `versionCode` with the module `module.prop`; when automatic installation fails or a non-bootmode flash occurs, tapping the module Action verifies `manager.apk.sha256` and performs an overwrite upgrade (no longer skipped because an old version is installed).
   - **Phone Manager update check optimization**: home-screen update checks add a 5-minute in-memory cache (manual refresh bypasses the cache); tapping "update available" prioritizes opening the human-readable GitHub Release page.
   - **Host and CLI non-blocking update prompts**: after startup the Host asynchronously checks `update.json` (`ADH_NO_UPDATE_CHECK=1` disables it; automatically disabled in CI/tests) and reports the upgrade link in startup logs and `/health` when a new version exists; the matching `adh` CLI `0.3.0` prompts for available updates in `adh connect` and `adh mcp` (output only to `stderr`, never polluting `stdout` JSON-RPC).
4. **Matching `adh` CLI 0.3.0**:
   - Supports reverse-proxy path-prefix probing (for example `/adh/mcp` probes `/adh/health`; on failure it does not silently fall back to root `/health`).
   - The stdio gateway supports up to 8 concurrent ordinary requests plus a separate 2-way `notifications/cancelled` cancellation channel, preventing long tools from blocking cancellation notifications.

## Upgrade notes

- **Phone (root manager OTA or local flash)**: install `adh-bundle-v3.0.0.zip` in KernelSU / SukiSU / Magisk and reboot. `/data/adb/adh/scope.json` is preserved. Manager keeps the existing signing certificate to support in-place upgrades.
- **Desktop (must be updated in sync)**: the root manager updates only the phone side and **does not update the desktop Host or CLI**. Download the matching `adh-host-v3.0.0-windows-x64.zip` from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v3.0.0) (keep the original `ADH_DATA_DIR` / `ADH_CAPTURES_DIR` when upgrading), and run `pip install -U android-decrypt-hub` to upgrade the CLI to `0.3.0`.
- **Security boundary**: once phone LAN debugging is enabled, any client that can reach the port can debug; use it only on trusted networks. Turning the switch off immediately disconnects all LAN streams.
