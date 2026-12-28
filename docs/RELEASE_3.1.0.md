# ADH v3.1.0 — Rapid AI Agent onboarding, cross-platform delivery, and automated release loop

> Release date: 2026-12-16 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.1.0** (`versionCode 39`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.4.0**

## Core enhancements in this release

1. **AI Agent hands-on blind-operation experience upgrade (96 MCP tools)**:
   - Added the read-only one-shot entry tool **`quick_triage`**: one call returns Host status, connected devices, live Runtime sessions, retained capture category counts, recent DEX/SO artifacts, and ready-to-execute next-step tool call templates (zero side effects, no write lock needed).
   - Upgraded the MCP `initialize.instructions` first-connection guidance to clarify the `quick_triage` entry point, the `adb`/`lan` transport names for `devices`, and the `_operation` write-operation version rules.
   - Added self-healing hints for high-frequency errors (`errorHint`): for `CONTROL_REQUIRED`, `STALE_CONTROL`, `UNSUPPORTED_TRANSPORT`, `NO_SESSION`, `DEVICE_OFFLINE`, `AGENT_TIMEOUT`, `CAPTURE_LOSS`, and `UNKNOWN_EXECUTION`, automatically attach a one-step actionable recovery hint `hint`.
2. **First-run experience compressed to one-click start (matching `adh-cli 0.4.0`)**:
   - Added **`adh host start|stop|status|logs`**: automatically discovers the local portable package or source directory, launches and manages Host ADH Daemon in the background with one command, and automatically reuses an existing running instance without disrupting it.
   - Added **`adh doctor`**: one-shot health check of the CLI / local Host / update status / live online targets; supports `--mcp-config` to directly output standard MCP configuration JSON that can be pasted into Cursor / Claude Desktop / Codex.
   - Added **`adh mcp --auto-start`** (opt-in): when the AI client starts MCP and the local Host is not online, automatically launch it in the background and then bridge stdio (logs go only to `stderr`, never polluting `stdout` JSON-RPC).
3. **Cross-platform Host packaging, formal signing configuration, and CI release pipeline**:
   - `tools/build_host_release.mjs` fully supports portable packages for **Windows x64, macOS (Apple Silicon / x64), and Linux (x64 / arm64)** (POSIX automatically generates `start.sh` / `cli.sh`).
   - `device/manager` and `device/daemon` support managed formal release signing certificates via environment variables/Gradle properties (`ADH_KEYSTORE_FILE` / `ADH_KEYSTORE_PASSWORD` / `ADH_KEY_ALIAS` / `ADH_KEY_PASSWORD`); when unset, they remain compatible with the existing local signing identity, ensuring uninterrupted in-place OTA upgrades for existing users.
   - Added `.github/workflows/release.yml`: tags trigger gate tests automatically and build/upload Host portable packages for the three platforms.

## Upgrade notes

- **Phone**: update online or flash `adh-bundle-v3.1.0.zip` in KernelSU / SukiSU / Magisk and reboot; `/data/adb/adh/scope.json` is preserved unchanged.
- **Desktop**: download the `adh-host-v3.1.0-<platform>.zip` for the corresponding system (Windows / macOS / Linux) (keep the original `ADH_DATA_DIR` when upgrading), and run `pip install -U android-decrypt-hub` to upgrade the CLI to `0.4.0`. Then complete setup directly with `adh host start` + `adh doctor`.
