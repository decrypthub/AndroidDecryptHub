# adh

`adh` is the local connection and MCP gateway for AndroidDecryptHub. It stores the Host ADH Daemon address and bridges `POST /mcp` to stdio MCP for Cursor and Claude Desktop, and it exposes 9 shared PC-side VMP analysis/disassembly/Unicorn emulation/Oracle verification tools.

Python 3.10 or newer is required. VMP analysis and emulation tools come from the `decrypthub-vmp-core` package (with `capstone`, `unicorn`, and `pyelftools`).

```bash
pip install android-decrypt-hub
adh connect 127.0.0.1:8088
adh devices
```

Source: [AndroidDecryptHub/cli](https://github.com/decrypthub/AndroidDecryptHub/tree/main/cli) (consolidated from `decrypthub/adh-cli`). PyPI project: [android-decrypt-hub](https://pypi.org/project/android-decrypt-hub/). Product repository: [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub). Current version: **0.10.0**.

The Host HTTP/WS/MCP surface binds `0.0.0.0:8088` with no read authentication; writes go through the Host operation layer, and control changes or operator-owned work require the operator credential (`ADH_OPERATOR_TOKEN`). Phone LAN debugging is opt-in per phone: TLS encrypts traffic, but first contact is not independently authenticated, and any reachable client can debug the phone while the switch is on. Use both only on a trusted network, never expose either endpoint to the public internet, and do not point an MCP client at the HTTP `/mcp` endpoint directly — use `adh mcp`.

## P1 durable operations and control

This branch pairs with AndroidDecryptHub 3.7.0 (Agent-first architecture; browser workbench removed) and is published to PyPI as 0.10.0. It pulls the 9 shared PC-side VMP analysis/disassembly/Unicorn emulation/symbolic devirtualization/Oracle verification MCP tools from `decrypthub-vmp-core` (`vmp_analyze_binary`, `vmp_disasm`, `vmp_snapshot_for_emu`, `vmp_emu_run`, `vmp_emu_dispatch`, `vmp_emu_diff`, `vmp_analyze_trace`, `vmp_probe_crypto`, `vmp_verify_oracle`, with offline fallback) and `adh analyze-binary`/`adh analyze-trace`/`adh emu-run`, alongside `adh call --unwrap/-u`, `adh host restart-target --release`, `adh tasks get` automatic `taskId` fallback, `adh control recover --session <sid> [--disposition retain|cleanup]`, `adh host start|stop|status|logs`, `adh doctor`, and `adh mcp --auto-start`. When Host `/health` reports a newer release, `adh connect`, `adh doctor`, and `adh mcp` (via stderr, never stdout JSON-RPC) print the upgrade notice. P1 writes require expectedRevision/controlEpoch/hostEpoch in `_operation`; unversioned writes return CONTROL_REQUIRED. Ordinary reads and stdio passthrough remain compatible. See the product repository's [../docs/P1_OPERATIONS.md](../docs/P1_OPERATIONS.md) for the shared execution contract.

```bash
adh tasks create --title "Request analysis" --endpoint 127.0.0.1:8088 --json
adh run TOOL --arguments JSON --task-id TASK_ID --idempotency-key INTENT_ID --endpoint 127.0.0.1:8088 --json
adh tasks get OPERATION_ID --include-result --endpoint 127.0.0.1:8088 --json
adh tasks cancel OPERATION_ID --endpoint 127.0.0.1:8088
adh tasks cancel --task-id TASK_ID --endpoint 127.0.0.1:8088
adh tasks list --limit 50 --offset 0 --endpoint 127.0.0.1:8088
adh control snapshot --session SESSION --endpoint 127.0.0.1:8088
adh control recover --session SESSION --disposition retain --endpoint 127.0.0.1:8088
```

`run` observes once and submits asynchronously. Queued/running means accepted; query `tasks get` for the outcome. Use `adh call TOOL --arguments JSON --operation METADATA_JSON` to preserve previously observed versions. On a conflict, observe and re-plan; the CLI never silently replaces stale versions or retries. Keep the same idempotency key for the same intent.

An operator explicitly sets ADH_OPERATOR_TOKEN in their terminal and uses `adh control takeover|release --session SESSION --operator`. Supply all of `--revision N --epoch N --host-epoch N` to use an existing observation. Actions are snapshot/takeover/release/resolve/hold/recover (`recover` invokes `capture_controls(action="recover")` to restore an expired/residual Runtime controller lease without restarting the target). Use `resolve --acknowledge --operator` only after checking unknown effects; it does not stop or roll back the target.

CLI and stdio AI defaults ignore an inherited operator key; only explicit `--operator` sends it. Tasks support pause/resume/complete; cancelling one operation leaves its named task active. In-flight cancellation can still finish successfully: cancel_requested or succeeded with cancelRequested preserves that fact. Post-dispatch timeout/disconnect is unknown, with late evidence and no automatic replay. An HTTP timeout does not prove Host/target execution stopped; query the durable id/key before taking further action.

## Install

```bash
python -m pip install -U android-decrypt-hub
```

## Connect

Start the Host ADH Daemon first, then save its address. Both the Daemon and this CLI default to HTTP port `8088`; any saved or explicitly specified custom port remains supported:

```bash
adh connect 127.0.0.1:8088
adh devices
adh devices --json
```

`connect` probes `/health` before saving. Use `--force` to save an address that is offline. Saved addresses live in `~/.config/adh/connections.json` (`ADH_CONFIG_PATH` overrides the path).

For a reverse-proxy mount, `adh connect http://127.0.0.1:8088/adh/mcp` (or `/adh/`) probes `/adh/health` and saves `/adh/mcp`. A failed mounted probe never silently falls back to root `/health`. The `mcp` startup gate uses the same rule, and errors show the actual health URL.

```bash
adh disconnect 127.0.0.1:8088
adh disconnect --all
```

When more than one address is saved, pass `--endpoint` for a single command:

```bash
adh devices --endpoint http://127.0.0.1:8088
```

## MCP

```json
{
  "mcpServers": {
    "adh": {
      "command": "adh",
      "args": ["mcp"]
    }
  }
}
```

With multiple saved addresses, specify the Daemon for this invocation:

```bash
adh mcp --endpoint http://127.0.0.1:8088
```

`adh mcp` probes `/health` again at startup and exits if the target is offline. Logs go to stderr. stdout is reserved for line-delimited JSON-RPC.

Stdio reading runs separately from HTTP: up to 8 ordinary requests can run concurrently, while `notifications/cancelled` uses 2 dedicated workers so a slow tool does not block cancellation forwarding. Messages over either concurrency limit are not forwarded; requests get a correlated error, while notifications only log to stderr. A single lock serializes all stdout responses, which may arrive in completion order. EOF drains accepted work.

Truncated HTTP bodies, protocol failures and JSON decode failures become transport errors with the original JSON-RPC request `id`. Cancellation only forwards the notification, never confirms that the target stopped; execution may continue after timeout/disconnect, and writes are never automatically replayed.

## Call one tool

```bash
adh call <tool_name>
adh call <tool_name> --arguments '{"limit":3}' --json
adh call <tool_name> --endpoint http://127.0.0.1:8088
```

`--arguments` must be a JSON object.

## Commands

| Command | Purpose |
| --- | --- |
| `adh connect [address]` | Probe and save a Host ADH Daemon (supports reverse-proxy prefixes). Default `127.0.0.1:8088` |
| `adh disconnect [address]` | Remove a saved Host address; `--all` clears all |
| `adh devices` | List saved Host addresses and their online status |
| `adh status` | Read-only Host and target inventory (`--json`) |
| `adh tools` | List live MCP tools and argument schemas from the Host |
| `adh mcp` | Bridge Host `POST /mcp` to concurrent stdio MCP (with dedicated cancellation workers; optional `--auto-start`, `--focused` curated core tool profile + `adh_find_tools`, and safe single-agent auto-control enabled by default, disable with `--no-auto-control`) |
| `adh host <action>` | Manage a local Host ADH Daemon (`start/stop/status/logs`) |
| `adh doctor` | Inspect CLI/Host readiness and emit ready-to-paste MCP client config (`--mcp-config`, optional `--auto-start` / `--focused`) |
| `adh call <tool>` | Call a single Host MCP tool synchronously |
| `adh run <tool>` | Observe current control version once and submit a durable operation |
| `adh tasks <action>` | Manage durable tasks/operations (`create/list/get/pause/resume/cancel/complete`) |
| `adh control <action>` | Inspect control versions, recover an expired Runtime lease, or transfer operator control (`snapshot/takeover/release/resolve/hold/recover`) |

Global option: `adh --version` prints the CLI version.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

## Release

Update the source version and the PyPI release together. `version` in `pyproject.toml` and `__version__` in `src/adh/__init__.py` must match. PyPI rejects an upload that reuses a version, so every release increments the version.

Update `README.md` when user-visible behavior or wording changes.

| Change | Bump |
| --- | --- |
| Docs, wording, small fixes | `+0.0.1` |
| A new command or user-visible behavior | `+0.1.0` |

```bash
python -m pytest
python -m build
python -m twine check dist/*
python -m twine upload --repository pypi dist/android_decrypt_hub-<version>*
```

Keep the upload token in `~/.config/pypi/token` on the release machine. Do not commit it. Push the same commit to `decrypthub/AndroidDecryptHub` after the upload succeeds.

## License

[MIT](./LICENSE)

## Component bundle build (maintainers / host integration)

In addition to PyPI releases, maintainers can run `python scripts/build_component.py` to build a standalone verified component archive `dist/adh-<version>-any.zip` containing the PC CLI, a Python 3.10+ standard-library launcher, an API 1 `component.json` manifest, source revision metadata, and per-file SHA-256 checksums. Device plugins and Host services are deployed separately per the main repository instructions.

## Desktop Agent status and discovery

```bash
adh status --json --endpoint http://127.0.0.1:8088
adh tools --json --endpoint http://127.0.0.1:8088
```

`status --json` returns a read-only snapshot with `schemaVersion: 1`, `checkedAt`, service observations in `connections`, and current app/PID identifiers in `targets`. An offline address is never reported as an online target. Status does not save connections, inject, restart apps, or upgrade the CLI. `tools --json` reads the real MCP tool descriptions and argument schemas. Refresh status, select a unique returned target, then use `call` or the persistent MCP connection; ask the user when multiple targets match.

`configuration.source` is `explicit` or `saved`. An explicit `--endpoint` checks only the given addresses and ignores saved ones. The desktop can receive limited verified usage receipts from the same local stdio MCP subprocess. They are not tool output and do not change permissions, target selection, or call logic; without such a receipt, AI usage cannot be assumed.

ADH defaults to port 8088. `devices --endpoint` inspects a temporary address. `call` exits nonzero for an MCP error or `isError` result.

## Development checks

Run `python -m pytest` from the source checkout. The test configuration imports this repository's `src` first, avoiding an older globally installed `adh`.
Before publishing, also run `python -m build` and `python -m twine check dist/*`, then verify the built wheel in an isolated environment.

## DecryptHub Ecosystem

- [DecryptHub Website](https://decrypthub.com/) · [GitHub Organization](https://github.com/decrypthub)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) (Jailbreak) · [iOS Website](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) (TrollStore edition)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) (Browser forensics & reverse-engineering MCP/CLI)
