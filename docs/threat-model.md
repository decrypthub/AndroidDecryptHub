# ADH (Android DecryptHub) — Threat Model

> Access control and sensitive-data handling for ADH.

## Trust boundaries

- **Agent ↔ Device Daemon**: length-framed JSON over abstract Unix-domain sockets
  (`adh.runtime.<pid>.<ticks>` control, `adh.bulk.<pid>.<ticks>` bulk/events), reachable only by
  kernel-authenticated root broker peers on the phone. The agent has no TCP listener and initiates
  no outbound connection; there is no Host-side Agent TCP listener (`8761` is retired).
- **Device Daemon ↔ Host `adhd`**: Device RPC over USB (ADB bootstrap/install/forward adapter;
  local token/kernel UID checks) or opt-in direct LAN TLS to the phone (default port `8762`).
  LAN debugging is off by default; once enabled, any network-reachable client can debug the phone.
  TLS encrypts traffic, but first contact is not independently authenticated. Disabling it
  closes the listener and all existing LAN streams.
- **`adhd` HTTP/WS/MCP**: binds `0.0.0.0:8088` with no authentication for reads. Mutating operations
  go through the Host operation layer and require `_operation` state/control versions; control
  changes and operator-owned actions require the operator credential (`x-adh-operator-key`). Do not
  expose it to an untrusted network — it can dump target memory, read files, and hook APIs; treat it
  as privileged. AI/MCP clients should use the `adh` stdio gateway rather than HTTP `/mcp` directly.
- **ADH Manager ↔ Device Daemon**: Binder calls are verified by UID, package name, and signature;
  the Manager binder bridge accepts only the root Device Daemon as publisher.
- **Root-side `root_watch` collector**: a separate root process using a fixed, parameterized,
  SHA-pinned collector (perf hardware watchpoints / in-kernel eBPF uprobe V2). No arbitrary binary
  upload, no `ptrace`, no target memory patches, no SELinux changes; stopping only terminates the
  collector.

## Recommended hardening (deployment)

- Keep the Host on a trusted LAN or restrict `8088` with a host firewall; never port-forward it to
  the public internet. A pure-LAN Host can set `ADH_LAN_ONLY=1` to remove ADB paths.
- Keep phone LAN debugging off unless needed, and turn it off when done; never expose port
  `8762` to an untrusted network. Only `arm64-v8a` is supported.
- Protect the operator credential (`ADH_OPERATOR_TOKEN` or the generated
  `<ADH_DATA_DIR>/operations/operator-access.json`); never commit it.
- Dangerous operations (full-memory dump, instruction trace, cross-app reads) should be reviewed
  behind the Host operation layer and operator control in any shared deployment.
- Use a dedicated flashable test device for device acceptance; do not flash or install on
  daily-driver phones.

## Sensitive data handling

- **Captures** (crypto/TLS plaintext, keys) are held in bounded in-memory buffers in the agent and
  returned only on explicit tool/endpoint calls; the Host persists a bounded RAM ring, SQLite
  capture history (`capture-history.sqlite`) and per-package JSONL capture logs
  (`packages/<pkg>/captures.jsonl`) under `ADH_DATA_DIR`.
- **Dumps** are written under `captures/` (or the configured `ADH_CAPTURES_DIR`, git-ignored) —
  never commit target data (`captures/`, `dumps/`, `adhd-data/` are excluded by `.gitignore`).
- **Diagnostic export** (`GET /api/export/report`) is **metadata only** (agent identity, dump
  hashes/sizes, capability inventory). It never includes captured key/plaintext content.
- The browser workbench was removed (2026-12-08); there is no web console path that renders
  captured plaintext. Use MCP, the `adh` CLI, or explicit HTTP APIs.

## Residual risks / limitations (honest)

- GOT/PLT hooks miss **direct syscalls** (mitigation: `svc` scan surfaces these sites) and
  statically-linked/stripped crypto (mitigation: constant-signature scan + inline-hook target).
- Method-body recovery is **passive** (dump the decrypted in-memory dex); per-method
  controlled-trigger recovery is a device-side follow-up.
- Native crypto capture (including EVP) is retired; crypto capture is Java-only, while TLS
  plaintext and file I/O capture remain built in.
- No hard guarantee of defeating all commercial packers/anti-debug; the compat probe reports what
  is usable so the operator can choose a minimal-footprint configuration.
- An open LAN endpoint grants any reachable client full debug access by design; first contact is
  not authenticated. Operator credential gates Host control changes, not target-side visibility.
- High-rate capture can drop events; completeness and loss counters must be checked before drawing
  conclusions.
