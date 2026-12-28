# Security boundaries

ADH is intended for authorized reverse investigation. Its runtime hooks and dump tools can read sensitive data from the target process. Operators are responsible for choosing targets they are permitted to analyze and for protecting the resulting data.

## Network exposure

- **Host ADH Daemon** binds HTTP/WebSocket/MCP on `0.0.0.0:8088` and has no authentication for reads. Mutating operations go through the Host operation layer with `_operation` state/control versions; control changes and operator-owned actions require the operator credential (`x-adh-operator-key`, from `ADH_OPERATOR_TOKEN` or `<ADH_DATA_DIR>/operations/operator-access.json`). Run ADH on a trusted, isolated network or restrict the listener with a host firewall. Do not publish port `8088` to the internet.
- **Device LAN debugging** is off by default and must be explicitly enabled on the phone (`Connections` page; default port `8762`). Once enabled, computers connect by numeric IP + port with no pairing code, approval, or enrollment: **any network-reachable client can debug the phone.** TLS encrypts traffic, but first contact is not independently authenticated (no protection against a first-contact man-in-the-middle). Use it only on a trusted LAN, turn it off when done, and never expose the phone port to the internet. Disabling the switch closes the listener and all existing LAN control/data streams.
- **USB** is an optional install/forward adapter, not a prerequisite or fallback for LAN. Local process boundaries remain: USB local token/kernel UID checks, Manager Binder UID/package/signature checks, and the Agent's root local UDS verification. A Host that sets `ADH_LAN_ONLY=1` disables the ADB watcher, ADB server TCP dialing, and the ADB adapter.
- **Agent**: `libadh_agent.so` listens on two abstract Unix-domain sockets (`adh.runtime.<pid>.<ticks>`, `adh.bulk.<pid>.<ticks>`) reachable only by kernel-authenticated root broker peers on the phone. It has no TCP listener and never dials out; there is no Host-side Agent TCP listener (`8761` is retired).

## Captured data

Crypto/TLS events may include keys, plaintext, and identifiers. Memory and DEX dumps may contain copyrighted or personal information. Keep `captures/`, `dumps/`, and `adhd-data/` (or the configured `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`) private; they are excluded from Git by default. Never attach target captures to public issues or pull requests. Diagnostic reports (`GET /api/export/report`) carry metadata only and never include captured keys or plaintext.

## Capability limits

- No guarantee of full visibility across every ROM, packer, or custom algorithm.
- Crypto-to-TLS correlation is currently a same-thread, time-window clue rather than content proof.
- High-rate capture can drop events; completeness and loss counters must be checked.
- Crypto capture is Java-only (JCA registry: Cipher/Mac/MessageDigest/Signature); native crypto capture (including EVP) is retired. TLS plaintext and file I/O capture remain built in.
- ART structural resolution is validated mainly on SDK 35/36 (primary/secondary) and the agent ships for `arm64-v8a` only.
- Hardware watchpoints (`hw_watch` via `perf_event_open`) are commonly denied to app domains; use `root_watch` or the software write watchpoint instead. The root-side collector runs in a separate root process pinned by SHA.
- This workbench does not implement legal evidence chain-of-custody controls.

For security reports, use a private GitHub vulnerability report if the repository has that feature enabled. Do not put secrets or target data in a public issue.
