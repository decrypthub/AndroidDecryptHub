# AndroidDecryptHub (ADH)

![Version](https://img.shields.io/badge/version-v3.7.0-1f6feb)
![Platform](https://img.shields.io/badge/Android-arm64--v8a-3ddc84)
![CLI](https://img.shields.io/badge/CLI-android--decrypt--hub%200.10.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

An **AI-Agent-first** Android runtime analysis platform. A lightweight Zygisk agent runs inside selected apps while the desktop Host Daemon handles storage, indexing, disassembly, and **100 Host MCP tools** bridged into Claude Code, Codex, or Cursor via `adh`.

## What it does

- **Crypto & TLS plaintext**: On-demand capture of `Cipher` / `Mac` / `MessageDigest` / `Signature` and native TLS streams, with HTTP reassembly and digest/HMAC verification.
- **Java / JNI / Native hooks**: Java methods (optional LSPlant), `RegisterNatives`, `JNI_OnLoad`, `JNIEnv`, and native `got` / `inline` / `sites` / `vtable` hooks.
- **Memory, unpacking & static analysis**: ASLR-safe pointer chains, reversible memory writes, DEX unpacking and indexing, SO reconstruction, Capstone disassembly, and modified-crypto scanning.
- **Hardware watchpoints & tracing**: `root_watch` (perf / eBPF uprobe V2 with 32KB/64KB reads, range filters, and in-collector AES schedule filters) watches reads/writes/exec without `ptrace`, paired with Mode-0 agentless observation and optional QBDI tracing.
- **PC-side VMP analysis & Unicorn workbench**: `adh mcp` includes 9 shared `vmp_*` tools (from the standalone `decrypthub-vmp-core` package) (`x30`/white-box/relocation static analysis & disassembler, Unicorn ARM64 emulation with `hook_pcs`, trace folding, and automated Stage-4 Oracle verification).
- **Stealth & scripting**: `memfd` injection keeps paths out of `/proc/self/maps`, and embedded `quickjs-ng` (`script_eval`) supports bounded in-process inspection.

## Quick start

### 1. Install the phone module (rooted `arm64-v8a` with Zygisk)

1. Download `adh-bundle-v3.7.0.zip` from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest), flash it in KernelSU / SukiSU / Magisk, and **reboot**.
2. Open **ADH Manager**, check your target apps, save, and **cold-restart the target app**.
3. Open **Connections**, enable **LAN debugging**, and note the IP and port shown (default `8762`).

### 2. Start the desktop Host and connect

Install the CLI (Python 3.10+) and start the Host (Node.js 24+):

```bash
pip install -U android-decrypt-hub

# Start Host from a repo checkout (defaults to 127.0.0.1:8088)
cd daemon
npm ci
npm start
```

In another terminal, point the CLI at your local Host and connect the phone:

```bash
# This is the PC Host address, NOT the phone IP
adh connect 127.0.0.1:8088
adh doctor --mcp-config --focused

# Connect over direct LAN (replace PHONE_IP with the address from Manager)
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get <OPERATION_ID> --include-result --json
```

For USB, run `adh call devices --arguments '{"action":"discover"}' --json` first and connect with the returned `serial` and `transportId`.

### 3. Add to your MCP client

**`--focused`** is recommended (28 core tools + `adh_find_tools` on-demand discovery across all 100 Host tools; the 9 shared PC-side `vmp_*` tools are exposed by `adh mcp` as well):

```json
{
  "mcpServers": {
    "adh": {
      "command": "adh",
      "args": ["mcp", "--focused"]
    }
  }
}
```

Use `"args": ["mcp"]` to expose all 100 Host tools and the 9 shared `vmp_*` tools up front. Example prompt:

> “Run `quick_triage` to confirm the target app is online, enable Java crypto and native TLS capture, then after I log in correlate how `X-Sign` is computed and verify it.”

## Notes & limits

- **Two different addresses**: `adh connect` targets the PC Host (`127.0.0.1:8088`); connect the phone via the `devices` tool.
- **Matched versions**: Keep the phone module, Manager, Host (**v3.7.0** / `versionCode 55`), and `adh 0.10.0` updated together; phone OTA does not update desktop components.
- **Authorized use & trusted LAN**: LAN debugging allows any reachable host on that network to debug the phone—turn it off when done. Supported ABI is `arm64-v8a` only.

## Docs & development

- [Docs Index](docs/INDEX.md) · [100 MCP Tools](docs/mcp-tools.md) · [CLI Reference](cli/README.md) · [v3.7.0 Release Notes](docs/RELEASE_3.7.0.md) · [Security](docs/SECURITY.md)
- Building & tests: [docs/BUILDING.md](docs/BUILDING.md) (Host: `cd daemon && node --test test/*.test.ts`; CLI: `cd cli && python -m pytest`). On Windows, run `tools/*.sh` with Git Bash.

## DecryptHub Ecosystem

[DecryptHub](https://decrypthub.com/) · [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) · [WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)

## License

Own source code is licensed under [MIT](LICENSE); third-party dependency notices are in [NOTICE](NOTICE) (including LSPlant under LGPL-3.0).
