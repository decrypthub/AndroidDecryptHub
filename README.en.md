# AndroidDecryptHub (ADH)

[中文](README.md) | **English**

![Version](https://img.shields.io/badge/version-v3.3.0-1f6feb)
![Platform](https://img.shields.io/badge/platform-Android%20arm64--v8a-3ddc84)
![License](https://img.shields.io/badge/license-MIT-blue)

AndroidDecryptHub (**ADH**) is an **Agent-first Android runtime forensics and reverse-analysis platform**. A minimal native agent (`libadh_agent.so`) is injected into the target app to perform hooks, capture, tracing, and memory/DEX dumps. The desktop **Host ADH Daemon** (`adhd`) owns indexing, disassembly, evidence verification, persistent task orchestration, and MCP services. All capabilities are exposed to AI agents and automation clients through **MCP, the in-repo `adh` CLI, and HTTP/WS APIs**.

Current release: **v3.3.0** (`versionCode 50`, Binder24, `adh.device/1` `lan-open`, **100 MCP tools**), paired with **`android-decrypt-hub 0.6.0`**. The browser workbench was removed in v3.0.0; the project is **Agent-first**.

Ecosystem: [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub) · [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) ([iOS site](https://ios.decrypthub.com/) / [TrollStore edition](https://github.com/decrypthub/IOSDecryptHubTrollStore)) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## Capabilities

| Area | Capabilities |
|---|---|
| **Hooks** | Java method hooks (optional LSPlant), JNI/JNIEnv interception, native GOT / Dobby inline / call-site / pointer-slot hooks, explicit slot retirement and control fencing |
| **Runtime capture** | Java crypto lifecycle (`MessageDigest` / `Mac` / `Cipher` / `Signature`), native TLS plaintext (`SSL_read` / `SSL_write`), HTTP exchange reassembly, file and system activity; truncation, gaps, loss, and uncovered paths are reported explicitly |
| **Analysis & dumping** | Memory search/read/multi-hop pointer chains/write and restore, ART DEX enumeration, SO reconstruction, DEX repair and method-body recovery, SQLite DEX index/search/xrefs, Capstone disassembly, ELF native xref and crypto-variant recognition |
| **Tracing & observation** | Kernel-assisted `root_watch` hardware watchpoints, optional QBDI instruction tracing, syscall trace/digest, Java/native call tracing, flow correlation and session slicing |
| **Agent control plane** | 100 MCP tools (focused view `adh mcp --focused` exposes 28 core tools + `adh_find_tools`), controlled in-process QuickJS-ng `script_eval`, `memory_read_chain`, `batch_ops`, persistent operations/CAS/controller leases, and unknown-no-replay semantics |
| **Connectivity & deployment** | Host ADH Daemon listens on `8088`; USB is an optional adapter; opt-in phone LAN debugging supports direct TLS by IP + port (`8762`); ADH Manager manages injection scope, system CAs, LAN switch, and module status |

See [docs/mcp-tools.md](docs/mcp-tools.md) for the complete tool list and [docs/FEATURE_STATUS.md](docs/FEATURE_STATUS.md) for capability boundaries and verification status.

## Architecture

```text
Target app      libadh_agent.so       Hook / Capture / Trace / Dump
                                      abstract UDS only, no TCP / DB / heavy analysis
Device (root)   Zygisk + Device Daemon
                                      peer auth, Agent routing/bulk proxy,
                                      scope, files, ledger, runtime diagnostics
Device (UI)     ADH Manager           injection scope, system CA, LAN switch, module status
Host (PC)       adhd                  HTTP / WS / MCP / SQLite / DEX & ELF analysis / orchestration
AI / Operator   adh CLI / MCP client  observe, analyze, and drive capabilities
```

- **Agent** (`agent/`, C/C++ NDK): runs inside the target process and only handles capture, hooks, tracing, dumps, and bounded execution. It listens on abstract UDS sockets only; no TCP, database, or heavy analysis.
- **Host ADH Daemon** (`daemon/`, Node.js/TypeScript): stores events, builds DEX/ELF indexes, performs disassembly and evidence verification, and serves HTTP/WS, MCP, and persistent operations.
- **Device** (`device/`, Kotlin modules): `:core` scope contract, `:daemon` AIDL device service, `:manager` Compose UI. Responsible for injection scope, module status, target process control, CA/LAN switches, and the lightweight agent capability proxy.
- **CLI** (`cli/`, Python): `adh` connects to the Host, executes tools/tasks, and bridges `POST /mcp` to stdio MCP.

Layer boundaries and call chains: [docs/architecture.md](docs/architecture.md) and [docs/INDEX.md](docs/INDEX.md).

## Quick start

### Requirements

- Rooted `arm64-v8a` Android device with Zygisk enabled (KernelSU, SukiSU, or Magisk).
- A computer running the Host ADH Daemon; device transport supports optional USB or opt-in direct LAN.
- Building from source additionally requires Android SDK (compileSdk 36), NDK `28.2.13676358`, CMake, JDK 17, and Node.js 24 (scripts run in Git Bash or Linux).

### 1. Install the release packages

Download paired artifacts from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest):

- Phone module: `adh-bundle-v3.3.0.zip` (flash in KernelSU / SukiSU / Magisk and reboot; the installer upgrades the bundled `manager.apk`).
- Desktop Host: `adh-host-v3.3.0-{windows-x64,darwin-arm64,linux-x64}.zip` (bundles Node 24 and `adh 0.6.0`).

Select target apps in ADH Manager, save, and restart the target app. Enable LAN debugging on the Manager **Connections** page, then run on the computer:

```bash
# Start the Host and save the Host endpoint
adh host start
adh connect 127.0.0.1:8088
adh doctor --mcp-config --focused

# Connect the phone (use the IP and port shown in Manager)
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

Back up the Host data directory (default `adhd-data/`) and phone `/data/adb/adh/` before upgrading. Host, phone module, Device Daemon, and Manager must be upgraded as a matched set (Binder24, `adh.device/1` `lan-open`).

### 2. Connect an MCP client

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

`adh doctor --mcp-config --focused` prints the matching client configuration. Use `adh mcp` for the default 100-tool view or `adh mcp --auto-start` to launch on demand. With multiple saved Host endpoints, pass `--endpoint http://127.0.0.1:8088`.

### 3. Call a tool

```bash
pip install -U android-decrypt-hub
adh connect 127.0.0.1:8088
adh call <tool_name> --arguments '{"limit":3}' --json
adh run <tool_name> --arguments '{"action":"..."}' --json
```

Installation, connection, tasks, control leases, and MCP options are documented in [cli/README.en.md](cli/README.en.md).

### Build from source

```bash
# One-time native dependencies
bash tools/fetch_dobby.sh
bash tools/fetch_lsplant.sh   # optional Java method-hook backend
bash tools/fetch_quickjs.sh   # optional QuickJS-ng for script_eval
bash tools/build_agent.sh
bash tools/build_bundle.sh    # -> injector/zygisk/dist/adh-bundle-v3.3.0.zip

# Start the Host (another terminal)
cd daemon
npm ci
npm start
```

See [docs/BUILDING.md](docs/BUILDING.md) and [AGENTS.md](AGENTS.md) for build and device verification details.

## Project layout

```text
agent/          Native agent libadh_agent.so (C/C++, arm64-v8a)
daemon/         Host ADH Daemon (Node.js/TypeScript, npm package adhd)
device/         Kotlin modules: :core scope contract, :daemon AIDL service, :manager Compose UI
injector/       Zygisk module and flashable bundle build
cli/            adh CLI and stdio MCP gateway (PyPI android-decrypt-hub)
shared/         Cross-language shared contracts and types
proto/          Wire protocol and device protocol documentation
sandbox-app/    Isolated simulated-injection and deterministic acceptance host
sandbox-native/ Native sandbox fixtures
tools/          Build, dependency-fetch, and verification scripts
docs/           Architecture, connectivity, capture, MCP, security, and release docs
```

## Releases and upgrades

- **Phone module**: the module `updateJson` points to `injector/zygisk/update.json`; KernelSU / SukiSU / Magisk can notify and flash new bundles while preserving `/data/adb/adh/scope.json`.
- **Desktop Host and CLI**: phone OTA does not update desktop components. Download the matching Host package from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) (keeping the existing `ADH_DATA_DIR`) and run `pip install -U android-decrypt-hub`.
- Current releases require Host, phone module, Device Daemon, Manager, and CLI to be updated as a matched set; legacy pairing protocols and retired agent transports are not kept as compatibility fallbacks.

## Security and limitations

- Use only on apps you own or are authorized to analyze. Do not expose the analysis service to the public internet. Host writes are protected by local operator authorization, revision fences, and a receipt ledger.
- Phone LAN debugging is off by default. When enabled, it accepts direct IP + port connections without pairing codes or desktop approval. TLS protects transport but is not first-contact endpoint authentication; use only on trusted networks. Disabling the switch closes the listener and existing streams.
- Captured data is bounded: Java crypto input/output/AAD are each retained up to 1024 bytes. `Signature` fragmented chains, custom providers, non-exportable Keystore keys, `Cipher.wrap/unwrap`, PBKDF2/HKDF, and direct `libcrypto` paths are outside automatic coverage.
- Sandbox tests, unit tests, and real Zygisk injection are distinct verification layers; sandbox success does not imply every ROM, provider, or target app passes.
- The supported ABI is `arm64-v8a`; ART structure resolution is validated on Android SDK 35 (primary) and 36 (secondary). See [docs/SECURITY.md](docs/SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | Documentation index and source navigation |
| [docs/architecture.md](docs/architecture.md) | Layered architecture and call chains |
| [docs/implementation/CONNECTIONS.md](docs/implementation/CONNECTIONS.md) | USB / pure LAN connection, addresses, and write protection |
| [docs/implementation/STATE_AND_OPERATIONS.md](docs/implementation/STATE_AND_OPERATIONS.md) | Capture state, control leases, and unknown-operation ledger |
| [docs/mcp-tools.md](docs/mcp-tools.md) | 100 MCP tools and arguments |
| [docs/RELEASE_3.3.0.md](docs/RELEASE_3.3.0.md) | Current release notes |
| [docs/BUILDING.md](docs/BUILDING.md) | Source build and dependencies |
| [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) | Sanitized field case studies |
| [cli/README.en.md](cli/README.en.md) | `adh` CLI and MCP setup |

## DecryptHub ecosystem

- [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) (jailbreak) · [iOS site](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) (TrollStore edition)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) (browser forensics and reverse analysis)

## License

Original source is [MIT-licensed](LICENSE). Fetched third-party dependencies retain their own licenses, including LSPlant under LGPL-3.0; see [NOTICE](NOTICE).
