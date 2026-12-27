# AndroidDecryptHub (ADH)

[中文](README.md) | **English**

![Version](https://img.shields.io/badge/version-v3.5.0-1f6feb)
![Platform](https://img.shields.io/badge/platform-Android%20arm64--v8a-3ddc84)
![CLI](https://img.shields.io/badge/CLI-android--decrypt--hub%200.8.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

**AndroidDecryptHub (ADH)** is an **Agent-first Android runtime forensics and reverse-analysis platform**.

It injects a minimal native agent (`libadh_agent.so`) into explicitly selected apps via Zygisk. Inside the target process, the agent strictly handles hooks, capture, tracing, memory/DEX dumping, and bounded script evaluation. Storage, DEX/ELF indexing, Capstone disassembly, crypto evidence verification, persistent task orchestration, and MCP serving all run on the desktop **Host ADH Daemon (`adhd`)**. Every capability is exposed to AI agents and automation clients through **standard MCP, the in-repo `adh` CLI, and HTTP/WS APIs**.

- **Current release**: **v3.5.0** (`versionCode 53`, Binder24, `adh.device/1` `lan-open`, **100 MCP tools**), paired with **`android-decrypt-hub 0.8.0`**.
- **Agent-first positioning**: the browser workbench was removed in v3.0.0. On-device ADH Manager handles only injection scope, system CAs, the LAN switch, and module status; all analysis and hooking policies are driven by AI agents or the CLI through the shared Host operation layer.

Ecosystem: [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub) · [Telegram Group](https://t.me/decrypthubteam) · [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) ([iOS site](https://ios.decrypthub.com/) / [TrollStore edition · Archived](https://github.com/decrypthub/IOSDecryptHubTrollStore)) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

---

## Contents

- [Capabilities and How It Works](#capabilities-and-how-it-works)
- [Architecture and Layer Boundaries](#architecture-and-layer-boundaries)
- [Quick Start](#quick-start)
- [Connecting AI Agents and Typical Workflows](#connecting-ai-agents-and-typical-workflows)
- [Building from Source and Testing](#building-from-source-and-testing)
- [Project Layout](#project-layout)
- [Releases and Upgrades](#releases-and-upgrades)
- [Security Boundaries and Coverage Limits](#security-boundaries-and-coverage-limits)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)
- [License](#license)

---

## Capabilities and How It Works

### 1. Explicit Injection Scope & On-Demand Capture

Select target package names in **ADH Manager**, save, and restart the target app to inject `libadh_agent.so`. Both the main process and child processes (such as `:core`) are covered by package scope; unselected apps are never injected. Injection and connection alone **do not** automatically install SSL bypasses or crypto hooks—capture and hooks are activated explicitly by the Host / AI agent so noise and detection surface stay under control.

### 2. Capability Matrix

| Area | Key Capabilities & Representative Tools | Details |
|---|---|---|
| **Java Crypto & Network Capture** | `java_hook(action="crypto" \| "bypass")`, native `SSL_read` / `SSL_write`, `http_exchanges`, `live_captures`, `crypto_evidence` | Observes `Cipher` / `Mac` / `MessageDigest` / `Signature` lifecycles and native TLS plaintext, reassembles full HTTP exchanges, and verifies paired plaintext/key/output bytes on the Host against standard digests, HMAC, and byte transforms |
| **Java / JNI / Native Hooks** | `java_hook` (including `hookAll` and batch install), `jni_onload`, `jni_hook`, `jni_env_hook`, `native_hook`, `native_hook_all`, `native_look` | Optional LSPlant Java hooking across primary and dynamic ClassLoaders; JNI coverage for `RegisterNatives`, load-time `JNI_OnLoad`, and 228/229 `JNIEnv` table slots; native `got` / `inline` (Dobby) / `sites` (call-site patching keeping target prologue intact) / `vtable` hooks with pre-/post-call memory windows (`mem` / `memAfter`), backtraces, and hit-time filters/throttling |
| **Memory, Unpacking & Static Analysis** | `memory_read` / `memory_read_chain` / `memory_search` / `memory_write` / `memory_restore`, `unpack_package`, `dex_index_search`, `dex_xref`, `native_symbols`, `native_xref`, `memory_disasm`, `crypto_variant_scan` | ASLR-safe `module+offset` multi-hop pointer-chain decoding (auto-stripping ARM64 TBI/MTE tags), reversible memory writes, ART DEX enumeration with method-body and `map_list` repair, SQLite DEX indexing and xrefs, SO reconstruction, Capstone disassembly, and structural detection of modified crypto algorithms |
| **Hardware Watchpoints & Tracing** | `root_watch`, `hw_watch`, `trace_session`, `trace_digest`, `java_trace`, `syscall_trace`, `runtime_diagnostics` | `root_watch` runs a separate root `perf` collector for single-thread read/write/exec watchpoints—recording registers and kernel callchains without `ptrace` or target patches; optional QBDI supports native instruction tracing and digests (loops, call targets, constants, hot instructions) guarded by instruction, wall-clock, and executable-range bounds |
| **In-Process Scripting & Batching** | `script_eval`, `batch_ops`, `quick_triage`, `analysis_guide` | `script_eval` embeds a sandboxed `quickjs-ng` runtime (created and destroyed per call, no libc/os/fs, writes disabled by default, exposing `adh.mem/mod/ptr/java`); `batch_ops` executes 1..16 tools in one round-trip; `quick_triage` gives a zero-side-effect summary of live devices, processes, captures, and recommended next steps |
| **Stealth & Anti-Detection** | `stealth`, `compat_probe`, `module_watch`, Zygisk `memfd` loading | Zygisk loads the agent via `memfd` so no module file path appears in target `/proc/self/maps`; opt-in `stealth` redirects inline-hook trampoline allocations into ART-JIT-style `memfd` mappings; `module_watch` hooks `dlopen` to catch dynamically unpacked `.so` payloads as soon as they map |

### 3. Java Crypto Capture Coverage (via `java_hook action=crypto`)

| Java API | Observed Methods | Captured Fields |
|---|---|---|
| `javax.crypto.Cipher` | `init`, `update`, `updateAAD`, `doFinal` | Algorithm/mode, direction, key, IV, chained multi-chunk input, output, and separate AAD (AES-CBC/GCM, RSA via `Cipher`, etc.) |
| `javax.crypto.Mac` | `init`, `update`, `doFinal`, `reset` | Algorithm (e.g., `HmacSHA256`), key, chained input, and digest output |
| `java.security.MessageDigest` | `update`, `digest`, `reset`, `clone` | Algorithm (e.g., `MD5`, `SHA-256`), chained input, and digest output |
| `java.security.Signature` | `initSign`, `initVerify`, `sign`, `verify` | Algorithm (e.g., `SHA256withRSA`), signature output / verification input |

See [docs/mcp-tools.md](docs/mcp-tools.md) for all 100 MCP tools and [docs/FEATURE_STATUS.md](docs/FEATURE_STATUS.md) for verification status and boundaries.

---

## Architecture and Layer Boundaries

```text
AI Agent / MCP client / adh CLI
        │  HTTP / WebSocket / POST /mcp (JSON-RPC 2.0)
        ▼
Desktop Host ADH Daemon (adhd, default 127.0.0.1:8088)
  · SQLite storage & task/receipt ledger · DEX/ELF index · Capstone disasm · Evidence verifier · 100 MCP tools
        │  Direct LAN IP + port TLS (:8762, opt-in on phone) or optional USB adapter
        ▼
Device Root Daemon (device/:daemon, Binder24) ◄── Local AIDL ──► ADH Manager (Compose UI)
  · Peer auth · Injection scope (scope.json) · App stop/restart · CA/LAN switches · Lightweight Agent routing/bulk proxy
        │  Authenticated local abstract UDS (no TCP listener, no reverse-dial fallback)
        ▼
In-process libadh_agent.so inside target app (Zygisk memfd injection, arm64-v8a)
  · Hook / Capture / Trace / Dump / bounded script eval only; NO HTTP/MCP, NO DB, NO heavy analysis
```

### Layer Responsibilities

- **Agent (`agent/`, C/C++ NDK)**: runs inside the target process with minimal footprint, low memory usage, and non-blocking execution. Communicates only over authenticated abstract UDS with the local Device Daemon. **Never** embeds HTTP, MCP, a database, DEX indexing, or heavy analysis (avoiding target OOM/ANR and detection footprints).
- **Device (`device/`, Kotlin multi-module)**: `:core` (scope contract), `:daemon` (root AIDL & device RPC service), and `:manager` (Jetpack Compose UI). Owns injection scope, system CAs, the LAN switch, module status, target process control, and the lightweight Agent routing/bulk proxy—**never** heavy analysis or log databases.
- **Host ADH Daemon (`daemon/`, Node.js 24 + TypeScript)**: analysis and orchestration hub. Owns persistent tasks, revision/controller leases (P1), event persistence, DEX/ELF indexes, disassembly, evidence verification, and all 100 MCP tools.
- **CLI (`cli/`, Python 3.10+ stdlib-only)**: `adh` manages the local Host lifecycle (`adh host`), saved endpoints, synchronous/asynchronous tool calls (`adh call` / `adh run`), persistent tasks and control leases (`adh tasks` / `adh control`), and bridges `POST /mcp` to concurrent stdio MCP (`adh mcp`).

See [docs/architecture.md](docs/architecture.md) and [docs/INDEX.md](docs/INDEX.md) for full call chains and layer contracts.

---

## Quick Start

### Requirements

- **Phone**: Rooted `arm64-v8a` Android device with Zygisk enabled (KernelSU, SukiSU, KernelSU Next, or Magisk). ART structural resolution is validated on Android SDK 35 (primary) and 36 (secondary).
- **Desktop**: Windows x64 / macOS arm64 / Linux x64. Prebuilt Host packages bundle Node 24 and `adh 0.8.0`; standalone CLI installation requires Python 3.10+.
- **Transport**: Trusted local Wi-Fi/LAN recommended (no USB/ADB required); optional USB transport is also supported.

### Step 1: Install the Phone Module & Select Target Apps

1. Download `adh-bundle-v3.5.0.zip` from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest).
2. Flash the ZIP in KernelSU / SukiSU / Magisk and **reboot**. The installer automatically updates the bundled `manager.apk`.
3. Open **ADH Manager** on the phone:
   - Check the target apps you want to inject and save;
   - Restart the target app so Zygisk loads `libadh_agent.so`;
   - Open the **Connections** page, enable **LAN debugging**, and note the phone's real IPv4 address and port (default `8762`, e.g., `192.168.1.217:8762`).

> Before upgrading an older installation, back up the Host data directory (default `adhd-data/`) and phone `/data/adb/adh/` (including `scope.json`). Host, phone module, Device Daemon, and Manager must be upgraded as a matched set (v3.5.0 / Binder24).

### Step 2: Start the Desktop Host & Connect the Phone

**Option A: Prebuilt Host package (recommended)**

Download `adh-host-v3.5.0-{windows-x64,darwin-arm64,linux-x64}.zip` from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest), extract it, and launch `start.cmd` (Windows) or `./start.sh` (macOS/Linux)—or install the PyPI CLI and run `adh host start`.

**Option B: Install the CLI via PyPI (with source or an existing Host)**

```bash
pip install -U android-decrypt-hub
# Start and manage a local Host instance:
adh host start
```

**Save the Host endpoint and connect the phone**:

```bash
# 1. Point the CLI to your local Host (127.0.0.1:8088 is the PC Host, NOT the phone IP)
adh connect 127.0.0.1:8088

# 2. Check local health and print copy-pasteable MCP config
adh doctor --mcp-config --focused

# 3a. Recommended: connect over direct LAN TLS (use IP + port from Manager)
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
# Poll the returned OPERATION_ID until state=succeeded to obtain deviceId / connectionId:
adh tasks get OPERATION_ID --include-result --json

# 3b. Optional: discover and connect over USB
adh call devices --arguments '{"action":"discover"}' --json
adh run devices --arguments '{"action":"connect","serial":"SERIAL","transportId":"TRANSPORT_ID","usbMode":"stdio"}' --json
```

### Step 3: Verify Online Status & Target Processes

```bash
# Inspect saved Host endpoints, connected devices, and live target processes
adh status --json

# Zero-side-effect summary (Host version, devices, live sessions, capture counts, next steps)
adh call quick_triage --json
```

> **`adh call` vs `adh run`**: `adh call` executes a tool synchronously (ideal for reads); `adh run` observes state versions and submits a persistent asynchronous operation returning `OPERATION_ID`, which you inspect via `adh tasks get <OPERATION_ID> --include-result --json`. Full CLI reference: [cli/README.en.md](cli/README.en.md).

---

## Connecting AI Agents and Typical Workflows

### 1. MCP Client Setup (Focused Mode Recommended)

ADH exposes **100 MCP tools**. To avoid bloating model context windows with 100 schemas up front, **use focused mode (`adh mcp --focused`)**: it exposes 28 high-frequency core tools plus local `adh_find_tools` for on-demand discovery across all 100 Host tools—any discovered tool can be called directly. Focused and full modes also enable safe single-agent automatic control-version injection by default (`--no-auto-control` to disable).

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

- Generate ready-to-paste config: `adh doctor --mcp-config --focused` (add `--auto-start` to launch the Host on demand when the MCP client starts).
- To expose all 100 tools directly, set `"args": ["mcp"]`.
- With multiple saved Host endpoints, append `"--endpoint", "http://127.0.0.1:8088"`.
- Always bridge via `adh mcp` (stdio); do not point MCP clients directly at `http://127.0.0.1:8088/mcp`.

### 2. Example AI Agent Prompts

Once connected in Claude Code, Codex, or Cursor:

- **Recover API signature & crypto logic**:
  > “Run `quick_triage` to confirm the target app is online, then enable Java crypto capture (`java_hook action=crypto`) and native TLS capture. After I trigger login, correlate the `X-Sign` header across `http_exchanges` and `live_captures`, and verify candidate plaintexts/keys with `crypto_evidence`.”
- **Find which native instruction writes a buffer**:
  > “I have the output buffer address in `libtarget.so`. Use `runtime_diagnostics` to inspect active threads, then follow `analysis_guide(topic="writer")` to arm a `root_watch` hardware write watchpoint and symbolize the faulting PC and kernel callchain.”
- **Walk pointer chains or inspect custom structs**:
  > “Use `memory_read_chain` from `libtarget.so+0x12340` with offsets `[0x18, 0x0, 0x40]` to decode the context object; if we need to traverse a linked list, run a read-only `script_eval` (QuickJS-ng) snippet in-process and summarize the nodes.”

### 3. Persistent Tasks & Control Leases

```bash
adh tasks list --limit 20
adh control snapshot --session <SESSION_ID>
adh control recover --session <SESSION_ID> --disposition retain  # recover expired/leftover lease without killing target app
```

See [docs/P1_OPERATIONS.md](docs/P1_OPERATIONS.md) and [docs/implementation/STATE_AND_OPERATIONS.md](docs/implementation/STATE_AND_OPERATIONS.md) for revision fencing, operator takeover (`ADH_OPERATOR_TOKEN`), and `unknown-no-replay` semantics.

---

## Building from Source and Testing

### Prerequisites

- Android SDK (`compileSdk 36`) and build-tools (`ANDROID_SDK_ROOT`)
- Android NDK `28.2.13676358` (`ANDROID_NDK_HOME`)
- CMake, Ninja, JDK 17, Node.js 24, npm, Python 3.10+
- **Windows note**: run `tools/*.sh` inside **Git Bash** (`C:\Program Files\Git\bin\bash.exe`), not WSL `bash.exe` on `PATH`

### Build Agent, Phone Bundle & Start Host

```bash
# 1. Fetch optional/required third-party native deps (gitignored)
bash tools/fetch_dobby.sh
bash tools/fetch_lsplant.sh   # optional: LSPlant Java method-hook backend
bash tools/fetch_quickjs.sh   # optional: QuickJS-ng engine for script_eval
bash tools/fetch_qbdi.sh      # optional: QBDI instruction tracing backend

# 2. Build arm64-v8a agent and flashable phone bundle
bash tools/build_agent.sh
bash tools/build_bundle.sh    # -> injector/zygisk/dist/adh-bundle-v3.5.0.zip
# Strict release build: bash tools/build_bundle.sh --release (requires keystore + libQBDI.so)

# 3. Start the Host in another terminal
cd daemon
npm ci
npm start
```

### Run Verification

```bash
# Host unit tests (no phone or target required)
cd daemon
node --test test/*.test.ts

# CLI unit tests
cd ../cli
python -m pytest

# Pick targeted verification scripts matching current git changes
cd ..
node tools/verify_pick.mjs
```

See [docs/BUILDING.md](docs/BUILDING.md) and [AGENTS.md](AGENTS.md) for signing, release bundles, and cross-platform Host packaging.

---

## Project Layout

```text
agent/          Native agent libadh_agent.so (C/C++ NDK, arm64-v8a, collect/execute only)
daemon/         Host ADH Daemon (Node.js 24 / TypeScript, npm package adhd, indexing/analysis/MCP)
device/         Kotlin modules: :core scope contract, :daemon AIDL service, :manager Compose UI
injector/       Zygisk module (memfd loading) and flashable bundle builder
cli/            adh CLI and concurrent stdio MCP gateway (PyPI android-decrypt-hub 0.8.0)
shared/         Cross-language shared protocol contracts and types
proto/          Wire protocol and adh.device/1 device protocol specs
sandbox-app/    Isolated simulated-injection and deterministic acceptance host (com.adh.sandbox)
sandbox-native/ Native sandbox fixtures and compiled test targets
tools/          Dependency fetchers, Agent/Bundle/Host build scripts, and verification suites
docs/           Architecture, connectivity, state/operations, capture, MCP tools, security, releases
```

---

## Releases and Upgrades

- **Phone module OTA**: `updateJson` points to `injector/zygisk/update.json`. KernelSU / SukiSU / KernelSU Next / Magisk notify and flash newer bundles automatically, updating `manager.apk` while preserving `/data/adb/adh/scope.json`. If automatic APK install fails, tap the module Action button to reinstall the bundled Manager. Reboot after updating.
- **Desktop Host & CLI**: phone OTA **does not** update desktop components. Download the matching Host zip from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) (keeping `ADH_DATA_DIR` / `daemon/.env.local` pointed at your existing data directory) and run `pip install -U android-decrypt-hub`.
- **Matched-set policy**: v3.5.0 (Binder24, `adh.device/1` `lan-open`) requires Host, phone module, Device Daemon, Manager, and CLI to be upgraded together. Retired pairing protocols and legacy Agent TCP transports are not retained as fallbacks.

---

## Security Boundaries and Coverage Limits

- **Authorized use only**: use only on apps and devices you own or are authorized to analyze. Never expose the analysis service to the public internet. Host writes are protected by local operator authorization, revision fences, and a receipt ledger.
- **LAN debugging trust model**: phone LAN debugging is off by default. Once enabled, it accepts direct IP + port connections without pairing codes or desktop approval. TLS encrypts transport but is not first-contact endpoint authentication—any client reachable on that network can debug the phone. Use only on trusted networks and disable when finished (disabling stops the listener and terminates all active LAN streams).
- **Crypto capture bounds & blind spots**:
  - `MessageDigest`, `Mac`, and `Cipher` chained input, output, and standalone AAD are each retained up to **1024 bytes**. Late attachment, truncation, coverage gaps, and dropped events are explicitly flagged rather than misrepresented as complete.
  - Fragmented `Signature` chains, custom JCA providers, non-exportable Android Keystore keys (`getEncoded()` returns null), `Cipher.wrap/unwrap`, key agreement, PBKDF2/HKDF, custom in-app crypto, and direct `libcrypto` calls are **outside** automatic Java crypto coverage (use explicit native hooks or `script_eval` instead).
- **Verification layers**: unit tests, isolated sandbox simulated injection, and real Zygisk injection are distinct verification layers; passing sandbox checks does not guarantee every vendor ROM, provider, or hardened app passes.
- **Platform limits**: supported ABI is `arm64-v8a` only. Keep `ADH_DATA_DIR` on a local filesystem (avoid shared network drives for SQLite concurrency safety). See [docs/SECURITY.md](docs/SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

---

## Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| `adh connect <PHONE_IP>` fails | `adh connect` targets the **local PC Host (`127.0.0.1:8088`)**, not the phone. Connect CLI → Host first, then run `adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}'` |
| Target app missing from `process_list` | Ensure the package is checked and saved in ADH Manager, then **cold-restart** the target app. After flashing a module update, reboot the phone first |
| Write tool returns `CONTROL_REQUIRED` or leftover lease | Use `adh mcp --focused` (auto-control enabled by default for single-agent use); if a crashed client left an expired lease, run `adh control recover --session <SESSION_ID> --disposition retain` |
| `Unknown file extension ".ts"` on Windows `tools/*.sh` | `bash` on `PATH` resolves to WSL (older Node). Invoke Git Bash explicitly: `& 'C:\Program Files\Git\bin\bash.exe' -lc "..."` |
| Write timed out or disconnected (`unknown`) | **Do not blindly replay the write.** Query the original receipt with `adh tasks get <OPERATION_ID> --include-result --json` |

---

## Documentation

| Document | Contents |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | Documentation index and source/symbol/test navigation |
| [docs/architecture.md](docs/architecture.md) | Layered architecture, data flows, and call chains |
| [docs/implementation/CONNECTIONS.md](docs/implementation/CONNECTIONS.md) | Direct LAN TLS, optional USB, address separation, and trust model |
| [docs/implementation/STATE_AND_OPERATIONS.md](docs/implementation/STATE_AND_OPERATIONS.md) | Capture state, controller leases, write fences, and `unknown` ledger |
| [docs/implementation/CAPTURE_AND_UI.md](docs/implementation/CAPTURE_AND_UI.md) | Crypto/unpack/SO/maps capture and projection pipeline |
| [docs/mcp-tools.md](docs/mcp-tools.md) | Complete list of 100 MCP tools and arguments |
| [docs/P1_OPERATIONS.md](docs/P1_OPERATIONS.md) | P1 persistent tasks, revision fences, and operator takeover |
| [docs/P0_HOST_STATE.md](docs/P0_HOST_STATE.md) | Host data directory, initialization, retention, and backups |
| [docs/RELEASE_3.5.0.md](docs/RELEASE_3.5.0.md) | v3.5.0 release notes and upgrade instructions |
| [docs/BUILDING.md](docs/BUILDING.md) | Building Agent, phone bundle, Host packages, and running tests |
| [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) | Sanitized field reverse-engineering case studies |
| [cli/README.en.md](cli/README.en.md) | `adh` CLI command reference, MCP proxy, and troubleshooting |

---

## DecryptHub Ecosystem

- [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub) · [Telegram Group](https://t.me/decrypthubteam)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) (jailbreak edition) · [iOS site & signed APT repo](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) (TrollStore edition, archived / unmaintained)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) (browser forensics & reverse-analysis MCP/CLI)

## License

Original source code is [MIT-licensed](LICENSE). Fetched third-party dependencies retain their respective licenses, including LSPlant under LGPL-3.0; see [NOTICE](NOTICE).
