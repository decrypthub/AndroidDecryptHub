# AndroidDecryptHub

[中文](README.md) | English

AndroidDecryptHub (**ADH**) is an **Agent-first Android runtime forensics and reverse-analysis toolkit**. A minimal native agent (`libadh_agent.so`) inside the target process handles hooks, capture, tracing, bounded ephemeral QuickJS-ng `script_eval`, and memory/DEX dumps. The Host ADH Daemon (`adhd`) handles indexing, disassembly, evidence verification, persistent operations, and **100 MCP tools** (including `quick_triage`, `memory_read_chain`, `batch_ops`, and `script_eval`) — putting every reverse-engineering and analysis capability directly into the hands of AI agents via MCP (`adh mcp --focused`), the in-repo `adh` CLI ([`cli/`](cli/README.en.md)), and machine-facing APIs. Part of the [DecryptHub](https://decrypthub.com/) ecosystem alongside [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) ([iOS site](https://ios.decrypthub.com/) / [TrollStore edition](https://github.com/decrypthub/IOSDecryptHubTrollStore)) and [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub).

A flashable Zygisk bundle (`adh-bundle-v3.3.0.zip`) and portable Host packages (`adh-host-v3.3.0-{windows-x64,darwin-arm64,linux-x64}.zip`) are published in [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest). Zygisk is the only official injection path. The shipped architecture is `arm64-v8a` only. ART structure resolution is validated on Android SDK 35 (primary) and SDK 36 (secondary).

## Capabilities

- **Java, JNI, and native hooks**: LSPlant Java hooks, JNIEnv interception, GOT, Dobby inline, call-site, and pointer-slot backends with explicit slot retirement and fencing.
- **Structured runtime capture**: JCA lifecycle input chains (`MessageDigest` / `Mac` / `Cipher`), TLS plaintext (`SSL_read` / `SSL_write`), file I/O, and system behavior with explicit loss, truncation, and gap reporting.
- **Memory, DEX, and ELF analysis**: Memory search/dump, ART DEX enumeration, SO reconstruction, DEX repair and method-body recovery, persistent SQLite DEX index, xrefs, Capstone disassembly, and crypto-variant recognition.
- **Hardware watchpoints & tracing**: Kernel-assisted `root_watch` (SHA-pinned collector), QBDI instruction tracing (opt-in), and trace session slicing.
- **Agent-first control plane**: 100 MCP tools, in-repo `adh` stdio MCP gateway (`cli/`, PyPI `android-decrypt-hub`), persistent operations, CAS, controller fencing, and unknown-no-replay safety.

See [the MCP tool list](docs/mcp-tools.md) and [docs/INDEX.md](docs/INDEX.md).

## Architecture

```text
Target app     libadh_agent.so        hook / capture / trace / dump (abstract UDS only, no TCP)
Device (root)  Zygisk + Device Daemon peer auth, Agent routing/bulk proxy, scope, files, ledger
Device (UI)    ADH Manager            injection scope, system CA certs, LAN switch, module status
Host (PC)      adhd                   HTTP / WS / MCP / SQLite / DEX & ELF analysis / orchestration
AI / Operator  adh CLI / MCP client   observe, analyze, and drive every capability
```

The browser workbench was removed in **v3.0.0**. The agent never runs HTTP, a database, or heavy analysis. See [docs/architecture.md](docs/architecture.md) and [proto/PROTOCOL.md](proto/PROTOCOL.md).

## Build and run

On a dedicated rooted `arm64-v8a` device with Zygisk enabled, flash `adh-bundle-v3.3.0.zip` in KernelSU/SukiSU or Magisk, then reboot. The installer automatically upgrades the bundled Manager APK (`manager.apk`). If auto-install fails, tap the module Action button to verify checksums and install/upgrade `manager.apk`. Keep the Manager signing certificate consistent across releases so OTA in-place upgrades succeed. See the [build guide](docs/BUILDING.md).

From source, you need Android SDK (compileSdk 36), NDK `28.2.13676358`, CMake, JDK 17, and Node.js 24:

```bash
bash tools/fetch_dobby.sh
bash tools/fetch_lsplant.sh   # optional Java method-hook backend
bash tools/build_agent.sh
bash tools/build_bundle.sh
```

Start the Host ADH Daemon:

```bash
cd daemon
npm ci
npm start
```

Default HTTP/WebSocket/MCP port is `8088` (`ADH_HTTP_PORT`). Agent control and bulk use authenticated Device Runtime channels (USB or phone opt-in direct LAN TLS on port `8762`); legacy Agent TCP `8761` and `adb reverse` business fallbacks are removed.

## MCP client setup

```bash
pip install android-decrypt-hub
adh host start
adh connect 127.0.0.1:8088
adh doctor
```

```json
{
  "mcpServers": {
    "adh": {
      "command": "adh",
      "args": ["mcp", "--auto-start"]
    }
  }
}
```

## Upgrade and updates

- **Phone OTA**: Modules carry `updateJson` pointing to `injector/zygisk/update.json`. KernelSU/SukiSU/Magisk notify and flash matching bundles while preserving `/data/adb/adh/scope.json`. ADH Manager also checks the same manifest on the Home screen.
- **Computer Host & CLI**: Phone OTA does not update your PC Host or CLI. Download the matching Host package from [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases/latest) (keeping your existing `ADH_DATA_DIR`) and run `pip install -U android-decrypt-hub`.
- Back up Host `ADH_DATA_DIR` and phone `/data/adb/adh/` before upgrading. Keep Host, module, Device Daemon, and Manager on the same version (Binder24, `adh.device/1` `lan-open`).

## DecryptHub Ecosystem

- [DecryptHub Website](https://decrypthub.com/) · [GitHub Organization](https://github.com/decrypthub)
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) (Jailbreak) · [iOS Website](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) (TrollStore edition)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) (Browser forensics & reverse-engineering MCP/CLI)

## Safety and license

Use ADH only on apps you own or are authorized to examine. Keep captured keys, plaintext, and dumps private (`captures/`, `dumps/`, and `adhd-data/` are Git-ignored). Do not expose Host port `8088` or phone LAN debugging to untrusted networks. See [security boundaries](docs/SECURITY.md).

Original project source is [MIT-licensed](LICENSE). Fetched third-party dependencies retain their own licenses, including LSPlant's LGPL-3.0; see [NOTICE](NOTICE).
