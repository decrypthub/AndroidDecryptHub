# Reference project: ios-decrypt-helper

> Local clone path: `.ref/ios-decrypt-helper`
> Upstream repository: https://github.com/taisuii/ios-decrypt-helper

## What it is

IOSDecryptHub (**IDH**, iOS DecryptHub) — a **behavior monitoring platform** injected into a target iOS app via fishhook. This repository's product name is **ADH** (Android DecryptHub); do not confuse it with IDH.

- Inject payload: `decrypt_helper.dylib`
- Built-in HTTP server (default `:8088`) + embedded Web panel
- Optional: in-process floating window, MCP Server (Streamable HTTP)

## Capability list (the Android project must inherit and extend)

| Module | File/Directory | Capability |
|------|-----------|------|
| Crypto hook | `src/hooks/crypto/` | digest / hmac / symmetric / asymmetric / evp |
| File hook | `src/hooks/behavior/hook_file.m` | open / write / unlink / rename |
| System hook | `src/hooks/behavior/hook_system.m` | dlopen / dlsym + dlsym redirection |
| Network hook | `src/hooks/behavior/hook_network.m` | NSURLSession pairing + SSL_read/write |
| Spoofing hook | `src/hooks/behavior/hook_spoof_objc.m` | UIDevice etc. (this process only) |
| Unpacking | `src/core/macho_dump.m` `dump_manager.m` | FairPlay Mach-O dump |
| Disassembly | Capstone (embedded) | Disassemble by bytes / address / function |
| HTTP | `src/server/http_server.m` | REST API + embedded frontend |
| MCP | `src/server/mcp_server.m` | 30+ tools |
| Logging | `src/core/log_store.m` | ring buffer + asynchronous flush to disk + per-category counts |
| Health | `src/core/dh_health.c` | fail-loud self-check |
| Noise filtering | `src/core/dh_noise.m` | system path noise reduction |
| UI | `src/ui/` + `web/index.html` | floating window + fullscreen logs |
| Testing | `sim_uitest/` `tests/` | interactive host + MCP test scripts |

## iOS limitations → Android extension mapping

| iOS has | Android additionally needs |
|--------|------------------|
| CommonCrypto / EVP hook | + Java Cipher/MessageDigest/Mac observation |
| fishhook import hook | + inline hook + PLT/GOT + syscall + QBDI |
| Mach-O dump | + dex dump + InMemoryDex + oat/vdex + ELF so reconstruction |
| None | Dex index / smali / xref / on-demand decompilation |
| None | ClassLoader tracking |
| None | Java method-level trace |
| None | Three-tier architecture (Agent / adhd / Web) |
| HTTP inside dylib | Move HTTP/MCP/DB to the adhd daemon |

## Key engineering practices (recommended to port)

1. **fail-loud health monitoring** — hook failures and service anomalies must be visible
2. **Event classification + O(1) counting** — floating window/Web stats do not iterate
3. **Asynchronous log flushing** — do not block hooked callers
4. **dlsym redirection** — catch indirect calls through function pointers
5. **Network↔crypto correlation** — `correlate_request` time-window analysis
6. **Noise filtering + noise board** — system noise can be viewed and reported
7. **MCP and HTTP share the same data source** — avoid two implementations
8. **Interactive test host** — each hook has a deterministic trigger button
9. **Audit logs** — easy for Issue feedback (no sensitive plaintext)

## What not to copy

- **Do not put HTTP/MCP/DB inside the Agent so** — the Android version uses the adhd daemon
- **Do not assume only import slot hook** — Android needs multiple backends
- **Do not only do Mach-O** — Android's main line is DEX + ELF
