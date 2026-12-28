# 2.0.0 caller-agnostic capability migration table

Status: code is integrated; final sign-off is governed only by FINAL_ACCEPTANCE.md, and simulated endpoints are not treated as physical devices. No phone AI or new phone analysis UI is being developed currently.

```text
Panel ─┐
CLI/MCP ─ Host: shared operation layer / orchestration / analysis / PC log persistence
      └─ Device authenticated connection (USB or explicit paired LAN) ─┐
Trusted phone SDK / future client ─ same Device capability service ├─ Agent control plane + independent bulk
                                           ┘   Hook / memory / dump / trace raw capabilities
```

| Original feature | Unified entry / actual destination | Convergence result |
|---|---|---|
| Device discovery/connection | Devices + USB/LAN adapter; installation deviceId preferred, connectionId/boot/daemon generation fixed | ADB is only an explicit connection/install adapter; business failure does not switch channel or phone |
| APP list, icons, version, processes, scope, start/stop | Device applications/processes/scope capabilities; MCP/panel share device_bridge | Real stateRevision and expectedProcesses; unknown does not masquerade as stopped; stable deviceId cache, not shared by empty LAN serial number |
| Hook methods, board master switch, two-level settings | capture_controls → runtime_gateway → agent.request.write / controlledRead | Explicit controller; exact directory/version; same shared Host/Device operation evidence, and UI filtering does not masquerade as stopping capture |
| Crypto | Java crypto presets; Native custom reverse-engineering capability retained independently | Obscure Native algorithm presets EVP/HMAC/ECDSA are not restored; algorithm coloring and input preview are still retained |
| System/network/file records | Independent Agent journal consumer → Device DATA → publish after PC transaction commit | Does not read shared POP; exact source/sequence/gap, backpressure, clear generation; no promise of lossless infinite offline |
| Memory/file/instruction large data | 64KiB chunks, independent DATA, bounded ticket, Host temp-file fsync/hash/rename | MCP returns a small receipt and full data stays on the PC; source changes fail explicitly without re-prepare or trace |
| APP sandbox and text editing | Device typed files (PM roots, nofollow, revision/hash CAS) | Online/offline use the same path interpretation; unknown/permission failure does not fall back to su-shell |
| runtime_diagnostics | Device bounded raw /proc snapshot; Host makes the judgment | Device does no analysis and does not rely on a frozen Agent to prove it is not frozen |
| RootWatch | Fixed pinned helper and bounded phone scratch; Host persists raw data, projection, and SHA | Precise nonce stops its own run, unknown does not guess PID; cross-restart scratch has a total budget and diagnostics, and PC history is not cleared |
| Unpacking/dump/trace and original MCP tools | service.sendCmd single Runtime gateway; existing Host analysis services retained | Real write classification and controller; QBDI pages stay on Host, old large JSON/old socket bypasses do not enter new paths |
| Manager | APP scope, connection/authorization, version/module maintenance | Algorithm switches and analysis UI removed; old AIDL transaction numbers retained, new capabilities added |
| Local SDK | TrustedLocalDeviceClient + RuntimeController/RuntimeBulkGrant | Shares DeviceOperations with USB/LAN; callable without desktop Host; no phone HTTP/MCP/database |
| Retired channels | No compatibility entry; old Host switches, Agent TCP/POP, and standalone workbench source have been deleted | Only current Device Runtime retained; when a capability is unsupported, fail explicitly without switching channels |

## Real boundaries

- Control is exclusive per process; Hook slot pointer ownership is not treated as caller identity. raw Agent token is only in Device memory; USB management credentials do not prove a natural person/AI on the PC.
- Valid rejected operations also have a non-replayable tombstone; unknown is not replayed and is not whitewashed by timeout. Strictly increasing sequence numbers allow non-reusable holes; recover observes both controller/resource versions.
- Agent journal is a bounded 128-record source; overwrite must be visible; PC committed cursor and records are in the same transaction. Browser cache is not the sole source of truth.
- Host HTTP/data directory is for trusted local machine/trusted network; do not expose to untrusted public network. Phone authorization, Host operator role, and browser same-origin restrictions are not the same boundary.
- Old USB history retains its original partition and is not secretly relabeled as a new installation deviceId; it can be read by original scope, and history with unclear identity is not mixed into the current session.
- Evidence for Windows, protocol fixtures, and one connected phone is recorded separately; a second offline device cannot be written up as dual-device testing. Performance test scale/read bytes/loss interval are reported honestly.
- This round is a local delivery; public Release/PyPI publication is not a side effect that happens silently.
