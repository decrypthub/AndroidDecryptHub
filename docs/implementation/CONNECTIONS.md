# Connections: phone LAN enabled, computer connects directly by IP + port

> Current main implementation; explicit user decision of 2026-11-30: **no computer pairing, pairing code, or computer approval, and no USB/ADB requirement.** The matching Host and Binder 24 Manager / Device Daemon must be updated together; the old pairing protocol in public v2.1.1 is not kept as a compatibility entry point. Updating current source / test phone is not the same as a published GitHub Release.

The current matching release is v3.6.0 (Agent-First, Binder 24, `adh.device/1` `lan-open`, CLI `android-decrypt-hub 0.9.0`); version and package SHA-256 values are in the [v3.6.0 notes](../RELEASE_3.6.0.md) and the delivery manifest. Offline / build verification does not claim that this round connected a user's phone or was formally released.

## 1. The only steps for a normal connection

1. Install the module and matching Manager locally on the phone, and enable **LAN debugging** on a mutually reachable trusted LAN. The first time it is enabled, the confirmation is about the open network risk, not approval of a particular computer. Default is off.
2. The phone shows the actual interface IPv4, port, and interface; for example `192.168.1.217:8762`. `0.0.0.0` is only the bind address, not the address the computer connects to.
3. Start the matching Host on the computer, then use the published `adh` CLI:

```bash
adh connect 127.0.0.1:8088
adh run devices --arguments '{"action":"connect","transport":"lan","address":"192.168.1.217","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

Do not pass deviceId, a computer public key, password, or authorization code. CLI queued/running only means queued; poll the original operation until `state=succeeded` and a LAN connectionId is returned — that is what means the connection completed. The phone can copy the same computer connection command; do not point the CLI's `--endpoint` at the phone.

4. Closing the phone switch stops the listener and closes existing control/data connections; after enabling again the computer must explicitly reconnect. Connection recovery does not replay old business operations or take over an APP controller.

USB remains an optional install/forward adapter, not a prerequisite for LAN and not a fallback after failure. A pure-LAN Host can set `ADH_LAN_ONLY=1`, which disables the ADB watcher, ADB server TCP dialing, and the ADB adapter; removing `adb.exe` alone is not sufficient proof, because the Host's ADB implementation connects to the server socket directly.

## 2. Addresses and call chain

```text
AI / MCP client / adh CLI ── HTTP/MCP/WS ── computer Host :8088
                                           │ numeric IP + port / TLS
                                    phone Device Daemon :8762 (enabled by user)
                                           │ root-verified local UDS
                                    libadh_agent.so inside the APP
```

The phone home screen only shows module and device status and no longer shows computer CLI commands or the computer loopback address; connection information lives in [ConnectionScreen](../../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt), which shows the phone's real IP + port and the matching direct-connect command. `adh connect 127.0.0.1:8088` is only a documentation step for CLI → Host on the same computer, not the phone access address; do not just replace 127 with the phone IP. Listener failure, no IPv4 obtained, and network unreachable each show the real error; do not silently change networking or depend on wireless ADB.

The UI state reads "LAN debugging on / off" and does not show TLS/listening terms. That state only says whether the phone endpoint is open, not that a computer has connected; do not pass off the switch state as a connection.

## 3. Trust boundary: open debugging, not pretend strong authentication

- **Once enabled, any device that can reach the port can debug the phone.** There is no per-computer permission or revocation; turning the switch off is how the network entry is closed. Enable it only on a trusted network; never expose it directly to the public internet.
- TLS remains for transport encryption. First contact by IP + port learns the installation identity directly and is not independent proof that the peer is trusted; do not advertise resistance to first-contact man-in-the-middle attacks. Reconnection with an explicit deviceId and separate bulk connections keep full generation checks of installation identity / boot / daemon / APP, preventing reuse of an old handle against another target.
- The random `lanOwner` in the Host is a public connection-correlation label, not a password, public-key identity, or computer authorization; each Device stream still has an independent sessionId for controller/data ticket isolation. A new Host does not generate `device-client.json`.
- USB local token / kernel UID, Manager Binder UID / package / signature verification, and the Agent's root local UDS verification remain: these are local process boundaries, not a new computer approval step.
- Old `pairings.json`, old Host keys, and historical operations are kept as original data; **new code does not load or use them for authorization**, does not migrate or compat-retry. The new capability catalogue has no `pairings.*`, and tools have no `pair`/`pair_lan`.

## 4. Write protection still exists

The Host operation versions, device/APP lock scope, Device CAS / target generation / execution budget / ledger reservation, and the Agent controller fence at the final resource location (see [state and operations topic](STATE_AND_OPERATIONS.md)) are unchanged.

Reading capture snapshots does not need a controller. Different devices/APPs do not lock each other by mistake; conflicting writes to the same target still need coordination. Listener generations are checked at every dispatch and at the Device write lock position, preventing queued connections after shutdown from gaining access. An effect that has already started cannot be declared cancelled just because the connection dropped.

An `unknown` caused by disconnect or a lost ACK keeps the original operationId and only queries the original receipt; it is never automatically re-sent and never reclassified as success just because the state matches. Explicit recovery still requires the original human confirmation and version conditions. Connect/disconnect are connection-lifecycle (`connectionOnly`) analysis operations in the Host; they do not take business write locks and do not require human takeover because of an old APP/Host pause, and Device writes are forbidden in that context. Normal direct connect needs no operator credential; dangerous writes go through the existing Host operation layer.

## 5. Implementation and verification entry points

| Responsibility | Source | Check |
|---|---|---|
| Phone switch / listener / closing all streams | [DeviceNetwork](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceNetwork.kt) | [DeviceNetworkTest](../../device/daemon/src/test/java/com/adh/daemon/device/DeviceNetworkTest.kt) |
| Pairing-free hello, original write entry | [DeviceRpcSession](../../device/daemon/src/main/java/com/adh/daemon/device/DeviceRpcSession.kt) · [DevicePrincipal](../../device/daemon/src/main/java/com/adh/daemon/device/DevicePrincipal.kt) | [DevicePrincipalTest](../../device/daemon/src/test/java/com/adh/daemon/device/DevicePrincipalTest.kt) |
| IP/port first connect, separate data connection | [Devices.connectLan](../../daemon/src/devices.ts) · [LanDeviceTransport](../../daemon/src/transport/lan_device.ts) | [device_lan](../../daemon/test/device_lan.test.ts) · [public entry](../../daemon/test/device_lan_entrypoints.test.ts) |
| Phone actual endpoint / copyable command | [ConnectionScreen](../../device/manager/src/main/java/com/adh/manager/ui/connection/ConnectionScreen.kt) · [LanConnectionCommand](../../device/manager/src/main/java/com/adh/manager/data/LanConnectionCommand.kt) | [command test](../../device/manager/src/test/java/com/adh/manager/data/LanConnectionCommandTest.kt) |

Targeted tests cover a fresh Host, no computer key / registration file, control and DATA disconnects after shutdown, wrong device / plaintext port, old APIs absent, unknown no-replay after a lost ACK, CAS, and invalid controller handle rejection. The background read-only [RuntimeEventReceiver.start](../../daemon/src/runtime_event_receiver.ts) retains the previous fix: it does not inherit a completed parent operation's deadline, and the foreground / write fence remains closed.

Physical-device evidence, original / modified / rollback results are in [progress](../PROGRESS.md). Scope is real Wi-Fi on a dedicated PGP110 / API 35 and our own normal sandbox; ADB is only used for QA installation / local phone operations, while the Host's connection and business RPC are native wireless, with a rejecting ADB socket counter. `libadh_agent.so` did not change; do not pass off the ordinary bundled-Agent sandbox as acceptance for the new global Zygisk injection release. IPv6-only and other ROMs are not promised on physical devices.
