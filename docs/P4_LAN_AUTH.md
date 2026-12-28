# P4: LAN, Pairing, TLS, Authorization Revocation, and Disconnect Reconciliation (2026-11-16)

> 2026-11-30 current connection policy: after explicit phone enable, direct IP + port connection, with no desktop pairing code/approval/public key enrollment, and also not depending on ADB; old authorization content is historical only. Current entry see [Connection Topic](implementation/CONNECTIONS.md). Target generation, necessary write protection and unknown no-replay are preserved.

> Historical phase note: the "USB first-pairing prerequisite" here has been replaced by main-repo phone one-time-code pairing; current flow/permissions/acceptance see [Connection Topic](implementation/CONNECTIONS.md). The early un-migrated capability matrix is also not the current capability catalog.


> **2026-11-29 editorial note: historical slice**. This document's "not migrated/not implemented" list is outdated—agent routing/controller/bulk/files/runtime diagnostics/rootWatch/early+hook-plan cache have migrated into the Device capability domain, and `host.get/host.set` have been retired. Current capability source of truth: `capabilities()` in `device/daemon/.../DeviceOperations.kt`. The body is retained as 2026-11-16 round evidence.


P4 adds a TLS stream on top of P3 installation identity and `adh.device/1`. USB and LAN enter the same dispatcher, device business service, persistent revision and operation log, without establishing a second analysis pipeline. AI continues autonomous execution by default; human credentials, takeover, pause and version conflicts continue to be handled by the same Host coordinator.

The source is in an independent worktree `feat/adh-p4-lan-20261116`, based on P3 `258e69a`. This round did not deploy to the current instance, start the formal index, execute real ADB, reset reverse/forward, install an APK, start/stop a target, or restart the current analysis service.

LAN requires a companion P4 Host/Device; replacing only one end or static pages is not enough. P4 Host can query the subset advertised by an old device; P3 Host's strict capability validation may reject P4 new capabilities, requiring an explicit upgrade. Existing Binder transaction order/v19 and target agent protocol are unchanged; no on-site upgrade is scheduled this round.

## Modules and Trust Boundaries

| Module | Implementation |
|---|---|
| Device `DeviceTls` | issues an independent TLS certificate with the installation RSA key, public JCA/JSSE API; does not use sun.security.x509 unsupported by Android, does not install a system CA |
| Device `DeviceNetwork` | default-closed, explicitly configured TLS listener, persistent configuration restore, actual listening/port/startupError, bounded connections/threads, closes streams after revocation |
| Device `DevicePairings` | bounded persistent grants, public keys/permissions, revocation tombstone; authorization storage failure closes subsequent authentication and does not discard the corrupt file |
| `DeviceRpcSession` / `DeviceOperations` | USB token and LAN client proof authenticate separately, reusing frames, business, generation/CAS, dedup and logs; permissions are checked inside the domain lock before each dispatch |
| Host `device_client_identity.ts` | generates the local RSA client key on explicit pairing; exclusive publish after complete write, multiple Hosts cannot overwrite each other; no auto rebuild on corruption |
| Host `transport/device_transport.ts` / `lan_device.ts` | unified authenticated connection interface, TLS identity pinning, challenge proof; no ADB calls or auto reconnect/replay |
| Host `Devices` / `device_host` | USB/LAN merge to the same deviceId, explicit connection selection, pairing/adopting an observed grant, reconciliation evidence persisted; public MCP/REST/CLI entries shared |
| Host `operations` / `task_store` / workbench | narrow connection recovery/security contraction, multiple unknowns, reconciliation history, version confirmation invalidation and result download |

The phone still only has device control and bounded coordination records, with no HTTP/MCP, database, disassembly, index or AI workflow. Device TLS certificate, Host client proof, Manager APK signature and user-imported system CA are four different uses and are not substitutes for each other.

## Pairing and TLS

Uses **trusted USB first enrollment**, not automatic trust on an unauthenticated network:

1. Via P3's verified USB connection, Host obtains the stable deviceId/identity public key fingerprint. USB bootstrap token is only used for local UDS; LAN rejects usb-token authentication.
2. `devices action=pair` generates/reads the Host private key, and submits the public key and explicit permissions to device `pairings.grant`. Returns grantId, clientId, public permissions; the private key never enters tool params, tasks, device cache or responses. Default `read,write`; explicitly add `manage` when remote management is needed.
3. Device `lan.configure` explicitly enables numeric address and port, production default port 8762; factory config enabled=false. Tests only run on 127.0.0.1 random ports. After saving enabled=true, a new Device Daemon start restores it; failure reports LAN_START_FAILED/listening=false, and USB remains queryable.
4. Host `connect transport=lan` specifies the paired deviceId and numeric address/port. After the first success it saves the "previously verified endpoint"; afterward address/port can be omitted, but explicit connect is still required—no auto-dial at startup.

TLS only allows 1.2/1.3, TLS 1.3 AEAD or ECDHE-RSA GCM/ChaCha20 suites. Host does not use public CA/hostname trust for the self-signed installation certificate; it must check **SPKI SHA-256 pin, self-signed verification and certificate validity** before sending any RPC or client proof. Wrong device, plaintext or identity change all fail, with no fallback to non-TLS. Rationale see [JSSE reference](https://docs.oracle.com/en/java/javase/17/security/java-secure-socket-extension-jsse-reference-guide.html) and [Node TLS API](https://nodejs.org/api/tls.html); the TLS certificate will not be trusted just because the user imported another CA on the system certificate page.

After TLS is established, first execute `device.challenge`; the device sends one 256-bit random challenge per stream. Host signs the UTF-8 bytes of the following JSON array with its own RSA private key as the device.hello client-signature:

```text
["adh.device/1", "lan-auth/1", deviceId, bootId, daemonInstanceId,
 serverChallenge, clientNonce, helloRequestId, clientId, grantId]
```

The device checks grant validity, clientId, public key signature and the whole challenge. The original P3 device-signed hello still binds nonce, generations and capabilities. Old challenges or another grant's proof cannot be replayed; initial authentication is time-limited, and idle connections also have a read timeout. This is server-side TLS identity authentication plus application-layer public key authentication; it does not claim to use mTLS client certificates.

Device identity is still installation identity, not hardware attestation. Copying the entire installation private key directory cannot be proven to be another piece of hardware by this protocol; P3's dual-active generation conflict rejection is retained.

## Permissions and Revocation

| Permission | Capability |
|---|---|
| `read` | identity/info/state, normal capabilities, modules, scope, apps/processes/certs/Host address, operation results and reconciliation |
| `write` | scope patch/replace, third-party process control, CA save/delete, Host address modification; still requires Host and device state version |
| `manage` | pairing list/authorize/revoke, LAN configuration and device unknown manual reconciliation; does not automatically gain write |

Every grant requires at least read. USB is a management channel verified via root bootstrap; LAN's signed capability table is filtered by grant, and unauthorized methods are listed in deniedMethods. Host returns PERMISSION_DENIED, and the device rechecks within the same domain lock; authorization cannot be bypassed via old hello, old connectionId or replaying operation IDs.

`pairings.revoke` must be given an explicit grantId. It first persists revokedAt, then closes that grant's existing streams; subsequent authentication and dispatch are both rejected. Revocation records are kept and restart does not restore authorization. Re-registering the same client requires a new grantId; old revocation records are not turned back to valid. It does not promise retracting already dispatched methods or cancelling Android system calls midway.

Revoking yourself from the current LAN stream, or closing the current LAN listener, cuts the response first: Host stays unknown and cannot forge "received success confirmation". You can query the device operation log from another still-authorized connection/USB. When a pairing response or Host save is unconfirmed, likewise query first; `devices pair grantId=<observed ID>` checks via verified USB that the grant really belongs to this machine's key and is not revoked, then saves the Host registration without duplicating authorization.

Permissions are device-authoritative. The pairing in the Host list is a **cached registration** and does not prove current authorization; every LAN request is rechecked. Losing or corrupting the Host private key does not automatically swap a key to continue connecting; it must be re-registered via a trusted path. Device pairings limit is 256 entries/512 KiB, including revocation history, with no automatic cleanup or online archiving.

## USB/LAN Capability Parity Matrix

The table below targets the new device RPC; when permissions are sufficient both transports call the same implementation.

| Capability | USB | LAN | Evidence/Limitations |
|---|---|---|---|
| Device/module/app/process queries | supported | supported | queryable without a target agent too; process completeness as actually returned |
| scope get/patch/replace | supported | supported | same scopeRevision, device revision, full policy preservation; no auto restart |
| Third-party process open/stop/restart | supported | supported | same PID/UID/starttimeTicks check; real Android effect untested this round |
| User CA list/save/delete | supported | supported | same business, pendingReboot; no remote restart; real mounting untested |
| Host endpoint | supported | supported | atomic save, does not force existing targets to reconnect |
| operations get/reconcile/resolve | supported | supported | resolve still requires human identity; LAN also needs manage |
| LAN configuration, grant management/revocation | supported | supported | LAN needs manage; Host pair simplified entry requires trusted USB |
| agent Hook/memory/active call/trace/dump | unsupported | unsupported | old agent channel not migrated into the device identity domain |
| runtime diagnostics/fs/root helper | unsupported | unsupported | old ADB-only path not migrated; not disguised as a LAN capability |
| bulk, auto routing/retry, broadcast discovery, USB-less first pairing | unsupported | unsupported | does not manufacture partial success or implicit substitution |

USB/LAN for the same deviceId occupies only one device entry, and each connection has its own connectionId. Multiple live connections must be explicitly selected; no write switches paths automatically because a connection disconnected. New Device Daemon does not change the attribution of old target agents; old sessions remain legacy/unverified.

`devices call` on an unknown method returns UNSUPPORTED_METHOD, and a known unimplemented capability returns CAPABILITY_UNSUPPORTED. Attaching deviceId, connectionId or transport=lan to old MCP/REST capabilities returns UNSUPPORTED_DEVICE_ROUTING, preventing old tools from ignoring device selection and continuing via ADB. Existing tools calling old sessions remain an explicit legacy path; this cannot be used to claim device-domain LAN parity.

`discover transport=lan` only lists already verified endpoints, explicitly marked last-known/not-probed; it does not scan the network or claim online status. list is also a cached view; only connect and live info establish/query an authenticated connection.

## Disconnects, Timeouts, and Reconciliation

P3's persistent operationId reservation, content fingerprint, generation and revision are retained: the same device operation ID cannot re-dispatch another intent; restart recovers running as unknown. LAN adds no automatic retry, write replay or fake exactly-once guarantee. A crash after reservation and before business may also leave unknown; this does not prove it definitely executed.

- `devices action=reconcile operationIds=[...]` first checks the Host operation really belongs to the selected device, then queries via device read-only `operations.reconcile`, up to 100 IDs. The result set must correspond exactly to the request; a wrong device or nonconforming result does not attach evidence.
- Reconciliation is saved as a Host analysis operation result and attaches each piece of device evidence to the original operation. The most recent 8 index entries are persisted; old files are not automatically deleted; follows the original result 8 MiB omission policy. Updates task metadata version, **does not modify the original terminal state, does not clear isolation, does not resume the task**.
- The device returns succeeded/failed/unknown or found=false. found=false is explicitly not "proof it was not sent", and even less is it permission for automatic retry. On a new boot, old boot's persistent records can still be read.
- connect/disconnect after network interruption uses the static connectionOnly classification: still constrained by Host CAS, human control and serial coordination, but allowed under unknown to recover the query channel; this context forbids dispatching device modifications.
- Revoking authorization, or closing LAN with explicit enabled=false, is securityOnly contraction and can execute under unknown; the context refuses swapping it for enabling LAN or other writes, and the device also separately enforces the same restriction. Normal writes remain isolated and cannot bypass via forged request markers.
- The same scope may have multiple unknowns due to the original operation and its own revocation. Host keeps all IDs, and a new unknown advances the control version; manual reconciliation must be based on the current version, cover all displayed unknown operations, and a still-waiting Host handler cannot clear isolation. Reconciliation keeps each original unknown; the task only becomes paused and is not automatically replayed or resumed.

The workbench adds cached device scope selection, a multiple-unknown record entry, and reconciliation evidence preview/download; a version change clears already-checked manual confirmations. Evidence is displayed as plain text; target strings are not interpreted as HTML.

## Public Call Sequence

All writes continue to use Host `_operation.expectedRevision/controlEpoch/hostEpoch`, obtained via existing `adh run` Host snapshot/submit; device bootId, daemonInstanceId and expectedDeviceRevision must come from this observation, and must not secretly refresh the old intent at submit time.

1. `devices discover transport=adb`, then `connect transport=adb serial=... transportId=...`.
2. Query device.state, `call method=lan.configure params={enabled:true,address:"0.0.0.0",port:8762}`.
3. Query the new stateRevision, `pair deviceId=... connectionId=<USB> permissions=["read","write","manage"]`. When minimal permissions are needed, give only what is required.
4. `connect transport=lan deviceId=... address=<phone LAN IP> port=8762`. If USB is still online, subsequent calls explicitly use the LAN connectionId; once ready, disconnect your own USB RPC connection, then unplug USB. Does not change the original analysis channel's reverse.
5. After disconnect, explicitly recover the connection, `reconcile deviceId=... connectionId=... operationIds=[<Host ID>]`; after checking the actual device result and workbench evidence, a human decides on clearing isolation and the next step.

You can use `adh run devices --arguments '<JSON>'` to submit connect/pair/call; list/info/capabilities use existing call. Reconciliation can likewise use run (Host analysis) or MCP/REST. REST `/api/devices` uses the same action/params and X-Adh-Operation; there is no new CLI business implementation or client package release.

Host adds private `ADH_DATA_DIR/device-client.json`; the device adds `device-rpc/pairings.json`, `lan.json`, `tls-certificate.der.b64`, reusing the P3 root directory and atomic file policy. POSIX private files are 0600; Windows relies on the existing data directory ACL. Backup/migration preserves the client and installation keys; do not copy private keys into logs, tickets or source.

## Isolated Acceptance and Remaining Limitations

Build/acceptance commands follow [P3_DEVICE_DOMAIN.md](P3_DEVICE_DOMAIN.md) offline Gradle tasks, classpath manifest and npm launcher; you must **complete the build before starting the JVM Host tests**, and classpath JARs in use on Windows cannot be replaced at the same time. Tests only use a synthetic backend, temporary data directories and loopback TLS, completely disabling real device operations.

- Host typecheck passed; full **547 passed / 0 failed / 0 skipped**, P3 baseline 538 + P4 new 9. Real Node↔production Kotlin TLS stream verified pairing, channel capability/identity consistency, independent operation after disabling ADB, read-only permission, existing connection revocation and restart persistence, wrong certificate/plaintext/replay rejection, reconciliation and dispatch count = 1 after response loss and device mid-exit, plus MCP/REST/real public Python CLI paths, old routing rejection, and Host concurrent key creation.
- Android JVM **66 passed / 0 failed / 0 skipped**: core 22, daemon 16, Manager 28; Device Daemon debug build and Manager Kotlin compile passed. Only uses an all-zero isolated test pin; artifacts are not released/installed.
- ego-browser random-port acceptance with screenshots viewed: reconciliation keeps the original unknown, HTML as plain text, download complete saved evidence, multiple unknowns shown separately, control version change clears confirmation, manual reconciliation and handback do not automatically resume the task. Browser and this round's fixture have been closed.

**Unverified**: Android JSSE/provider, UDS/SELinux/firewall real-device reachability, real wireless link, real Binder/app start-stop/system CA effect. This round cannot replace dedicated test device pre-release acceptance. When an Android/API difference prevents TLS from starting, it explicitly returns the actual not-listening state, without relaxing identity checks or falling back to plaintext. No-network pairing UI/broadcast discovery, online certificate rotation, grant/log online archiving, bulk and agent/ADB-only capability migration; all remain explicitly unsupported, and advance later per item of evidence.

The current analysis service or real device was not changed; what is delivered is an isolated-verified source commit.
