> Phase history: this document is the M1 frozen contract and does not represent the current default build/read-only restrictions or compatibility policy. The current Runtime/controller/bulk has evolved; current constraints are in AGENTS.md's Current-only architecture, the current source contracts, and docs/PROGRESS.md. Do not use this page to restore experimental switches, old TCP/POP, or old client compatibility.

# M1 capability contract (version 2, D06 safety narrowing, 2026-11-28)

This version is read-only; write capability and consuming event reads are not delivered. `compat_probe` actually dlopens a library, and has been jointly removed from M1 by all three parties; removal does not change old PC handler semantics. Read-only does not mean zero-allocation/zero-JNI attach; limits on quantity, frames, and time still apply.

## 1. Agent local adapter

- Explicit CMake option `ADH_AGENT_LOCAL_RUNTIME=ON`; default OFF, and default compatible behavior is unchanged. This phase is enabled only in controlled isolated builds, without modifying the loader or global property.
- abstract UNIX socket: `adh.runtime.<pid>.<starttimeTicks>`. Root SO_PEERCRED only, at most 1 local execution connection; a new handshake waits up to 250ms for the old serve to really finish, rejects if not finished, and does not replay; the device service must also verify the peer PID/UID matches the selected process.
- Frames follow the Agent format: 4-byte BE JSON payload length + 1-byte type=1 + UTF-8 JSON. Request limit 64KiB, response limit 768KiB. Over-limit/invalid type/invalid identity/incomplete frames must not be truncated into success. Frame I/O timeout and busy state are bounded; 5 seconds is not a hard deadline for handler execution, and closing the socket does not equal stopping kernel/JNI execution.
- Local and old Host share the same real single dispatcher; commands with shared state are serialized. The Host global send lock must not block local replies indefinitely. Local does not redirect the capture sender.
- First frame: `{t:"runtimeHello",protocol:"adh.runtime/1",package,process,pid,uid,starttimeTicks,agentInstanceId,readOps,limits}`. agentInstanceId is a random 16-byte, 32 lowercase hex digits per Agent instance, not replaced by PID.
- Request: `{t:"cmd",id,op,...args,target:{package,process,pid,uid,starttimeTicks,agentInstanceId}}`. target must exactly match hello; args must not override reserved fields such as t/id/op/target. Do not rely on loose substring parsing that lets nested fields override dispatch.
- The sole frozen readOps set: `ping,maps,read,list_dir,read_file`. No generic action state method is opened, especially no write, Hook modification, java_capture, capture_methods, capture_start/stop/drain, qbdi_read(release).

## 2. Device capability service

Continue using `adh.device/1`; no new phone MCP.

New READ:
- `agent.routes`, params=`{package}`. Must be an explicitly allowed APP; only discovers processes on this device that are real/have the local entry enabled, returns target description and limits; empty result/not enabled must not masquerade as connected.
- `agent.request.read`, params=`{target:{deviceId,bootId,package,process,pid,uid,starttimeTicks,agentInstanceId},op,args}`. Every target field is required, deviceId/bootId equal the authenticated device; before/after /proc proof, package ownership, scope, peer, and Agent instance must all match.

M1 does not register or advertise `agent.request.write`. Unsupported Agent operations must be rejected before dispatch; the Agent and Device two-sided whitelist is a trust boundary, not a way for Host to duplicate business orchestration.

The trusted local SDK goes through existing device service authentication and DeviceOperations requests without desktop Host dependency; remote requests enter the same implementation. High-frequency events/large dumps are not transmitted as unbounded MCP JSON results.

## 3. Desktop access

Host reuses existing MCP `devices(action=call)` → deviceAction → Devices.call → DeviceRpcClient. CLI continues to be a stdio proxy to Host. Add strongly typed target validation and documentation, and do not write another Python orchestration layer or start another MCP service. Host retains existing CAS/epoch/unknown semantics, decides availability from device-advertised capabilities, and does not fall back automatically.

## 4. M2/M3 prerequisites

Write interfaces can be added only after Agent-level controller lease, old Host write fence, unconfirmed state after disconnect, and precise resource cleanup are acceptable. A single-command mutex is not an owner; root is not a license to replay unknown writes either. Event consumers must have an independent lease or non-consuming cursor and must not forward capture_drain to steal existing Host records.

## 5. Cold review fixes (D06)

The new channel does not open got_enum/search/scan_magic/art_dexfiles: these existing complex engines involve ELF metadata, full-memory scans, or target VM locks, and transport timeout cannot be treated as canceling execution. Old PC handlers and capability lists are retained.

Local read_file/list_dir only support ordinary local data files/directories: fixed inode, type, and filesystem checks; reject final symlinks, FIFO, device, proc/sysfs/FUSE/NFS, etc. Read limit 256KiB, directory limit 256 entries, truncated is truthfully annotated; the cooperative budget is not a hard syscall preemption. These two handlers without shared command state do not hold the Host global command lock. maps/read still depend on the target/kernel, and no hard execution deadline under a malicious kernel, long page faults, or mapping locks is promised; there is no automatic retry.

Identity uses real /proc/self/cmdline as process. Explicit package must match the real base; when compatible with the complete nice_name passed by the existing loader, it must match the complete real process byte for byte; a subprocess cannot masquerade as the main process.

Text frames are strict UTF-8 JSON, and Device must not replace invalid encoding and then claim success. The local ordinary read set is separate from the dedicated event extension in EVENTS.md; payload text truncation/invalid encoding fields are per the actual serializer, and binary content is still preserved as original hex/base64.
