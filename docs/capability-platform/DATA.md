# M3 independent data plane and durable recovery (2026-11-28)

Implementation contract for this round; unimplemented items cannot be advertised. The phone keeps only a bounded transport window, not an analysis database; the PC is the sole business location for log/index/analysis/artifact persistence.

## Channels

Agent uses an independent `adh.bulk.<pid>.<starttimeTicks>` abstract UDS, with root peer and full target proof same as the control plane; it does not contend for the control connection's single active slot, and large reads cannot starve control. bulk hello/requests reuse bounded frames, protocol `adh.bulk/1`. Device provides bounded bulk methods on a second independently authenticated RPC connection without adding an unauthenticated LAN port; USB/TLS still use the same installation key pin, challenge, and current grant verification. Scope, target generation, and permissions are rechecked per frame/page.

Device methods: READ `agent.bulk.events`, `agent.bulk.read` (explicit negotiation for actually supported source such as memory/file/trace); when an effect needs to prepare a fixed FD/trace, use WRITE prepare; release/POP must not be hidden in a read. An unimplemented source returns unsupported without guessing a fallback. The control plane returns only descriptor / bounded summary; MCP does not carry unbounded dump/trace JSON.

Each chunk is at most 64 KiB raw bytes; at most one page in-flight per stream, with fixed upper limits on Device forwarding/Host queued bytes. Canceling bulk is not equal to canceling or clearing an unknown control write. transfer binds full target, real caller, fixed source version/offset/length; file must fix FD/inode, be a regular file, and reject symlink/device/FIFO/proc/sys; memory reads explicitly state live non-atomic snapshot. trace reads do not delete the shared trace; explicit owner release is accounted separately.

## Events and cursor

Agent has one 128-slot bounded journal, producer try-lock/bounded copy, never blocking the target. The M1 16-slot observation semantics can be a projection of the latest 16 entries of the same journal, continuing maxPage 8, without keeping two full sets. bulk still has at most 8 records per page with a total byte cap; each record has seq/kind/payload, and source is the full Agent generation.

bulk pages use the verified M1 partition semantics: afterSeq/nextSeq/headSeq/oldestSeq are canonical uint64 strings; records and gaps exactly cover `(after,next]`, and `more`, busy/overwritten are explicit. Each consumer holds its own cursor without shared POP; no reader cleans another party's data. Loss of data outside the window must be a gap; do not claim lossless infinite offline.

Host pull interval adapts to whether there is backlog (about 50ms when active, bounded backoff when idle), with one page in-flight per source; new data is broadcast only after durable COMMIT, avoiding UI confirmation earlier than disk persistence. Disk failure does not advance the committed cursor and does not accumulate unbounded backlog; control can still complete.

## PC durable transactions

The unique source key is deviceId + bootId + agentInstanceId, storing package/process/pid/starttime evidence. The unique event key is source+seq; same seq with different payload hash is SOURCE_CONFLICT and is never silently overwritten. A single SQLite transaction completes: validate page → insert events/gaps → update durable cursor → COMMIT. Only after success does the next page carry the new afterSeq; crashes before/after commit both reconnect and deduplicate using the durable cursor.

Projection between original captures history and new event ingest must be atomically or idempotently related; a committed cursor must not permanently miss UI data. source restart creates a new source and does not mix seq; clearing the current board has an independent persistent generation, does not delete another APP/device's data, and old replay is not allowed to resurrect cleared records.

Large artifacts use temporary files, incremental offset/sha, fsync+rename; checkpoint only advances persisted offset. The final return is artifact path/hash/size/target/completeness; short reads, missing blocks, and over-budget fail truthfully, not success merely because a file exists.

## Old data and verification

Preserve existing SQLite/JSONL original bytes. Startup uses a bounded reverse/tail reader to recover the most recent bounded complete lines, not `readFileSync(981MB).split`; full import/export uses streaming checkpoint with explicit handling of UTF-8 and partial tails. prepare statements cache and transaction batching must not degrade fsync/drop failed data for performance.

Verify two consumers, duplicate/out-of-order/large uint64, gap/source restart, kill before/after commit, disk full, backpressure and control concurrency, 100k-entry history, and 981MB-scale recovery; record RSS/time and original data preservation. Physical-device confirmation verifies the currently mapped ELF and new channel are used; mock interfaces cannot masquerade as actual product paths.


## Device implementation conformance (2026-11-28)

Agent wire requests retain t=cmd,id,op,target (six Runtime fields). bulkHello is adh.bulk/1 with the same six identity fields and limits. Raw chunks are <=65536 bytes; base64 file/memory wire frames are <=98304 bytes. Events wire pages remain <=65536 bytes and <=8 records. Runtime's actual bulk.sources decides which source is available; absent source fails explicitly, without control/TCP/ADB fallback.

| Device READ method | Exact params | Result |
|---|---|---|
| agent.bulk.events | {target,afterSeq:uint64string,limit:1..8} | {target,protocol:"adh.bulk/1",response:events_read cmdResult,ok,stateRevision} |
| agent.bulk.read memory | {target,source:"memory",addr:hex,size:1..65536} | response {op:"bulk_read",source:"memory",b64,read,complete,consistency:"live-nonatomic"} |
| agent.bulk.authorize (BASE CONTROL) | {target,handle,source:"file",transferId:64hex} OR {target,handle,source:"trace",traceId:uint64string} | {target,dataTicket:64hex,expiresInMs:30000,maxBytes:16777216,stateRevision} |
| agent.bulk.read file (DATA) | {target,source:"file",dataTicket,transferId,offset:uint64string,size:1..65536} | response {source:"file",transferId,offset,nextOffset,totalBytes:uint64string,read,complete,eof,consistency:"fixed-inode-live-version-checked",b64} |
| agent.bulk.read trace (DATA) | {target,source:"trace",dataTicket,traceId:uint64string,offset:uint64string,limit:1..128} | response {source:"trace",traceId:number,offset,nextOffset,total:number,insns:[{seq,addr,text}]} (<=33280 wire bytes) |
| rootWatch.authorize (BASE CONTROL) | {id,inspect?:boolean} | {id,dataTicket:64hex,expiresInMs:30000,maxBytes:16777216,stateRevision} |
| rootWatch.read (DATA) | {id,ticket:dataTicket,afterSeq,limit:1..32} | bounded raw collector page and original frozen target; no classification/symbolization |

Every data connection performs normal USB-token or LAN challenge authentication and installation key pinning; a ticket is never authentication. Authorization validates an existing held base handle, actual controller epoch, read+write grant and complete target. A random ticket binds stable authenticated subject, base server session, full target/source ID/epoch, 30-second TTL and 16MiB budget. First use binds one data server session; another session/source/subject is rejected. Each page checks current grants, APP permission, process/Agent/socket generation and original controller lease before/after I/O. Base disconnect/revoke/release/recovery invalidates delegation. Re-authorizing READ is allowed after expiry; re-running an effect prepare is never an implicit recovery.

File prepare is a real generic controlled WRITE bulk_prepare args {source:"file",path:absolute}, returning transferId,size,inode,device,expiresInMs,maxChunkBytes. Closing it is a real WRITE bulk_release args {transferId}. Trace recording is the existing WRITE qbdi_trace, and trace release is existing WRITE qbdi_read args {traceId:number,release:"true"}; no destructive POP is hidden in READ.

DeviceRpcSession selects a plane once. Agent bulk events/read, rootWatch.read, files.list/read and catalog/icon/metadata are DATA; authorizations, controller/status and effects are CONTROL. device.info/capabilities/state are neutral. Mixing planes fails BULK_CONNECTION_REQUIRED. The caller obtains the target/authorization on base and creates a second fully authenticated connection; the base opaque controller handle is not re-owned by that data session.

Root collector tickets bind immutable run ID/source, actual principal and base session. Retained completed samples keep their original process generation after target exit, but current grant/APP permission and package UID attribution are rechecked. stop only touches the existing private run nonce, remains an explicitly recorded unknown-quarantine reduction, and never clears the original unknown or signals a reusable PID.
