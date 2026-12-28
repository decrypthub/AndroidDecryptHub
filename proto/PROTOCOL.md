# ADH Agent ↔ Host protocol status (rewritten from code on 2026-11-29)

> Current connection policy (2026-11-30): once the phone explicitly enables it, the computer connects directly by IP + port, with no computer pairing code / approval / public-key enrollment and no ADB dependency; old authorization content is historical only. Current entry points are in the [connections topic](../docs/implementation/CONNECTIONS.md). Target generation, necessary write protection, and unknown-no-replay remain.

> **2026-11-29 note**: the transport system this file previously described — "TCP `8761` + `adb reverse` + agent dials the Host + NDJSON/v2 frames + `hello`/`ack`/`pong`/`sessionId`" — **no longer exists as a whole** (zero matches for `8761` across the repo). After the 2026-11-28 current-only decision: there is no Host-side Agent TCP listener, no POP, and no `adb reverse` business channel.
> The only thing that survived from the old protocol is the **frame format** (`u32 len BE` + `u8 type` + payload, `FRAME_JSON=0x01`).
> For the expanded device runtime contract see the current source (`DeviceOperations.capabilities()`) plus the historical M1 records in `docs/capability-platform/CONTRACT.md` and `DATA.md`;
> this file records only transport-layer facts. Real source: `agent/src/bootstrap/runtime_local.c`, `runtime_control.cpp`,
> `runtime_transfers.c`, `io.c`; Host side `daemon/src/runtime_*.ts`.

## Transport topology

- The agent **listens** on two abstract UDS sockets (it initiates no outbound connections; only kernel-authenticated root broker peers can connect):
  - `adh.runtime.<pid>.<starttimeTicks>` — control channel (`adh.runtime/1`)
  - `adh.bulk.<pid>.<starttimeTicks>` — bulk/event channel (`adh.bulk/1`)
- The Device Daemon dials in after authentication; Host commands/captures are routed to the agent through the authenticated Device channel.
- There is **no direct connection** between the agent and the Host; ADB is only a USB bootstrap/install/forward adapter, not a business channel.

## Frame format (the part that survived)

```text
┌────────────┬────────┬───────────────────────┐
│ u32 len BE │ u8 type│  payload (len bytes)  │
└────────────┴────────┴───────────────────────┘
```

- `len`: payload length in bytes (excluding the 5-byte header), big-endian. `type`: `0x01 FRAME_JSON` (`0x02 FRAME_CAPTURE` reserved).
- Commands and results are both `FRAME_JSON`: `cmd {id, op, ...}` → `cmdResult {id, op, ok, ...}`.

## Control channel (adh.runtime/1)

- First frame agent→peer: `{"t":"runtimeHello","protocol":"adh.runtime/1","agentVer":...,"legacyTcp":false,
  "package":...,"pid":...,"starttimeTicks":...,"agentInstanceId":...,"controller":...,
  "bulk":{"protocol":"adh.bulk/1","socketName":...,"sources":["events","memory","file","trace"]}}`
- Bounded: inbound ≤ 64 KiB, outbound ≤ 768 KiB (`runtime_local.h`); overflow fails loud by closing the connection.
- **D06 local-channel narrowing**: `got_enum`/`search`/`scan_magic`/`art_dexfiles` are rejected directly on the local channel with
  `UNSUPPORTED_OPERATION`; other unauthorized write operations are rejected with `READ_ONLY`. Heavy inspection is a feature of the Host over the authenticated Device path.
- There are no `ack`/`pong`/heartbeat frames or push-style `maps`; `ping`/`maps` are bounded read ops.
- The local channel also has an `events_read` read op (after + limit, 1–8 pages).

## Bulk channel (adh.bulk/1)

- First frame `bulkHello`: `sources:["events","memory","file","trace"]`, limits: request 64 KiB / response 96 KiB /
  event page 64 KiB / chunk 64 KiB / 4 simultaneous connections; paging capacity 128, maxPage 8.
- Large payloads (memory/dump/files) are chunked over this channel; there is no longer the TCP-era "`read` 1 MiB base64 per frame" shape.

## Identity and sessions

- **Process-generation identity**: exact match on `pid` + `uid` + `starttimeTicks` + `agentInstanceId`;
  there is no Host-assigned `sessionId`; PID reuse is a different generation and old credentials are rejected.
- Controller leases (`adh.controller/1`) and the control epoch are described in `docs/capability-platform/CONTRACT.md`;
  writes require holding the control lease, and late writes are not recorded.

## Ports

- adhd HTTP + WebSocket: `8088` (binds `0.0.0.0`; operator write operations require `x-adh-operator-key`).
- ~~Agent TCP `8761`~~ — **does not exist**. MCP goes through the stdio gateway (`adh mcp`); AI clients do not connect to HTTP `/mcp` directly.

## `frame_echo` (protocol self-test, no target knowledge)

Still present: `GET /api/debug/frame_echo` → sends a command frame with `pad` + `tail` sentinels; the agent replies `{recvBytes,tail,padLen}`.
Acceptance: `tools/verify_v21_frame.sh`.
