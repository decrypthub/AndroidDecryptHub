# ADH Agent ↔ Host 协议现状（2026-11-29 按代码重写）

> 2026-11-30 当前连接策略：手机显式开启后 IP＋端口直连，无电脑配对码/审批/公钥登记，也不依赖 ADB；旧授权内容仅为历史。当前入口见 [连接专题](../docs/implementation/CONNECTIONS.md)。目标代际、必要写入保护和 unknown 不重放保留。

> **2026-11-29 校注**：本文件此前描述的「TCP `8761` + `adb reverse` + agent 主动连 Host + NDJSON/v2 帧 +
> `hello`/`ack`/`pong`/`sessionId`」传输体系**已整体不存在**（全仓 `8761` 零匹配）。2026-11-28
> current-only 决策后：无 Host 侧 Agent TCP 监听、无 POP、无 adb reverse 业务通道。
> 唯一从旧协议存活下来的是**帧格式**（`u32 len BE` + `u8 type` + payload，`FRAME_JSON=0x01`）。
> 设备运行时契约的展开描述见 `docs/capability-platform/CONTRACT.md`、`DATA.md`；
> 本文件只记传输层事实。真源代码：`agent/src/bootstrap/runtime_local.c`、`runtime_control.cpp`、
> `runtime_transfers.c`、`io.c`；Host 侧 `daemon/src/runtime_*.ts`。

## 传输拓扑

- agent **listen** 两个抽象 UDS（不发起任何外连；仅内核认证的 root broker 对端可连）：
  - `adh.runtime.<pid>.<starttimeTicks>` — 控制通道（`adh.runtime/1`）
  - `adh.bulk.<pid>.<starttimeTicks>` — bulk/事件通道（`adh.bulk/1`）
- Device Daemon 认证后拨入；Host 的命令/采集经认证 Device 通道路由到 agent。
- agent 与 Host 之间**没有直接连接**；ADB 只是 USB bootstrap/install/forward 适配器，不是业务通道。

## 帧格式（沿用的部分）

```text
┌────────────┬────────┬───────────────────────┐
│ u32 len BE │ u8 type│  payload （len 字节）  │
└────────────┴────────┴───────────────────────┘
```

- `len`：payload 字节数（不含 5 字节头），大端序。`type`：`0x01 FRAME_JSON`（`0x02 FRAME_CAPTURE` 保留）。
- 命令/结果均为 `FRAME_JSON`：`cmd {id, op, ...}` → `cmdResult {id, op, ok, ...}`。

## 控制通道（adh.runtime/1）

- 首帧 agent→peer：`{"t":"runtimeHello","protocol":"adh.runtime/1","agentVer":...,"legacyTcp":false,
  "package":...,"pid":...,"starttimeTicks":...,"agentInstanceId":...,"controller":...,
  "bulk":{"protocol":"adh.bulk/1","socketName":...,"sources":["events","memory","file","trace"]}}`
- 有界：入站 ≤ 64 KiB、出站 ≤ 768 KiB（`runtime_local.h`），超出 fail-loud 关连接。
- **D06 本地通道收窄**：`got_enum`/`search`/`scan_magic`/`art_dexfiles` 在本地通道直接拒绝
  `UNSUPPORTED_OPERATION`；其余未授权写操作拒绝 `READ_ONLY`。重型检查是 Host 经认证 Device 路径的功能。
- 没有 `ack`/`pong`/心跳帧/推送式 `maps`；`ping`/`maps` 是有界读 op。
- 本地通道另有 `events_read` 读 op（after + limit 1–8 页）。

## Bulk 通道（adh.bulk/1）

- 首帧 `bulkHello`：`sources:["events","memory","file","trace"]`，上限：请求 64 KiB / 响应 96 KiB /
  事件页 64 KiB / 分片 64 KiB / 同时连接 4；分页 capacity 128、maxPage 8。
- 大 payload（内存/dump/文件）经此通道分片，不再有「read 每帧 1 MiB base64」的 TCP 时代形态。

## 身份与会话

- **进程代际身份**：`pid` + `uid` + `starttimeTicks` + `agentInstanceId` 精确匹配；
  没有 Host 分配的 `sessionId`，同 pid 重用即不同代际，旧凭证被拒绝。
- controller 租约（`adh.controller/1`）与控制 epoch 见 `docs/capability-platform/CONTRACT.md`；
  写操作需持有控制租约，迟到写不入账。

## 端口

- adhd HTTP + WebSocket：`8088`（绑 `0.0.0.0`；operator 写操作要 `x-adh-operator-key`）。
- ~~Agent TCP `8761`~~ —— **不存在**。MCP 经 stdio 网关（`adh mcp`），AI 客户端不直连 HTTP `/mcp`。

## `frame_echo`（协议自测，无目标知识）

仍在：`GET /api/debug/frame_echo` → 下发带 `pad`+`tail` 哨兵的命令帧，agent 回 `{recvBytes,tail,padLen}`。
验收：`tools/verify_v21_frame.sh`。
