# JD jdgs b5 / b6: current handover (2026-10-23, round 52)

## 1. Current conclusions and delivery scope

**The computation chain has been independently reproduced.** Under the same device/library parameter configuration, b5 and b6 from 13 sets of new oracle calls each match **13/13**
byte-for-byte; in addition, historical complete on-device captures match **12/12** for request lines and **13/13** for signed JSON.
The reproducer uses standard MD5, HMAC-SHA256, and two byte-wise transforms; it does not call the target or query captured outputs during computation.

The scope must be kept clear: **runtime values of the parameters have been obtained, but the initialization/derivation chain has not been fully recovered**.
The 36-byte HMAC key and the two parameter sets for the 16/32-byte transforms come from forensic capture on this machine; this does not justify claiming that all devices and all library versions
share these values. Validation across different requests and multiple historical processes shows that this configuration is stable across requests/processes; it is not cross-device validation.

Local private deliverables (all gitignored; **do not commit or publish the contents**):

- `dumps/jdgs-b5/reproduce.mjs`: pure offline calculator; the CLI accepts a profile JSON + raw message file.
- `dumps/jdgs-b5/profile.json`: local parameter configuration, contains keys; must be kept separate from the code.
- `dumps/jdgs-b5/validation.json`: 13 sets of controlled calls and recomputation results.
- `dumps/jdgs-b5/historical-validation.json`: match/missing-pair statistics for historical captures.
- `adhd-data/_verify/codex_*.mjs/json`: this round's experiments and raw evidence; not product code.

## 2. Measured formula

Let `T_n(v)[i] = ((v[i] + A_n[i]) mod 256) XOR B_n[i]`.
`A_16/B_16` and `A_32/B_32` are different parameter arrays; do not mix them.

```
H = MD5(message)                       // 16 raw bytes, not hex text
P = T_16(H)                           // 16 raw bytes
Q = HMAC_SHA256(K, P)                  // K is the 36-byte raw key for this path
result = lowercase_hex(T_32(Q))        // 64 hex characters

b5 = result(raw request-line bytes)
b6 = result(raw bytes of the signed JSON without b6)
```

For b6, the JSON order, case, whitespace, and encoding are all part of the input. This round verified this forensically against the JSON
actually fed into MD5 by the target; the new oracle's JSON order is `b1,b2,b3,b4,b5,b7`, with no whitespace.
**The old conclusion “b6 = md5(JSON)” is wrong**: that is the output of an intermediate primitive, not the final b6.

The 13 validation sets include 8 different requests, one repeated request, and cases that individually change only the eid independent parameter, e5, uuid, and the second parameter.
When the above independent parameters are changed while the request-line bytes stay unchanged, b5 does not change; **the earlier change of both the eid parameter and the request line's `eid=`, cannot prove that the two
separately enter the preimage**. Current evidence supports that on this path b5 uses the request line directly as the message; this cannot be extended into a claim about all entry points.

Historical evidence:

| Capture | Full request line → b5 | Full signed JSON → b6 | Limitation |
|---|---|---|---|
| `b5full.json`, old pid 434 | 12/12 | 13/13 | exact match with encoder records on the same tid |
| `hash_out.json`, old pid 32041 | request line truncated, not included | 6/6 | do not draw negative conclusions from truncated input |
| `b5after.json`, old pid 6228 | 6 entries have exact matches | 6 entries have exact matches | the other 4 complete inputs have no pairable encoder records; cannot be counted as algorithm mismatch |

## 3. Evidence chain that found it

1. `native_hook` observes the MD5 boundary, HMAC boundary, and hex encoder; aligned using `(pid, tid, hookId, seq)`.
2. errno 13 for `perf_event_open` in the app domain does not mean it is also unavailable in the root domain.
   This round, under **SELinux Enforcing**, real writes were successfully observed from an independent root process without lowering the security policy.
3. The data watchpoint located `libjdg+0xff40c: strb w9,[x8]`. Two program segments alternately write the same byte; the first 8 bytes of the final write
   match the corresponding b5/b6 **8/8**.
4. `PERF_SAMPLE_REGS_USER` + `PERF_SAMPLE_STACK_USER` provide the registers and thread stack that the kernel saved at the event.
   Three 32-byte materials in the stack, after byte addition, mod 256, and XOR, match b5 **32/32**; after changing requests, the two parameter sets remain unchanged.
5. `libjdg+0x8b408` is a six-argument HMAC wrapper entry: key/keyLen, message/messageLen, out/outLen.
   On this path, keyLen=36 and messageLen=16 were observed respectively; standard HMAC-SHA256 matches the actual arguments and output of that occurrence exactly.
6. A separate watchpoint was set on the 16-byte HMAC input; the raw message in the kernel stack is exactly the same occurrence's `MD5(request line)`, and after another
   16-byte transform it matches **16/16**. An offline calculator was then written and validated with new requests that did not participate in the derivation.

Library offsets belong only to this analyzed version and do not go into any product defaults:

| Offset | Measured use |
|---|---|
| `0x8c1f8` | MD5 wrapper; cannot be treated as a census point for all digest primitives |
| `0x8b408` | HMAC wrapper (6 register arguments) |
| `0x98c1c` | hex encoder |
| `0xff40c` | Interpreter's byte-write instruction; the specific operation is determined by program data |
| `0xf643c` | printf-style template interpreter; the earlier record saying “not a formatter” was corrected by later experiments |

## 4. General capabilities added this round

`root_watch` (Host MCP, tool 82 in the source registry) has the Host launch an independent root collector:

```
bash tools/build_root_watch.sh
root_watch { action: "prepare", serial: "<device>" }
root_watch { action: "start", session: "<explicit session>", tid: <existing thread>,
             addr: "0x...", width: 8, mode: "w", durationMs: 5000,
             maxEvents: 128, stackBytes: 8192 }
root_watch { action: "status", id: "..." }
root_watch { action: "read", id: "...", afterSeq: 0, limit: 8,
             registers: true, stackAddress: "0x...", stackSize: 128 }
root_watch { action: "stop", id: "..." }
```

- Covers only **one existing TID** and does not inherit future threads. The Host independently verifies the session's real PID / process name / UID.
- Does not use ptrace, does not modify target code, does not replay functions, does not change SELinux; no analysis is done in the Agent or Device Daemon.
- Saves only the GPR/call chain/stack from kernel events; **asynchronous heap reads are not snapshots at hit time**—this round encountered an example where an object was released and then
  its memory was reused by a Java rendering buffer, so the product does not disguise such reads as atomic evidence.
- Has time/event-count/memory bounds; losses, throttling, corruption, deliberate stops, and event limits are all stated explicitly.
  For `event-limit`, `complete` is false; when time expires, events are disabled first and then finally drained.
- On-device `verify_v121_root_watch.sh` PASS: independent hardware self-check, sandbox actually performs 2 writes, GPR/stack, paging, stop,
  event limit, wrong TID; r/rw were not separately verified, and x did not catch a hit during this round's exploration, so it cannot be promised as usable.

**Current running state (2026-10-24, round 54 update)**: the daily HTTP 8088 / Agent 8761 services have switched to the current source;
the actual MCP returns **85 tools, including root_watch**, with 1 existing device session reconnected; calling prepare through the daily service reports
hardware self-check complete=true, samples=1. The earlier running restriction in which ending old processes was rejected by automatic approval has been lifted.
The new agent is still verified only in the newly created ARM64 self-loading test host; it has not replaced the installed app or the JD process, and no new bundle has been released.

## 5. Historical exclusions that must be retracted and operational pitfalls

- The existing in-hook QBDI is **virtual-stack replay**; afterward the original function runs again, so it is not a complete recording of the original execution.
  It lacks complete call-site registers/stack; the disassembly at `0x97144` actually begins with `bl` and is mid-function.
  “No write observed” in these replays cannot be promoted to an exclusion of the real full path.
- `memory_read` returns **`b64`**. The old analysis helper looked only at `hex` and reported a successful read as `no hex`; those failures cannot
  be used as evidence of “memory invalid/platform rejected”. Specific errors and `short/requested` still must be read for each occurrence.
- `native_call` executes on a **short-lived watchdog worker**; the thread obtained from calling `gettid` exits afterward.
  To pair a root watchpoint with a controlled call, use the persistent command thread of a synchronous `java_call`; `android.os.Process.myTid()` can confirm it.
- Reading the heap from root after a hit races: the bank address in the kernel registers this round already contained
  Java class-name text by the time root read it. Only kernel registers/stack or an otherwise timing-guaranteed copy of the scene can be used.
- The stop-mode ptrace prototype encountered an improperly handled `TRAP_HWBKPT`, causing the target to exit; it was not included in the product. This cannot be attributed to
  “JD integrity checks/anti-debugging”; the product implementation uses only the perf path that does not take over signals.
- Background freezing can make the session socket look online while commands do not respond; this round `wchan=do_freezer_trap`,
  `TracerPid=0`, and it recovered after bringing the target to the foreground. Do not treat this as an agent deadlock.
- The existing identity and capture-integrity rules still apply: pair by `(hookId, seq)`, check counts/input lengths first, and within a loss window
  report only the records that remain; real data does not enter the repository.

## 6. What actually remains

1. Continue recovering the initialization/derivation of K and the two sets of length parameters, and verify which values change when switching devices / switching b1 / switching library versions.
   The current calculator depends on a private profile; this limitation cannot be hidden.
2. Organize the local private parameter extraction process into repeatable forensic steps; the product remains generic and must not embed JD offsets or parameters.
3. The daily 8088 service loaded `root_watch` in round 54 and passed the hardware self-check; old AI clients need to refresh their MCP tool list and
   reselect the session. The new helper has not yet been included in the old v0.5.0 release package; the next formal release needs packaging according to the repository's versioning rules.
4. On 2026-10-24, bounded active-call trace Host persistence/paging/query/statistics/conservative register slicing,
   the `crypto_evidence` dynamic evidence ledger, and random-parameter reference challenges were added; see `ANALYSIS_WORKFLOW.md` for details.
   Full-path recording of the original entire execution, complete memory tainting, and automatic recovery of unknown VMs are still not complete;
   the new capabilities do not solve the private profile initialization above, nor can a challenge with parameters already given be treated as proof of blind solving.
