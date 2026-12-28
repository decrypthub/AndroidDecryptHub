# Skill: Runtime Callgraph First (Callgraph-First)

> This Skill addresses a recurring class of failure: **not knowing where to set a breakpoint, so you guess one by one and get 0 hits each time.**
> Applicable scenarios: reverse-engineering an unfamiliar native target, tracing a computation chain without knowing which functions it passes through, and determining whether a piece of code was ever executed.

## Core Principle

**Get the call graph first, then set breakpoints.** Every event from `root_watch` carries `chain[]`—the runtime call stack collected by the kernel.
This is **free**: it is already provided when you set a breakpoint for another purpose. Not using it means discarding the most reliable evidence at hand.

## Why This Matters

The target's stack frames may be actively corrupted. In practice, a function entry was seen with 8 consecutive groups:

```asm
mov x10, sp ; subs x10, x10, #0x10 ; mov sp, x10
mov x11, sp ; subs x11, x11, #0x10 ; mov sp, x11
... (8 consecutive groups)
```

This is **stack pointer obfuscation**: frame-chain traversal based on `x29` fails, and `native_backtrace` returns empty or corrupted frames.
But **kernel unwind still works**, and `chain[]` is unaffected. So on such targets, `chain` is the only reliable source of the call graph.

## Standard Procedure

### 1. Get a Verified Hot Address

Do not use an address that "looks like a function entry in the disassembly". It must come from an actual measurement:

- The actual jump target of a dispatch instruction such as `br x8` / `blr`
- A frame returned by `native_backtrace`
- A frame from an existing `chain[]`

### 2. Set an Execution Breakpoint Without Any Extra Collection

```json
{"action":"start","session":"$session","tid":"$tid","addr":"$entry","width":4,"mode":"x",
 "durationMs":5000,"maxEvents":128,"stackBytes":0}
```

`tid` must be **the thread that actually does the work**. For Java-driven targets, get it by calling `android.os.Process.myTid` with `java_call`;
a `native_call` worker is short-lived and is not a persistent execution thread.

### 3. Read Events and Look at `chain`

```json
{"action":"read","id":"$runId","afterSeq":0,"limit":8,"registers":true}
```

Each event looks like:

```json
{"seq":1,"bp":0,"ip":"0x...","pid":...,"tid":...,
 "chain":["0x...","0x...","0x..."],   // ← this is the call graph
 "chainTruncated":false,
 "regs":[...33 entries...],
 "stack":{"addr":"0x...","requested":1024,"got":1024}}
```

Map each address in `chain` to a module range (use `memory_maps` to get ranges) to get `module name+offset`.

### 4. Confirm the Call Graph Is Stable Before Trusting It

Trigger the same operation twice; `chain` should be consistent. **Inconsistency means you sampled different work, not the same call path.**

### 5. Use the Next Frame in `chain` as a New Anchor, Layer by Layer Outward

```json
{"action":"start","session":"$session","tid":"$tid","addr":"$pc","width":4,"mode":"x",...}
```

Entry → its caller → one layer up. Stop when you hit a cross-module or runtime boundary.

## Key Point: `chain` Contains Return Addresses, Not Function Entries

**This is the easiest trap to fall into.** Each frame in `chain` is the address of the instruction after `bl` (the return address),
not the entry of the called function. Setting a breakpoint on it directly gives a hit rate near 0.

Correct approach: **scan backward from the return address to find the function prologue**.

```
Candidate prologue (ARM64):
  sub  sp, sp, #imm
  stp  x29, x30, [sp, #imm]
  add  x29, sp, #imm
```

Scan backward at most a few hundred bytes; the first address matching "`sub sp` immediately followed by `stp x29, x30`" is the function entry.

**Another easy mistake: treating an absolute address as an offset.**
`chain` contains absolute addresses (e.g. `0x6f9b5427f0`). If the VM segment base is `0x6f9b510000`,
the real offset is `0x327f0`, not `0x427f0`. Using the wrong one sets a breakpoint +4MB away.

## Interpretation Rules (All Learned the Hard Way)

| Symptom | Meaning | Conclusion not to draw |
|---|---|---|
| `chain` has only 1 frame | Kernel cannot unwind further | Not "there is no caller" |
| Two triggers give different `chain` | Different work was sampled | Not "the call graph is unstable" |
| Breakpoint 0 hits | Wrong address / work is not on this thread | **Not** "this code does not exist" |
| `chain` crosses into `boot.oat` / `*.vdex` | The call comes from ART-managed code | Not an internal native library call |

## A Real Example

When tracing a dispatch point in an Android VM, static disassembly can only see one layer inside the VM. One use of `chain` yielded all five layers:

```
VM+0x17328   ← br x8 dispatch
VM+0x16980   ← interpreter main loop
VM+0xc7cc    ← JNI wrapper (10 nearly identical copies by return type)
boot.oat+0xd6c
base.vdex+0xca26ccd
```

All 512 events were consistent. This directly showed that the VM is called through ART's vdex code
rather than directly from some native library—a fact that would take a long time to confirm by static disassembly alone.

## When Not to Use This Skill

- You already know the exact target function → use `native_hook` / `native_look` directly
- The target is a Java method → `java_hook` / `java_trace`, not a native call graph
- You need instruction-level semantics → `trace_session` (QBDI), not a call graph

## Companion Tools

| Tool | Purpose |
|---|---|
| `analysis_guide(topic="callgraph")` | Machine-readable version of this procedure, including templates and failure branches |
| `root_watch` | Provides `chain[]`; can also set up to 4 breakpoints and read up to 4 memory windows |
| `memory_maps` | Maps `chain` addresses to module+offset |
| `native_backtrace` | Usable when the stack is not obfuscated; use `chain` when it is |
| `runtime_diagnostics` | Confirms thread identity and lists available TID candidates |

## In One Sentence

**Before setting a breakpoint, ask: do I already have this chain?** `root_watch`'s `chain` has almost always already answered it.