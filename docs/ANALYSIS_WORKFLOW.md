# Forensic workflow for complex native computation chains

This workflow uses the existing MCP tools; scope and next steps remain governed by REQUIREMENTS / DEVELOPMENT_PLAN / PROGRESS.
The tools help the analyst build verifiable evidence; they do not elevate guesses, a single intermediate primitive hit, or one sample's parameters into general conclusions.

## 0. Entry for a remote Agent

You do not need the repository docs first. MCP initialize carries the global onboarding text, and `analysis_guide` also appears in the tool list:

```json
{"topic":"start"}
```

Then query `writer` (find the real writer of a known buffer), `crypto` (explicit pairing and primitive verification),
`trace` (bounded active-call tracing), or `stuck` (timeout, freeze, no events, and slot exhaustion) as needed.
The response contains prerequisites, tool call order, variable sources, result checks, and failure branches. Reading the guide itself does not operate the device.
`$session` / `$tid` / `$buffer` etc. are template variables and must be replaced with live results of the right type before calling;
`eligibleForRootWatch` must not be treated as proof that the thread is writing this buffer.
The public abc→MD5 example in crypto only demonstrates the argument format and cannot pass as target evidence.

Measured on 2026-10-24 with `adh mcp --endpoint ...` installed locally: the initialize text passed through, 86 tools were visible at that time,
and all five guides could be queried. Existing clients need to reconnect to refresh the initialize text and tool list.
This verified access and document reachability; it was not recorded as a blind unknown-sample pass by a new Agent.

## 1. Lock identity; first distinguish not running from not observed

When historical context is missing, first call the state assessment of the same entry:

```json
{"action":"assess","topic":"stuck","session":"<actual sessionId>","hookId":7}
```

`hookId` is optional and must be replaced with a real current-session ID. Without a session it returns target-selection advice and never picks the process.
`topic` remains start/writer/crypto/trace/stuck; `writer` can additionally provide an observed `buffer` and `tid`.
It returns `stage`/`summary`, `facts`/`missingEvidence`/`doNotConclude`, and the purpose, effect, expectation, and timing of one next call.
`checkpoint` can be handed to another Agent to rerun, but carries only identifying parameters — it is not the full case history and contains no raw bytes/keys.

The assessment reads at most the latest 64 Host-retained records of the current session and, when needed, performs one native_hook status with a 3-second budget.
It does not arm, trigger, replay, restart, drain, or upload a helper; the next suggestion may have a clearly marked effect and has not been executed.
It distinguishes zero hits, filtering, sampling/quota suppression, in-flight callbacks, commit-not-retained, as well as timeout and explicit rejection replies.
Known loss and stale health snapshots stay explicit. When whole-capture output/key lacks the original length, verification still returns unavailable:
the length basis must be established independently; do not promote the received prefix length to completeness. Provided addresses/TIDs are only candidates and do not automatically prove the real writer.

Use `process_list` to select an explicit session and read `capabilities`. Do not default to the last process in a multi-process target.
When the agent is unresponsive, `runtime_diagnostics` can verify identity, generation, freeze facts, and existing threads from root procfs:

```json
{"session":"<explicit session>","serial":"<dedicated test device>","limit":32}
```

`frozen`, `traced`, `process-exited`, `identity-mismatch`, and `unknown` have different meanings.
When an old agent has no hello starttime, `sessionGenerationVerified:false` must not be hidden.
The read-only `inspect`, `oop_maps`, and `oop_read` actions do not thaw or start the target and do not cover future threads; thawing is a separate explicit write action (`runtime_diagnostics action:"thaw"`).

## 2. Controlled calls and boundary observation

First confirm the entry with disassembly; do not treat a BL in the middle of a function as a complete entry. Use `java_call` or `native_call`
to establish a repeatable trigger; change only one input dimension at a time and keep the raw request/JSON bytes without reformatting.

Observe inputs, outputs, and call chains through `native_hook` / `native_look`. `mem` copies entry content at the hit,
and `memAfter` copies the window after the original function returns. Match the two by session/TID/hookId/seq, not by "close in time".
`memory_read` bytes are in `b64`; do not report a successful read as failure just because there is no `hex`.

For high-frequency entries bound the scope first: `tid` / `returnAddress` / `filter` select calls,
`sampleEvery` / `throttleMs` / `maxEvents` limit events. The last three do not disable rewrites of selected calls.
Non-default `tid/returnAddress/sampleEvery/maxEvents` first require verifying the agent status `observationControlsVersion>=1`;
an old agent or missing capability refuses installation instead of silently dropping the parameter and continuing.
Check `hits/filtered/selected/sampledOut/throttled/limited/emitted`; `emitted` means submitted to the capture ring —
also inspect loss counters in the ring and Host retention window. `native_look` still reports observation counters and read errors when there are no events.

Unhooking must verify whether the original location was restored and whether the resource was retired/retained; do not use "waited a while" to prove that every thread has left the trampoline.
After GOT/sites/vtable and hard-inline retire, physical slots and old contexts are not reused for other targets; sites/vtable pages stay permanently.
Soft-inline only allows re-enabling the same target with the same stub shape and cannot promise an absolute generation separation for an arbitrary paused thread between two observations.
The fixed 16 slots are a process-level budget; exhaustion requires a new process, and the target is never restarted automatically. `retiredPages/Bytes` only counts sites/vtable self-owned pages,
not the Dobby shared pool or QBDI. Arbitrary stack-argument ABI or exception unwinding cannot be inferred as fully covered from the FP8 tests.

## 3. Trace from the output address to the actual writer

With an explicit buffer address and an existing TID, use `root_watch prepare/start/status/read/stop`.
Events come from kernel-saved PC/GPR/call-chain/thread stack; there is no function replay and no atomic snapshot of asynchronous heap.
Reading the heap after a hit may already see a freed-and-reused object; do not treat it as evidence at the hit time.

Check completeness and stop reasons. `event-limit`, loss, throttling, explicit stop, and collection corruption all limit the conclusion scope.
The tool only covers specified existing threads; r/rw/x and other ROMs must be verified separately and cannot be inferred from w passing on the reference device.

## 4. Verify each stage; separate intermediate results from final fields

`crypto_evidence` accepts explicitly paired input/output/key/params: you can pass exact bytes with source and complete length,
or use `{captureId,field:"mem",reg:"x0",offset:0}` to select a specific window.
Known `inl` / `requested` cannot be covered by a shorter `expectedBytes`. Truncation, missing data, or wrong identity are unavailable,
not an algorithm mismatch. Same thread alone is not a pairing basis.

Algorithm candidates may be omitted to let the verifier check supported candidates; custom add/xor parameters must come from evidence; the tool does not guess keys.
Label observations as `intermediate` / `final`; for example, MD5 matching some intermediate buffer does not mean the final signature is MD5.
Exact whole-block equality between an output, a next-stage input, or a key/mask forms a content link; it proves equality, not execution causality.
Parameters are grouped by their real byte fingerprint, not by analyst-supplied labels.

`save/read/list/drop` manage the private ledger. Default paging returns only provenance and digests; only `includePayload:true`
expands raw material. `analysisComplete` and `captureCollectionComplete` are separate, and the latter is null when unknown.

## 5. Expand the recording only when more instructions are needed

`trace_session prepare` loads an explicitly named QBDI library; `record` actively invokes a function and requires `confirm:true`.
Recordings live under Host `DATA_DIR/traces`, and are then queried with `query` / `stats` / `slice` for bounded results:

```json
{"action":"record","session":"<explicit session>","symLib":"<module>","symbol":"<entry>","args":["1","2"],"confirm":true,"capacity":65536}
```

It uses a virtual stack and integer arguments and records instructions inside the instrumented module; it is not a full execution recording of the target's original call.
The maximum execution work budget is 5,000,000 instructions, retaining at most 65,536, with the Host paging 128 per page and a 30-second drain budget.
The time budget at instruction boundaries cannot forcibly interrupt an uninstrumented blocking external call.
You must inspect `stopReason`, `retvalValid`, `complete`, `transportComplete`, truncation counters, and `released` separately.

`slice` is conservative register dependency: supported arithmetic can be followed, but memory sources, external calls, or unsupported instructions report a barrier,
without fabricating memory aliasing or a full taint chain. In-hook `traceInsns` remains a replay with side effects and incomplete context;
it executes one replay and then the original function; one replay window having no write cannot rule out the real full path.

## 6. Check the answer with inputs that did not participate in the derivation

An independent reproducer must not query captured output or call the target again. Parameter source, the original encoding of inputs, per-item match counts, and missing-record counts are kept separate.
Changing the request, independent parameters, process, device, or library version are different verification dimensions.

Reference acceptance v124 generates a fresh seed every time: 4 combination chains, 6 parameter profiles, chunked binary input, and shuffled records.
The 54 stage matches, 2 mismatches, and 6 unverifiable records prove evidence verification and organization capability;
it already had given parameters and pairing sources and does not prove end-to-end blind solving of an unknown obfuscated binary.
Full memory tainting, automatic decoding of unknown VMs, and blind localization of parameter initialization remain separate capabilities and cannot be replaced by this passing set.

Real material goes only into gitignored DATA_DIR/captures/dumps; never commit target keys, tokens, or plaintext.
