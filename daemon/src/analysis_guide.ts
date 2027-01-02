// Host-only help, served through MCP so remote clients need no repository access.
// Templates are instructions, never executed here; all $variables need live evidence.
export const ANALYSIS_GUIDE_TOPICS = ['start', 'callgraph', 'writer', 'crypto', 'trace', 'stuck'] as const;
export type AnalysisGuideTopic = typeof ANALYSIS_GUIDE_TOPICS[number];

export const MCP_INSTRUCTIONS = 'ADH is an Agent-first Android runtime forensics and reverse-analysis toolkit (no browser console). ' +
  'START WITH quick_triage() for a single read-only snapshot of Host, connected devices, live Runtime sessions, retained captures, dumps and exact next tool calls. ' +
  'Use memory_read_chain() for multi-hop pointer dereferencing (absolute addr or module+offset + offsets[]) with automatic hex/ASCII/u32/u64/cString decoding, batch_ops() to run 1..16 sequential tools in one round-trip, and script_eval() for bounded in-process JavaScript loops/conditional struct walks (adh.mem/mod/ptr/java/emit) without leaving ADH. ' +
  'To connect a phone, use devices(action="connect", transport="adb", serial=...) or transport="lan" with phone IP + port (never transport="usb"). ' +
  'For structured reversing workflows, call analysis_guide(topic="start"), then process_list and capabilities for one explicit session; sessions change after reconnect. ' +
  'When context is missing, call analysis_guide(action="assess",topic="stuck",session=theSelectedId,hookId=theActualIdIfKnown). ' +
  'Assessment reads current Host evidence and at most one bounded native-hook status query, then returns facts, missing evidence, one proposed next call and a resumable identifier checkpoint; it installs nothing. ' +
  'Use analysis_guide(topic="callgraph") FIRST when you do not yet know which functions matter: it turns the kernel callchain that root_watch already records into a runtime call graph, so you stop guessing addresses. ' +
  'Use analysis_guide(topic="writer") to find who writes a known buffer via root_watch; ' +
  'topic="crypto" for paired input/output evidence, "trace" for bounded instruction records, and "stuck" for failures. ' +
  'Guides return ordered tool-call templates, prerequisites, checks and failure branches, without executing target operations. ' +
  'Replace $variables from live results, never guess an address, TID, key or invocation pairing. ' +
  'native_look read returns the newest hit and retained.total; pass seq, or beforeSeq plus limit, for earlier hits of that same hook. ' +
  'An online socket does not prove responsiveness; use runtime_diagnostics when commands hang. ' +
  'Check capture loss and completeness before making claims. In-hook QBDI is replay with side effects and incomplete context; ' +
  'active-call traces cover the instrumented module, not the original whole execution. A primitive match does not prove a final signature. ' +
  // The device is reachable outside the MCP tool list. Saying so prevents the most common
  // misattribution: a privacy dialog or login screen misread as an anti-debug defense.
  '\n\nDEVICE ACCESS: adb is the supported operator/AI channel to the connected phone and is not limited to the tools above. ' +
  'When adb is available on the Host (ANDROID_SERIAL / ADH_SERIAL selects the device), use it directly for: logcat; ' +
  'the foreground activity (dumpsys activity activities); launching or force-stopping the package (am start / am force-stop / monkey); ' +
  'the UI hierarchy (uiautomator dump) and screenshots (screencap); and taps, swipes and text input (input tap / swipe / text / keyevent). ' +
  'Use these to confirm what the app is actually showing instead of inferring it. ' +
  '\n\nATTRIBUTION: a screen that does not progress is not by itself evidence of anti-debugging, hardening or injection detection. ' +
  'Check in order: (1) is the app just showing a normal gate - privacy consent, permission prompt, login, SMS/captcha, onboarding? ' +
  'Read the UI hierarchy or a screenshot to find out. (2) did the command reach the device and return (adb exit status and stderr)? ' +
  '(3) is the process alive with unchanged identity (runtime_diagnostics)? ' +
  'Claim detection only with matching evidence: a hit detection point, abnormal TracerPid/seccomp/frozen state, or a concrete crash stack or error code. ' +
  'Otherwise report the state as unknown and name the observation that would distinguish the cases. ' +
  'When a gate needs the user (account, SMS code, manual consent), say what is missing and stop; ' +
  'do not change hooks, restart the process or repeat the same tap. ' +
  'Derive tap coordinates from the UI hierarchy or screenshot you just read, never from screen size, and re-read the state after each interaction.' +
  '\n\nP1 CONTROL: use operations(snapshot) and _operation expectedRevision/controlEpoch/hostEpoch for writes. AI cannot overwrite operator-held control. Use operations submit/get for durable tasks; cancellation requests and timeouts do not prove the target stopped.';

interface Step {
  goal: string;
  tool: string;
  arguments: Record<string, unknown>;
  check: string;
  onFailure?: string;
}
// adb is the operator/AI channel rather than an MCP tool, so device observations carry an
// explicit command instead of a tool call and are never validated as templates.
interface DeviceCheck {
  goal: string;
  command: string;
  check: string;
  onFailure?: string;
}
interface Guide {
  title: string;
  prerequisites: string[];
  variables: Record<string, string>;
  deviceChecks?: DeviceCheck[];
  steps: Step[];
  limits: string[];
}

const guides: Record<AnalysisGuideTopic, Guide> = {
  start: {
    title: 'Choose a target and a workflow',
    prerequisites: ['Connected to ADH through MCP; fetching this guide does not require an online agent or root.'],
    variables: { session: 'Exact sessionId selected from process_list using the intended package/process; reselect after reconnect.' },
    steps: [
      { goal: 'Choose the intended process explicitly.', tool: 'process_list', arguments: {}, check: 'Use sessionId, package, process, online and PID; never silently choose another process.' },
      { goal: 'Read capabilities of that running build.', tool: 'capabilities', arguments: { session: '$session' }, check: 'Inspect caps.ops and limits. Different processes may run different agent builds.' },
      { goal: 'Assess actual retained evidence without reconstructing the full conversation.', tool: 'analysis_guide', arguments: { action: 'assess', topic: 'start', session: '$session' }, check: 'Read stage/facts/missingEvidence/doNotConclude and the proposed next call. Then choose writer, crypto, trace or stuck for the intended task.' },
    ],
    limits: ['Guidance is not an automatic algorithm solver.', 'No session: diagnose connection/injection setup; do not fabricate a session.', 'Purpose-built recipes are listed by recipe(action="list"); inspect their effects and prerequisites before running one.', 'A native hook keeps earlier hits. native_look read reports retained.total for the newest; pass seq or beforeSeq+limit to read an older one instead of re-running the call.', 'argIndex/argValue on native_hook rewrites that argument. filter is one equality on x0-x8 (x2=16). Memory windows dereference with @x0:16 and a second hop @#1+8:16; registers only x0-x8.', 'A callable Java facade is recorded with oracle action record, then compared with action diff. Do not hand-write a replay script for that.', 'When you do not yet know which functions matter, read topic=callgraph before probing addresses: root_watch already records the runtime caller chain.', 'Two skills ship with the docs and cover the failure modes that cost the most time: docs/SKILL-callgraph-first.md (get the call graph before guessing breakpoints) and docs/SKILL-evidence-hygiene.md (per-byte sensitivity scans, dynamic normalisation parameters, proving that static code actually executes).'],
  },
  callgraph: {
    title: 'Map what actually runs before guessing addresses',
    prerequisites: ['A rooted supported device and an online session with a known hot instruction or entry point.', 'Do this BEFORE probing candidate functions: root_watch already records the kernel callchain on every event, so the runtime call graph is free evidence you would otherwise guess.'],
    variables: {
      session: 'Selected online sessionId.',
      tid: 'Thread that actually executes the work, from android.os.Process.myTid via java_call when the target is Java-driven; a native_call worker TID is not a persistent executor.',
      entry: 'Verified hot address, e.g. a dispatch branch, a function entry, or an address returned by native_backtrace. Never a guessed address.',
      runId: 'id returned by root_watch start (not sessionId, not hookId).',
      pc: 'A caller frame address taken from a previous chain, used as the next anchor.',
    },
    steps: [
      { goal: 'Arm an execution breakpoint on the anchor with no extra work.', tool: 'root_watch', arguments: { action: 'start', session: '$session', tid: '$tid', addr: '$entry', width: 4, mode: 'x', durationMs: 5000, maxEvents: 128, stackBytes: 0 }, check: 'Keep id. Trigger the intended operation after start succeeds.', onFailure: 'Zero events means the anchor never executed on that thread: the address is wrong or the work runs elsewhere. Do not conclude "no code here" from a zero count alone.' },
      { goal: 'Read events and symbolise the chain field.', tool: 'root_watch', arguments: { action: 'read', id: '$runId', afterSeq: 0, limit: 8, registers: true }, check: 'Every event carries chain[]: the kernel-recorded caller chain, already the runtime call graph. Map each address into its module range to get module+offset. A chain of length 1 means the kernel could not unwind further, not that the caller is the root.' },
      { goal: 'Confirm the frame order is stable before trusting it.', tool: 'root_watch', arguments: { action: 'read', id: '$runId', afterSeq: 8, limit: 32, registers: true }, check: 'The same operation should produce the same chain every time. A chain that changes between identical triggers means you are sampling different work, not one call path.' },
      { goal: 'Pick the next anchor from the chain, not from a static guess.', tool: 'root_watch', arguments: { action: 'start', session: '$session', tid: '$tid', addr: '$pc', width: 4, mode: 'x', durationMs: 5000, maxEvents: 64, stackBytes: 0 }, check: 'Walk outward frame by frame: entry, then its caller, then the caller caller. Stop when the frame belongs to another module or to the runtime.' },
    ],
    limits: [
      'backend:"perf" collects chain[] in-kernel (even with stackBytes:0) and survives stack-pointer obfuscation that breaks frame-pointer walking.',
      'backend:"ebpf_uprobe" does not collect kernel callchains directly; Host automatically populates chain[] by unwinding ARM64 x29/x30 frame records from the in-kernel stack snapshot (chainSource:"ebpf-fp-stack-unwind" when stackBytes:4096..16384 is set and frame pointers are present, or chainSource:"ebpf-pc-lr-only" with [pc, x30] and explicit chainStopReason/chainNote when stackBytes:0 or frame pointers are omitted).',
      'A single-frame chain is real evidence of a missing unwind entry, not proof of a direct call.',
      'Default perf backend watches ONE existing TID (pass perCpu:true / allThreads:true or backend:"ebpf_uprobe" for up to 16 concurrent process-wide uprobes across all existing and newly spawned worker threads with zero SIGSTOP).',
      'Anchors must come from observed evidence. A static disassembly address that never fires is not a call graph edge.',
    ],
  },
  writer: {
    title: 'Find the real writer of a known buffer',
    prerequisites: ['A rooted supported device, an online session, a live target buffer address, and evidence for the thread that will write it.', 'Obtain the buffer from native_hook mem/memAfter or native_look/live_captures; use memory_read when necessary. An address is not inferred from buffer contents.'],
    variables: {
      session: 'Selected sessionId from process_list.',
      tid: 'Existing writer TID, corroborated by capture/trigger evidence and runtime_diagnostics. eligibleForRootWatch means a valid candidate, not proof that it writes this buffer.',
      buffer: 'Live, 8-byte-aligned hex address in that same process; choose a smaller aligned width when needed.',
      runId: 'id returned by root_watch start. This is different from the sessionId or hookId.',
      pc: 'Relevant event ip/pc returned by root_watch read; inspect nearby instructions rather than assuming zero sampling skid.',
    },
    steps: [
      { goal: 'Check identity, generation, freezer state and existing threads.', tool: 'runtime_diagnostics', arguments: { session: '$session', limit: 32 }, check: 'Verify process identity and inspect threads[].eligibleForRootWatch, tid and frozen; page using page.nextTid/afterTid if needed.', onFailure: 'No root or unreadable facts: report the missing evidence. Frozen/exited/mismatched process: on Android 12-15 cgroup-frozen apps call runtime_diagnostics(action="thaw", session="$session") explicitly before collecting.' },
      { goal: 'Upload the collector and prove hardware support.', tool: 'root_watch', arguments: { action: 'prepare' }, check: 'Expect ok=true and selfTest.complete=true. An ambiguous device requires an explicit serial from the operator.', onFailure: 'Missing helper: the Host needs bash tools/build_root_watch.sh. A remote AI cannot assume repository shell access. Root/kernel errors are actual failures, not permission to alter SELinux.' },
      { goal: 'Arm before triggering the known operation on that same thread.', tool: 'root_watch', arguments: { action: 'start', session: '$session', tid: '$tid', addr: '$buffer', width: 8, mode: 'w', durationMs: 5000, maxEvents: 128, stackBytes: 8192 }, check: 'Keep returned id. Trigger only the intended operation after start succeeds; do not replace a natural-execution observation with an arbitrary replay.', onFailure: 'Wrong/expired TID, stale generation or bad address: refresh facts. native_call runs a short-lived worker; a gettid result from it is not a persistent writer thread.' },
      { goal: 'Read bounded kernel evidence.', tool: 'root_watch', arguments: { action: 'read', id: '$runId', afterSeq: 0, limit: 8, registers: true }, check: 'Use nextSeq/hasMore for paging; query status until running=false. Inspect complete, summary.lost/throttles and stopReason. Request stackAddress/stackSize explicitly to read a bounded saved stack window.' },
      { goal: 'Inspect the recorded instruction location.', tool: 'memory_disasm', arguments: { session: '$session', addr: '$pc', size: 64 }, check: 'Correlate the writer, registers and saved stack with the same captured computation; a later heap read may observe reused memory.' },
      { goal: 'Stop an unfinished collection when no longer needed.', tool: 'root_watch', arguments: { action: 'stop', id: '$runId' }, check: 'Poll status for the final accounting. Event limits, dropped/throttled events or manual stop limit the conclusion.' },
    ],
    limits: ['Default perf watch targets one existing TID and one small watched region; use allThreads:true / perCpu:true (or backend:"ebpf_uprobe" for exec probes) when the work runs across dynamic thread pools.', 'A PC/register/stack sample is not an atomic snapshot of the whole heap or an automatic key identification.', 'w is verified on the reference ROM; for process-wide exec probes prefer backend:"ebpf_uprobe" (verified on kernel 5.10+/6.x, zero-SIGSTOP across thread pools).'],
  },
  crypto: {
    title: 'Verify paired bytes without promoting an intermediate match to the final algorithm',
    prerequisites: ['Complete input/output bytes, an explicit pairing basis, and actual key/mask bytes for candidates that need them.'],
    variables: {
      captureId: 'Exact capture id returned by live_captures; identify the particular mem window with reg/offset rather than nearest timestamp.',
      session: 'Selected online sessionId.',
      className: 'Java class of a facade that is already callable.',
      method: 'Method name on that class.',
      params: 'Comma-separated Java parameter types; empty means no-arg.',
      oracleArgs: 'JSON array of one real call\'s arguments, using {"$bytesHex":"..."} for a byte[].',
    },
    steps: [
      { goal: 'Inspect supported candidates.', tool: 'crypto_evidence', arguments: { action: 'algorithms' }, check: 'Use known candidates and observed parameters; the tool does not derive an unknown key or mask.' },
      { goal: 'Inspect one exact record before choosing its fields.', tool: 'capture_detail', arguments: { id: '$captureId' }, check: 'Check session/PID/TID, hookId/seq/callId, original length, phase, requested/got and truncation. Same TID/time alone does not prove pairing.' },
      { goal: 'Capture JCA input and output with the built-in hooks.', tool: 'java_hook', arguments: { action: 'crypto', session: '$session' }, check: 'Arms Cipher, Mac, MessageDigest and Signature only. Nothing is installed at inject. Read the resulting captures before writing your own hook.', onFailure: 'no JavaVM: report that this session has no Java capture, and do not keep reinstalling the hook.' },
      { goal: 'Record one real facade call so a later diff can name the input that moves the output.', tool: 'oracle', arguments: { action: 'record', session: '$session', className: '$className', method: '$method', params: '$params', args: '$oracleArgs', extract: 'result' }, check: 'Keep the returned id. action diff with variants is the comparison. Do not hand-write a replay script that rebuilds this.', onFailure: 'No such method: the facade is not known yet. Find it before recording; do not invent arguments.' },
      { goal: 'Learn the complete observation shape with a public format-only vector.', tool: 'crypto_evidence', arguments: {
        action: 'analyze', observations: [{ id: 'public-format-example', role: 'intermediate', algorithms: ['md5'],
          pairing: { basis: 'analyst', note: 'Public abc MD5 vector demonstrates input format only; this is not target evidence.' },
          input: { utf8: 'abc', expectedBytes: 3, source: { kind: 'manual', note: 'Public example only.' } },
          output: { hex: '900150983cd24fb0d6963f7d28e17f72', expectedBytes: 16, source: { kind: 'manual', note: 'Public expected digest.' } },
        }],
      }, check: 'This example should match once. For real data replace the entire observation with actual sources; a selector can be {captureId,field:"mem",reg:"x0",offset:0}. Whole-capture selectors also support payload/key/output. Use key or params:{add,xor} when required.' },
    ],
    limits: ['Select exactly one hex/b64/utf8 encoding per explicit field; preserve raw JSON/request bytes.', 'Missing/truncated/mispaired bytes are unavailable, not a mismatch. Never relabel a prefix complete or override known capture loss.', 'Inspect analysisComplete and captureCollectionComplete separately. Matching one intermediate stage does not prove the final field, initialization, causality or cross-device derivation.', 'Use action save/read/list/drop for the private ledger. Ordinary read is bounded; includePayload=true explicitly expands raw material.', 'When the facade is already callable, oracle action record then action diff answers which input moved the output. Do not hand-write that differential.'],
  },
  trace: {
    title: 'Record and query bounded instruction traces (next_hit arm/trigger/collect and active-call record)',
    prerequisites: [
      'A verified executable function entry (raw hex addr, module+offset, or symLib+symbol), QBDI available via Zygisk delivery (prepare with path omitted/"auto") or an app-readable library path, and explicit authorization for target execution.',
      'For real commercial apps (JNI/Java-driven functions that need a real JNIEnv and live context), prefer the non-blocking next_hit workflow: prepare -> arm -> trigger (detached java_call or natural UI traffic) -> collect. Use active-call record only when the function is self-contained and all integer/pointer arguments are known.',
      'capabilities must advertise qbdi_read; old agents must be updated rather than silently using a shorter legacy reply.',
    ],
    variables: {
      session: 'Selected online sessionId.',
      qbdiPath: 'Existing absolute device path to an app-readable libQBDI.so (or omit path / pass "auto" when Zygisk QBDI delivery is enabled).',
      entry: 'Verified executable function entry, not an arbitrary BL inside it (trace_session also accepts module+offset or symLib+symbol).',
      className: 'Java facade class that triggers the native entry point (for next_hit via java_call; omit if triggering via app UI).',
      method: 'Java trigger method name on className.',
      params: 'Comma-separated Java parameter types for the trigger method; empty means no-arg.',
      oracleArgs: 'JSON array of real arguments for the Java trigger call.',
      integerArgs: 'Array of at most eight unsigned integer/pointer strings from a real call (active-call record only).',
      traceId: 'Host id returned by trace_session collect or trace_session record.',
    },
    steps: [
      { goal: 'Verify or load QBDI explicitly (omit path or pass "auto" if Zygisk QBDI delivery is enabled).', tool: 'trace_session', arguments: { action: 'prepare', session: '$session', path: '$qbdiPath', confirm: true }, check: 'Check ready/load success before arming or recording; prepare does not upload a missing file.' },
      { goal: '[next_hit 1/3] Arm a non-blocking one-shot hook trace on the verified target entry (preferred for commercial JNI/signing functions).', tool: 'trace_session', arguments: { action: 'arm', session: '$session', addr: '$entry', confirm: true, mode: 'full', recordMem: true, recordRegs: true, autoHook: true, budget: 200000, recordTimeMs: 10000 }, check: 'arm returns immediately (never blocks the command channel). Also accepts module+offset or symLib+symbol, and mode:"edge"/"compact" with budget up to 50000000 for large VMP loops.' },
      { goal: '[next_hit 2/3] Trigger the armed native entry via a detached java_call (or trigger naturally through app UI/network traffic).', tool: 'java_call', arguments: { session: '$session', className: '$className', method: '$method', params: '$params', args: '$oracleArgs', detach: true, waitMs: 15000 }, check: 'Using detach:true keeps the command channel answerable while QBDI executes on the calling thread\'s real pthread stack. Do not fabricate arguments if a natural UI trigger is available.' },
      { goal: '[next_hit 3/3] Collect and drain the completed armed trace (auto-removes any temporary hook).', tool: 'trace_session', arguments: { action: 'collect', session: '$session', waitMs: 10000 }, check: 'Keep returned id; inspect tracePath, metaPath, realStack/virtualStack, stopReason, complete, transportComplete, truncated and released. If the target never hit, call trace_session(action="disarm", session="$session").', onFailure: 'If collect reports armed=true with ready=false, trigger the code path again or call action:"disarm" before changing hooks.' },
      { goal: '[Alternative] Actively invoke a self-contained native function directly when all integer/pointer arguments are known.', tool: 'trace_session', arguments: { action: 'record', session: '$session', addr: '$entry', args: '$integerArgs', confirm: true, mode: 'edge', capacity: 250000, budget: 5000000, timeMs: 15000 }, check: 'Keep id; inspect mode, binaryDrained, stopReason, retvalValid, complete, transportComplete, truncated, coverage and released. Refuse replay when the intended side effects are not authorized.' },
      { goal: 'Run VMP dispatcher/handler analysis or export an xdec-compatible TraceDB.', tool: 'trace_session', arguments: { action: 'vmp', id: '$traceId' }, check: 'Review likelyVmpDispatchers and foldedHandlers; call action:"export_tracedb" with moduleBase/moduleEnd to emit trace.row/flow.row/callgraph.row for offline devirtualization.' },
      { goal: 'Query only useful pages.', tool: 'trace_session', arguments: { action: 'query', id: '$traceId', afterSeq: -1, limit: 32 }, check: 'Use nextAfterSeq/more, or pc/minPc/maxPc/mnemonic filters; stats summarizes the stored records.' },
      { goal: 'Trace a register dependency conservatively (on mode:"full" traces).', tool: 'trace_session', arguments: { action: 'slice', id: '$traceId', register: 'x0', maxScan: 4096 }, check: 'A barrier/unresolved register remains unresolved; memory aliases, flags, vectors and external calls need extra evidence.' },
    ],
    limits: [
      'next_hit runs on the calling thread\'s real pthread stack slice when headroom permits (realStack:true, supporting JNI callbacks into Java) and falls back to a virtual stack on tiny native threads (virtualStack:true); active-call record invokes with caller-supplied args and instrumented-module coverage, not the original whole execution.',
      'In-hook traceInsns is a separate replay with incomplete context and side effects before the original runs again; absence in that replay is not whole-path exclusion.',
      'The cooperative time guard cannot interrupt a blocking external native call.',
    ],
  },
  stuck: {
    title: 'Diagnose missing events and unresponsive commands',
    prerequisites: ['Retain the explicit session and actual error text; do not guess that every timeout is anti-debugging.',
      'Rule out the ordinary explanations first: a normal user-interaction gate (privacy consent, permission, login, SMS code, onboarding), a command that never reached the device, and a target that is simply idle. A stalled screen is a state, not a diagnosis.'],
    variables: { session: 'Known sessionId, including an offline one for runtime_diagnostics.', hookId: 'id of the hook you actually armed.', pkg: 'Package name of the target, for foreground-activity and UI checks.' },
    // adb is the operator/AI channel, not an MCP tool, so it cannot appear as a template step.
    // These are ordered observations to run on the Host before attributing anything to defense.
    deviceChecks: [
      { goal: 'Name the resumed activity before blaming the app.', command: 'adb shell dumpsys activity activities', check: 'Compare the resumed activity (mResumedActivity / topResumedActivity) with the screen you expected. A splash, consent, login or permission activity explains the stall with no defensive mechanism involved.' },
      { goal: 'Read the actual UI instead of inferring it.', command: 'adb shell uiautomator dump /sdcard/adh-ui.xml && adb pull /sdcard/adh-ui.xml', check: 'Name the visible control and its bounds. A button such as "同意并继续" or a login form is an ordinary user gate. Derive tap coordinates from this dump or from a screenshot, never from screen size.', onFailure: 'An empty or refused dump can also mean the window is not drawn yet; wait briefly and retry before concluding anything about detection.' },
      { goal: 'Capture what the screen really shows.', command: 'adb exec-out screencap -p > screen.png', check: 'Use the image to confirm the gate. Do not describe a screen you have not read.' },
      { goal: 'Confirm the command reached the device at all.', command: 'adb shell echo "$?" and adb devices -l', check: 'A local failure, missing adb, or an offline device is an environment problem, not target behavior.' },
    ],
    steps: [
      { goal: 'Interpret current counters and retained records first.', tool: 'analysis_guide', arguments: { action: 'assess', topic: 'stuck', session: '$session', hookId: '$hookId' }, check: 'Read facts and missingEvidence. Assessment performs at most one bounded read-only native hook status query; it does not install, drain or trigger anything. A proposed next call is not an executed call.' },
      { goal: 'When tracing obfuscated or dynamic-ClassLoader logic whose class name is not yet known, hook a boot-class sink with stack:true.', tool: 'java_hook', arguments: { action: 'hook', session: '$session', className: 'org.json.JSONObject', method: 'put', params: 'java.lang.String,boolean', stack: true, maxEvents: 64 }, check: 'Boot-class hooks fire across every ClassLoader (including dynamic dex/plugins); inspect the captured stack frames to identify the exact concrete caller class, then java_enum/java_hook that class directly.' },
      { goal: 'Inspect process facts independently of the agent channel.', tool: 'runtime_diagnostics', arguments: { session: '$session', limit: 32 }, check: 'Distinguish frozen, traced, process-exited, identity-mismatch, running and unknown. Check errors and completeness of thread paging.' },
      { goal: 'Read stored hook evidence and observation counts.', tool: 'native_look', arguments: { action: 'read', session: '$session', hookId: '$hookId' }, check: 'Distinguish hits=0 from filtered/sampledOut/throttled/limited, stored record loss, drainError and observationError. retained.total counts numbered hits still stored; pass seq or beforeSeq+limit for an earlier one instead of re-running the call.', onFailure: 'Unknown hook/session: re-list sessions and actual hook status. Do not invent a replacement hookId.' },
      { goal: 'Inspect current physical hook budget when the agent responds.', tool: 'native_hook', arguments: { action: 'status', session: '$session' }, check: 'Non-default observation controls require observationControlsVersion>=1 (threadName/excludeThreadName require >=2, 15-byte TASK_COMM_LEN). Use live_captures(groupByThread:true) to inspect worker-pool noise and quick_triage().sessions.selected.controlHealth to detect control_held/unknown_execution/stale_controller locks. Retired slots are not reclaimed by unhook; exhausted 64-slot budget requires a new target process, never an automatic restart.' },
    ],
    limits: ['No hardware events can also mean wrong address/TID, no trigger, a frozen thread, or an unsupported kernel; absence alone proves none of these.',
      'A non-progressing screen, a failed local command and a blocked request each have ordinary causes. Claim anti-debugging, hardening or injection detection only with matching evidence (hit detection point, abnormal TracerPid/seccomp/frozen state, concrete crash stack or error code); otherwise keep the state unknown and name the next distinguishing observation.',
      'When the gate needs the user (account, SMS code, manual consent), state exactly what is missing and stop. Do not change hooks, restart the process or repeat the same tap to work around it.',
      'Missing facts stay unknown; report the failed prerequisite instead of silently dropping filters or substituting replay.',
      'Read diagnostics first; target restarts and other changes require an authorized workflow.'],
  },
};

export function analysisGuide(topic: unknown = 'start') {
  if (typeof topic !== 'string' || !Object.hasOwn(guides, topic)) throw new Error(`topic must be ${ANALYSIS_GUIDE_TOPICS.join('|')}`);
  return { topic, executesTools: false, templateRule: 'These are templates, not ready-to-run calls. Replace each $variable with the correct typed value from live evidence before executing; never fabricate a value.',
    availableTopics: ANALYSIS_GUIDE_TOPICS, ...structuredClone(guides[topic as AnalysisGuideTopic]) };
}
