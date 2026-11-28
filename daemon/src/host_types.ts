// Shared Host-only record types. Runtime imports are forbidden.
import {type AgentDeviceBinding} from "./agent_scope.ts";
import {type RuntimeAgentTarget} from "./device_protocol.ts";
// ---- types (erased at runtime) -------------------------------------------
export interface MapsRegion {
  start: string; end: string; perms: string; offset: string;
  dev: string; inode: number; path: string;
}

export interface AgentSession {
  sessionId: string;
  readonly deviceBinding?:Readonly<AgentDeviceBinding>;
  readonly route?:Readonly<{kind:'device-runtime';target:Readonly<RuntimeAgentTarget>;connectionId:string;daemonInstanceId:string;serial?:string}>;
  controller?:{protocol:string;controlledOps?:string[];controlledReadOps?:string[];controlledReadActions?:Record<string,string[]>;controlledReadPredicates?:Record<string,Record<string,unknown>>;[key:string]:unknown};
  bulk?:{protocol:string;[key:string]:unknown};
  dataHealth?:{state:string;cursor:string;inserted:number;queuedBytes:number;gaps:number;error?:string;code?:string};
  pid: number;
  uid: number;
  // Decimal /proc/self/stat field 22, supplied by current agents at hello.
  // Binds this session to a process generation even after the PID is reused.
  starttimeTicks?: string;
  package: string;
  process: string;
  abi: string;
  android: string;
  sdk: number;
  entry: string;
  agentVer: string;
  // Own-image identity reported by the agent itself (dladdr): with the Zygisk memfd loader the
  // module has no path on disk, so this is the only per-session proof of HOW the agent is mapped
  // ("/memfd:jit-cache (deleted)" vs "/data/adb/modules/adh/libadh_agent.so").
  selfModule?: string;
  selfBase?: string;
  // Per-package hook policy the agent holds for this process ("d=1,h=0,…", or "default" when the
  // scope file carried none). It is applied by the NEXT install, so the verdict that proves it —
  // `skipped` plus the per-family counters — arrives in the capture_start reply, i.e. in
  // captureHooks below (`captureHooks.skipped`). The agent cannot pre-empt it: it carries no module
  // name to arm with (see the note above adh_cmd_capture_start in agent/src/capture/capture.c).
  policy?: string;
  // What THIS build says it can do (hello + the `caps` frame right after it): every op it
  // dispatches plus the limits that decide whether a plan is feasible. Served verbatim by the
  // `capabilities` tool so a client plans from the running agent, not from a document.
  caps?: { ops?: string[]; limits?: Record<string, number>; error?: string };
  connectedAt: number;
  lastSeen: number;
  online: boolean;
  mapsCount: number;
  regionsSample: MapsRegion[];
  // Last capture_start/capture_stop reply from the agent (per-hook install counters:
  // evp/digest/hmac/pkey/aead/file/sys). Without it "capture_start returned ok" is the
  // only visible signal for whether the persistent hooks actually installed.
  captureHooks?: Record<string, any>;
  earlyPlan?: any; // target-reported receipt; never a verified device/session association
}

export interface DumpMeta {
  sha256: string; size: number; source: string; addr: string;
  tag: string; sessionId: string; package: string; capturedAt: number;
  path: string; kind: string;   // dex|so|region|... inferred from magic
  // Completeness (v4.91). `size` is what actually landed on disk; `requestedSize` is what the
  // caller asked for and `complete` says whether they match. A short dump is still an artifact
  // worth keeping - it just must not look like the whole region.
  requestedSize?: number;
  complete?: boolean;
  /** Free-form caveat, e.g. that a reassembled .so is not byte-exact. */
  note?: string;
}

export interface Ev { seq: number; ts: number; type: string; data: any }


// ---- live capture store: what the agent's persistent hooks stream in (the panel's
//      加解密 list reads this; it auto-populates without any button click) -------------
export type CapCategory = 'crypto' | 'net' | 'file' | 'system';

export interface Capture {
  displayId?:number;captureGeneration?:string;
  runtimeSource?:string;runtimeSeq?:string;agentInstanceId?:string;
  id: number; sessionId: string; deviceBinding?:Readonly<AgentDeviceBinding>; source: 'java' | 'native'; func: string; algo: string; op: string;
  category: CapCategory;
  inl: number; tid: number; tsNs: number; ts: number; hex: string; preview: string;
  /** SSL* for a TLS record (`0x…`). The host pairs HTTP/1.1 on this, per session. */
  conn?: string;
  /** Target package. Stamped at ingest so the record stays with the app after the process exits and its session is pruned. */
  package?: string;
  keyHex?: string; ivHex?: string; outHex?: string;
  outl?:number; keyl?:number; ivl?:number;
  recordSchema?:string; javaTarget?:string; javaTargetTruncated?:boolean; javaHookId?:number;
  captureMethodId?:string; inputBytesPresent?:boolean; inputScope?:string;
  cryptoObjectId?:string; cryptoFlowId?:string; inputTotalBytes?:string; inputUpdateCount?:number;
  inputComplete?:boolean; inputTruncated?:boolean; inputGap?:boolean;
  cryptoFamily?:string; outputTotalBytes?:string; outputComplete?:boolean; outputTruncated?:boolean; outputGap?:boolean;
  aadHex?:string; aadl?:number; aadTotalBytes?:string; aadUpdateCount?:number; aadComplete?:boolean; aadTruncated?:boolean; aadGap?:boolean;
  initializationObserved?:boolean; keyBytesPresent?:boolean; ivBytesPresent?:boolean;


  /** Absolute path for a file open/read/write. Empty when the agent did not resolve the descriptor. */
  path?: string;
  /**
   * Identity of a native-hook record, lifted out of its own payload at ingest (NATIVE_HOOK /
   * NATIVE_HOOK_MEM only). `seq` is numbered PER HOOK, so pairing a register event with its memory
   * record by seq alone silently mixes two hooks - that mistake produced two wrong conclusions during
   * the jdgs analysis. With hookId here, the pair is queryable instead of reconstructed by hand.
   */
  hookId?: number;
  seq?: number;
  /** "after" on the post-call memory record; absent on the register event and the pre-call copy. */
  phase?: string;
}

// WS-C: per-session honest capture accounting from the agent ring's capture_drain stats.
// seq/dropped/jdropped are CUMULATIVE IN THE AGENT PROCESS, while emitted counts only what THIS
// daemon session ingested — so the raw numbers cannot be compared directly after a daemon restart
// or an agent reconnect (the gap is permanent and reads as silent loss; measured 3455 records on
// 2026-10-01). base* is the snapshot taken with the session's FIRST drain response, and HEALTH IS
// REPORTED RELATIVE TO IT: the window is "since this daemon started watching", where the identity
// below is true. The raw agent counters are kept in `baseline` so nothing is hidden.
export interface CapStat {
  seq: number; emitted: number; dropped: number; jdropped: number; backlog: number;
  /** Native records the agent sender has popped into an in-flight push batch. */
  queued?: number;
  /** frameSeq of the pushed batch represented by queued, when the newest snapshot is a drain. */
  queuedSeq?: number;
  /** Highest pushed-batch frameSeq this daemon has already ingested. */
  pushedSeq?: number;
  /** Agent-side frame order. A drain can overtake a pushed batch while that batch serializes off-lock. */
  frameSeq?: number;
  /** Cumulative records the AGENT has popped out of its ring (its own counter). */
  drained: number;
  /** The AGENT's own identity residual (seq - drained - backlog - dropped) as it reported it in
   *  the last drain reply. Compared against agentLost below: if the agent says 0 while the daemon
   *  computes non-zero, the divergence is in the daemon's accounting, not in the ring. */
  agentResidual?: number | null;
  firstDropNs: number; lastDropNs: number; complete: boolean; ring: number; ts: number; announcedDrop?: boolean;
  base?: { seq: number; dropped: number; jdropped: number; drained: number; emitted: number };
}
