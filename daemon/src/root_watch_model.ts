// Root-watch argument normalization and bounded sample projection.

type Target={sessionId:string;pid:number;process?:string;package:string;uid:number;starttimeTicks?:string};

export type RootWatchTarget=Target;

function integer(value: unknown, fallback: number, lo: number, hi: number, name: string): number {
  const n = value === undefined ? fallback : value;
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < lo || n > hi) throw new Error(`${name} must be an integer ${lo}..${hi}`);
  return n;
}

function address(value: unknown, name: string): bigint {
  if (typeof value !== 'string' || !/^0x[0-9a-f]{1,16}$/i.test(value)) throw new Error(`${name} must be a hex address`);
  const n = BigInt(value);
  if (!n) throw new Error(`${name} must not be zero`);
  return n;
}

export function normalizeRootWatch(a: Record<string, any>) {
  const backend = a.backend ?? 'perf';
  if (backend !== 'perf' && backend !== 'ebpf_uprobe') throw new Error('backend must be perf or ebpf_uprobe');
  const isEbpfUprobe = backend === 'ebpf_uprobe';
  const allThreads = a.allThreads === true;
  const perCpu = a.perCpu === true;
  const excludeMainThread = a.excludeMainThread === true;
  const newThreadsOnly = a.newThreadsOnly === true;
  const stopOnHit = a.stopOnHit === true;
  if (a.allThreads !== undefined && typeof a.allThreads !== 'boolean') throw new Error('allThreads must be a boolean');
  if (a.perCpu !== undefined && typeof a.perCpu !== 'boolean') throw new Error('perCpu must be a boolean');
  if (a.excludeMainThread !== undefined && typeof a.excludeMainThread !== 'boolean') throw new Error('excludeMainThread must be a boolean');
  if (a.newThreadsOnly !== undefined && typeof a.newThreadsOnly !== 'boolean') throw new Error('newThreadsOnly must be a boolean');
  if (a.stopOnHit !== undefined && typeof a.stopOnHit !== 'boolean') throw new Error('stopOnHit must be a boolean');
  if (isEbpfUprobe) {
    if (allThreads || perCpu) throw new Error('allThreads/perCpu are not used with backend="ebpf_uprobe" (uprobes cover the whole process automatically when tid=0)');
    if (stopOnHit) throw new Error('stopOnHit is not used with backend="ebpf_uprobe" (eBPF snapshots synchronously in-kernel without SIGSTOP)');
    if (a.dynamicWatch !== undefined) throw new Error('dynamicWatch is only supported with backend="perf"');
    if (a.periodUs !== undefined) throw new Error('periodUs is only supported with backend="perf" mode="profile"');
  }
  if (allThreads && perCpu) throw new Error('perCpu:true cannot be combined with allThreads:true');
  if ((allThreads || perCpu) && a.tid !== undefined && a.tid !== 0) throw new Error('allThreads/perCpu cannot be combined with a nonzero tid');
  const tid = isEbpfUprobe
    ? integer(a.tid, 0, 0, 0x7fffffff, 'tid')
    : (allThreads || perCpu) ? 0 : integer(a.tid, 0, 1, 0x7fffffff, 'tid');
  if (newThreadsOnly && tid !== 0) throw new Error('newThreadsOnly:true requires tid=0 (process-wide scope)');
  if (newThreadsOnly && !isEbpfUprobe && !allThreads && !perCpu) throw new Error('newThreadsOnly:true requires allThreads:true, perCpu:true or backend="ebpf_uprobe"');
  const mode = a.mode ?? (isEbpfUprobe ? 'x' : 'w');
  if (isEbpfUprobe) {
    if (!['x', 'ret'].includes(mode)) throw new Error('backend="ebpf_uprobe" only supports mode="x" (entry) or mode="ret" (uretprobe)');
  } else if (!['w', 'r', 'rw', 'x', 'profile'].includes(mode)) {
    throw new Error('mode must be w, r, rw, x or profile');
  }
  const isProfile = mode === 'profile';
  if (isProfile && perCpu) throw new Error('perCpu:true cannot be combined with mode="profile"');
  if (isProfile && stopOnHit) throw new Error('stopOnHit:true cannot be combined with mode="profile"');
  const durationMs = integer(a.durationMs, 5000, 1, 30000, 'durationMs');
  const maxEvents = integer(a.maxEvents, isProfile ? 1024 : (isEbpfUprobe ? 256 : 128), 1, (isProfile || isEbpfUprobe) ? 8192 : 2048, 'maxEvents');
  const stackBytes = integer(a.stackBytes, (isProfile || isEbpfUprobe) ? 0 : 8192, 0, 16384, 'stackBytes');
  if (stackBytes % 8) throw new Error('stackBytes must be a multiple of 8');
  let width = 0;
  let addrHex = '0x0';
  let periodUs: number | undefined;
  if (isProfile) {
    if (a.addr !== undefined && a.addr !== '' && a.addr !== '0x0') throw new Error('addr is not used in profile mode');
    if (a.width !== undefined && a.width !== 0) throw new Error('width is not used in profile mode');
    periodUs = integer(a.periodUs, 500, 100, 100000, 'periodUs');
  } else {
    if (a.periodUs !== undefined) throw new Error('periodUs applies only to mode=profile');
    width = integer(a.width, (mode === 'x' || mode === 'ret') ? 4 : 8, 1, 8, 'width');
    const addr = address(a.addr, 'addr');
    if (![1, 2, 4, 8].includes(width) || addr % BigInt(width) || ((mode === 'x' || mode === 'ret') && width !== 4)) throw new Error('width must be 1/2/4/8 and address aligned; execution/ret breakpoints need width 4');
    addrHex = '0x' + addr.toString(16);
  }
  // Extra slots: at most 3 extra HW slots for perf (4 total), or 15 extra uprobes for ebpf_uprobe (16 total).
  const rawBps = a.breakpoints === undefined ? [] : a.breakpoints;
  const maxExtraBps = isEbpfUprobe ? 15 : 3;
  if (!Array.isArray(rawBps) || rawBps.length > maxExtraBps) throw new Error(`breakpoints must be an array of at most ${maxExtraBps} extra slots`);
  if (isProfile && rawBps.length > 0) throw new Error('breakpoints cannot be combined with mode=profile');
  const breakpoints = rawBps.map((value: Record<string, any>, index: number) => {
    if (!value || typeof value !== 'object') throw new Error(`breakpoints[${index}] must be an object`);
    const modeOf = value.mode ?? 'x';
    if (isEbpfUprobe) {
      if (!['x', 'ret'].includes(modeOf)) throw new Error(`breakpoints[${index}].mode must be x or ret for backend="ebpf_uprobe"`);
    } else if (!['w', 'r', 'rw', 'x'].includes(modeOf)) {
      throw new Error(`breakpoints[${index}].mode must be w, r, rw or x`);
    }
    const widthOf = integer(value.width, (modeOf === 'x' || modeOf === 'ret') ? 4 : 8, 1, 8, `breakpoints[${index}].width`);
    const addrOf = address(value.addr, `breakpoints[${index}].addr`);
    if (![1, 2, 4, 8].includes(widthOf) || addrOf % BigInt(widthOf) || ((modeOf === 'x' || modeOf === 'ret') && widthOf !== 4))
      throw new Error(`breakpoints[${index}] width must be 1/2/4/8 and address aligned; execution/ret breakpoints need width 4`);
    return `bp=0x${addrOf.toString(16)}:${widthOf}:${modeOf}`;
  });
  // Optional two-stage dynamic watchpoint: when Stage-1 mode=x bp[0] hits, arm HW watchpoint on (reg+offset) or *(reg+offset)+postOffset.
  let dynamicWatch: string | undefined;
  if (a.dynamicWatch !== undefined) {
    if (mode !== 'x') throw new Error('dynamicWatch requires Stage-1 mode="x"');
    const dw = a.dynamicWatch;
    if (!dw || typeof dw !== 'object') throw new Error('dynamicWatch must be an object { reg, offset?, deref?, postOffset?, width?, mode? }');
    const reg = String(dw.reg ?? '').trim().toLowerCase();
    if (!/^(x(?:[0-9]|[12][0-9]|30)|sp|lr)$/.test(reg)) throw new Error('dynamicWatch.reg must be x0..x30, sp or lr');
    const dwDeref = dw.deref === true;
    if (dw.deref !== undefined && typeof dw.deref !== 'boolean') throw new Error('dynamicWatch.deref must be a boolean');
    if (dw.postOffset !== undefined && !dwDeref) throw new Error('dynamicWatch.postOffset requires dynamicWatch.deref:true');
    const dwOff = dw.offset === undefined ? 0 : integer(dw.offset, 0, -65536, 65536, 'dynamicWatch.offset');
    const dwPostOff = dwDeref && dw.postOffset !== undefined ? integer(dw.postOffset, 0, -65536, 65536, 'dynamicWatch.postOffset') : 0;
    const dwWidth = integer(dw.width, 8, 1, 8, 'dynamicWatch.width');
    if (![1, 2, 4, 8].includes(dwWidth)) throw new Error('dynamicWatch.width must be 1/2/4/8');
    const dwMode = String(dw.mode ?? 'w');
    if (!['w', 'r', 'rw'].includes(dwMode)) throw new Error('dynamicWatch.mode must be w, r or rw');
    const offStr = dwOff > 0 ? `+${dwOff}` : dwOff < 0 ? `${dwOff}` : '';
    const postStr = dwDeref && dwPostOff !== 0 ? `@${dwPostOff}` : '';
    dynamicWatch = `dyn=${dwDeref ? '@' : ''}${reg}${offStr}${postStr}:${dwWidth}:${dwMode}`;
  }
  // Optional hit-time register filter: exact values OR inclusive range { reg, min, max }.
  let regFilter: string | undefined;
  if (a.regFilter !== undefined) {
    const rf = a.regFilter;
    if (!rf || typeof rf !== 'object') throw new Error('regFilter must be an object { reg, values } or { reg, min, max }');
    const reg = String(rf.reg ?? '').trim().toLowerCase();
    if (!/^(x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)$/.test(reg)) throw new Error('regFilter.reg must be x0..x30, sp, lr or pc');
    if (rf.min !== undefined || rf.max !== undefined) {
      if (typeof rf.min !== 'string' || !/^0x[0-9a-f]{1,16}$/i.test(rf.min) || typeof rf.max !== 'string' || !/^0x[0-9a-f]{1,16}$/i.test(rf.max)) {
        throw new Error('regFilter.min and regFilter.max must be hex values like 0x1000');
      }
      const lo = BigInt(rf.min), hi = BigInt(rf.max);
      if (lo > hi) throw new Error('regFilter.min must be <= regFilter.max');
      regFilter = `filter=${reg}=0x${lo.toString(16)}..0x${hi.toString(16)}`;
    } else {
      const rawVals = Array.isArray(rf.values) ? rf.values : (typeof rf.value === 'string' ? [rf.value] : []);
      if (!rawVals.length || rawVals.length > 16) throw new Error('regFilter.values must be an array of 1..16 hex values');
      const vals = rawVals.map((v: unknown, idx: number) => {
        if (typeof v !== 'string' || !/^0x[0-9a-f]{1,16}$/i.test(v)) throw new Error(`regFilter.values[${idx}] must be a hex value like 0x1234`);
        return '0x' + BigInt(v).toString(16);
      });
      regFilter = `filter=${reg}=${vals.join(',')}`;
    }
  }
  // eBPF V2: temporal TID gate, collector-side postFilter, anon-heap fallbackPerf, and compact bin outputFormat.
  let gate: string | undefined;
  if (a.gate !== undefined) {
    if (!isEbpfUprobe) throw new Error('gate is only supported with backend="ebpf_uprobe"');
    const g = a.gate;
    if (!g || typeof g !== 'object') throw new Error('gate must be an object { armAddr, ttlMs }');
    const arm = address(g.armAddr, 'gate.armAddr');
    if (arm % 4n !== 0n) throw new Error('gate.armAddr must be 4-byte aligned');
    const ttlMs = integer(g.ttlMs, 50, 1, 10000, 'gate.ttlMs');
    gate = `gate=0x${arm.toString(16)}:${ttlMs}`;
  }
  let postFilter: string | undefined;
  if (a.postFilter !== undefined) {
    if (!isEbpfUprobe) throw new Error('postFilter is only supported with backend="ebpf_uprobe"');
    const validPf = ['aes128_sched', 'aes256_sched', 'aes_sched', 'zlib_magic', 'min_entropy', 'ascii_prefix'];
    if (typeof a.postFilter !== 'string' || !validPf.includes(a.postFilter)) {
      throw new Error(`postFilter must be one of ${validPf.join(', ')}`);
    }
    postFilter = a.postFilter;
  }
  const fallbackPerf = a.fallbackPerf === true;
  if (a.fallbackPerf !== undefined && typeof a.fallbackPerf !== 'boolean') throw new Error('fallbackPerf must be a boolean');
  if (fallbackPerf && !isEbpfUprobe) throw new Error('fallbackPerf is only supported with backend="ebpf_uprobe"');
  const outputFormat = a.outputFormat ?? 'json';
  if (outputFormat !== 'json' && outputFormat !== 'bin') throw new Error('outputFormat must be json or bin');
  if (outputFormat === 'bin' && !isEbpfUprobe) throw new Error('outputFormat="bin" is only supported with backend="ebpf_uprobe"');

  // Memory windows are read by the collector at the moment of the hit; ebpf_uprobe V2 supports
  // 1KB-chunked reads up to 32 KiB per window / 64 KiB total and signed per-hop offsets (@-0x28).
  const rawMem = a.mem === undefined ? [] : typeof a.mem === 'string' ? [a.mem] : a.mem;
  if (!Array.isArray(rawMem) || rawMem.length > 6) throw new Error('mem must be a string or an array of at most 6 specs');
  const MEM_SPEC = /^@{0,3}(x([0-9]|[12][0-9]|30)|sp|lr|pc)([+-](0x[0-9a-f]+|\d+))?(@[+-]?(0x[0-9a-f]+|\d+))*(:([1-9][0-9]*|0x[1-9a-f][0-9a-f]{0,4}))?$/i;
  const maxWin = isEbpfUprobe ? 32768 : 1024;
  const maxTotal = isEbpfUprobe ? 65536 : 4096;
  let totalMemBytes = 0;
  const mem = rawMem.map((spec: unknown, index: number) => {
    if (typeof spec !== 'string' || spec.length === 0 || spec.length > 60 || !MEM_SPEC.test(spec))
      throw new Error(`mem[${index}] must look like [@[@]]REG[+/-OFFSET][@+/-HOP][:LEN] with REG=x0..x30, sp, lr or pc`);
    let size = 16;
    if (spec.includes(':')) {
      size = Number(spec.slice(spec.lastIndexOf(':') + 1));
      if (!Number.isInteger(size) || size < 1 || size > maxWin) throw new Error(`mem[${index}] length must be 1..${maxWin}`);
    }
    totalMemBytes += size;
    if (totalMemBytes > maxTotal) throw new Error(`total bytes across all mem windows must not exceed ${maxTotal}`);
    return spec.toLowerCase();
  });
  return {
    tid, addr: addrHex, width, mode, durationMs, maxEvents, stackBytes, breakpoints, mem,
    ...(isEbpfUprobe ? { backend: 'ebpf_uprobe' } : {}),
    ...(allThreads ? { allThreads: true } : {}),
    ...(perCpu ? { perCpu: true } : {}),
    ...(excludeMainThread ? { excludeMainThread: true } : {}),
    ...(newThreadsOnly ? { newThreadsOnly: true } : {}),
    ...(stopOnHit ? { stopOnHit: true } : {}),
    ...(periodUs !== undefined ? { periodUs } : {}),
    ...(dynamicWatch ? { dynamicWatch } : {}),
    ...(regFilter ? { regFilter } : {}),
    ...(gate ? { gate } : {}),
    ...(postFilter ? { postFilter } : {}),
    ...(fallbackPerf ? { fallbackPerf: true } : {}),
    ...(outputFormat === 'bin' ? { outputFormat: 'bin' } : {}),
  };
}

// perf snapshots registers and the user stack in the kernel. In contrast, the
// helper's process_vm_readv happens later, after the target has resumed (unless
// stopOnHit paused the target via SIGSTOP and confirmed TASK_STOPPED, or the
// ebpf_uprobe backend snapshotted user memory synchronously inside the kernel
// uprobe handler via bpf_probe_read_user). Recover windows from the kernel
// stack when every dereference and byte is covered; never label an asynchronous
// heap read as an event-time snapshot.
function parseSignedBigInt(text: string): bigint {
  if (!text) return 0n;
  if (text[0] === '-') return -BigInt(text.slice(1));
  if (text[0] === '+') return BigInt(text.slice(1));
  return BigInt(text);
}

function projectMemoryWindow(window: any, regs: string[], stack: any) {
  const alreadyConsistent =
    (window?.source === 'process-memory-sigstop-paused' || window?.source === 'ebpf-uprobe-in-kernel') &&
    window?.snapshotConsistent === true;
  if (window?.source === 'ebpf-uprobe-in-kernel') return { ...window };
  const delayed = alreadyConsistent
    ? { ...window }
    : { ...window, source: 'process-memory-after-sample', snapshotConsistent: false };
  const match = /^(@{0,3})(x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)([+-](?:0x[0-9a-f]+|\d+))?((?:@[+-]?(?:0x[0-9a-f]+|\d+))*)(?::(0x[0-9a-f]+|\d+))?$/i.exec(window.spec ?? '');
  if (!match || !Array.isArray(regs) || typeof stack?.hex !== 'string' || typeof stack?.addr !== 'string') return delayed;
  const reg = match[2].toLowerCase();
  const index = reg === 'sp' ? 31 : reg === 'pc' ? 32 : reg === 'lr' ? 30 : Number(reg.slice(1));
  if (typeof regs[index] !== 'string' || !/^0x[0-9a-f]+$/i.test(regs[index])) return delayed;
  const bytes = Buffer.from(stack.hex, 'hex');
  const available = Math.min(bytes.length, Number(stack.got) || 0);
  const base = BigInt(stack.addr);
  const read = (at: bigint, size: number): Buffer | null => {
    const offset = at - base;
    return offset >= 0n && offset + BigInt(size) <= BigInt(available)
      ? bytes.subarray(Number(offset), Number(offset) + size) : null;
  };
  const initialOffset = parseSignedBigInt(match[3] ?? '');
  let at = BigInt.asUintN(64, BigInt(regs[index]) + initialOffset);
  const hops = match[4] ? match[4].slice(1).split('@').map(parseSignedBigInt) : [];
  if (hops.length > match[1].length) return delayed;
  for (let i = 0; i < match[1].length; i++) {
    const pointer = read(at, 8);
    if (!pointer || pointer.readBigUInt64LE() === 0n) return delayed;
    at = BigInt.asUintN(64, pointer.readBigUInt64LE() + (hops[i] ?? 0n));
  }
  const size = match[5] ? Number(match[5]) : 16;
  if (!Number.isSafeInteger(size) || size < 1 || size > 1024) return delayed;
  const captured = read(at, size);
  if (!captured) return delayed;
  const { error: _error, ...original } = window;
  return { ...original, addr: '0x' + at.toString(16), hex: captured.toString('hex'),
    source: 'kernel-stack-sample', snapshotConsistent: true };
}


export const ALL_THREADS_ZERO_SAMPLES_NOTE =
  'allThreads scans /proc/<pid>/task periodically (~5ms) and can miss short-lived newly spawned threads (including java_call command workers). For immediate coverage of newly created threads, use perCpu:true (or backend:"ebpf_uprobe" for mode:"x").';

export const EBPF_UPROBE_SCOPE_NOTE =
  'process-wide kernel uprobe; attachedThreads=0 is normal';

export const ARM64_REG_ORDER: readonly string[] = Object.freeze([
  ...Array.from({ length: 31 }, (_, i) => `x${i}`),
  'sp',
  'pc',
]);

function untagArm64Addr(raw: bigint): bigint {
  if (raw <= 0n) return raw;
  const topByte = (raw >> 56n) & 0xffn;
  if (topByte !== 0n && topByte !== 0xffn) {
    const low = raw & 0x00ffffffffffffffn;
    if (low !== 0n && (low >> 48n) === 0n) return low;
  }
  return raw;
}

function parseOptionalHexAddr(value: unknown): bigint | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!/^0x[0-9a-f]{1,16}$/i.test(trimmed)) return null;
  return untagArm64Addr(BigInt(trimmed));
}

function isPlausibleArm64CodeAddr(addr: bigint | null): addr is bigint {
  return addr !== null && addr >= 0x10000n && (addr >> 48n) === 0n && (addr & 3n) === 0n;
}

export interface UnwoundEbpfChain {
  chain: string[];
  truncated: boolean;
  source: 'ebpf-fp-stack-unwind' | 'ebpf-pc-lr-only';
  stopReason: string;
  note?: string;
}

/**
 * Recover an ARM64 caller chain for `ebpf_uprobe` events (whose kernel template does not emit
 * `bpf_get_stackid` callchains directly) by walking `x29` (FP) frame records `[next_fp, saved_lr]`
 * inside the synchronously captured in-kernel `stack` snapshot, seeded from hit registers `[pc, x30]`.
 */
export function unwindArm64FpChainFromSample(
  regs: unknown,
  stack: unknown,
  ip?: unknown,
  maxFrames = 32,
): UnwoundEbpfChain {
  const cap = Math.max(2, Math.min(64, Math.floor(maxFrames)));
  const regArr = Array.isArray(regs) ? regs : [];
  const pc = parseOptionalHexAddr(regArr[32]) ?? parseOptionalHexAddr(ip);
  const lr = parseOptionalHexAddr(regArr[30]);
  const fp = parseOptionalHexAddr(regArr[29]);

  const chain: string[] = [];
  if (isPlausibleArm64CodeAddr(pc)) chain.push('0x' + pc.toString(16));
  if (isPlausibleArm64CodeAddr(lr) && lr !== pc) chain.push('0x' + lr.toString(16));

  const stackObj = stack && typeof stack === 'object' ? (stack as Record<string, any>) : null;
  const stackBase = parseOptionalHexAddr(stackObj?.addr);
  const stackHex = typeof stackObj?.hex === 'string' ? stackObj.hex : '';
  const stackGot = Number(stackObj?.got) || 0;
  if (stackBase === null || !stackHex || stackGot < 16) {
    return {
      chain,
      truncated: false,
      source: 'ebpf-pc-lr-only',
      stopReason: 'no-stack-snapshot',
      note: 'eBPF uprobe does not emit kernel callchains directly; chain contains [pc, x30] from hit registers. Pass stackBytes=4096..16384 to enable host-side ARM64 x29 frame-pointer unwinding.',
    };
  }

  const buf = Buffer.from(stackHex, 'hex');
  const avail = Math.min(buf.length, stackGot);
  if (avail < 16) {
    return {
      chain,
      truncated: false,
      source: 'ebpf-pc-lr-only',
      stopReason: 'no-stack-snapshot',
      note: 'Captured stack snapshot is smaller than one 16-byte ARM64 frame record; chain contains [pc, x30] only. Increase stackBytes (4096..16384) for x29 unwinding.',
    };
  }
  const stackEnd = stackBase + BigInt(avail);

  if (fp === null || fp === 0n || (fp & 7n) !== 0n || fp < stackBase || fp + 16n > stackEnd) {
    const beyondWindow = fp !== null && (fp & 7n) === 0n && fp >= stackEnd && (fp - stackBase) <= 0x100000n;
    const stopReason = beyondWindow ? 'stack-snapshot-exhausted' : 'frame-pointer-omitted';
    const note = beyondWindow
      ? `Initial x29 (0x${fp!.toString(16)}) lies above the captured ${avail}-byte stack snapshot; increase stackBytes (up to 16384) to unwind deeper callers.`
      : 'Target frame omitted standard ARM64 x29 frame pointer (or x29 lay outside the captured stackBytes window); chain falls back to [pc, x30]. Use backend="perf" or native_hook(backtrace=true) when full kernel/DWARF unwinding is required.';
    return { chain, truncated: false, source: 'ebpf-pc-lr-only', stopReason, note };
  }

  let curFp = fp;
  let unwoundFromStack = 0;
  let stopReason = 'chain-end';
  let truncated = false;

  while (chain.length < cap) {
    const off = Number(curFp - stackBase);
    if (off < 0 || off + 16 > avail) {
      stopReason = 'stack-snapshot-exhausted';
      break;
    }
    const nextFp = untagArm64Addr(buf.readBigUInt64LE(off));
    const savedLr = untagArm64Addr(buf.readBigUInt64LE(off + 8));
    if (!isPlausibleArm64CodeAddr(savedLr)) {
      stopReason = savedLr === 0n ? 'chain-end' : 'invalid-saved-lr';
      break;
    }
    const savedLrHex = '0x' + savedLr.toString(16);
    if (chain.length === 0 || chain[chain.length - 1] !== savedLrHex) {
      chain.push(savedLrHex);
    }
    unwoundFromStack++;
    if (chain.length >= cap) {
      truncated = nextFp !== 0n && nextFp > curFp;
      stopReason = 'max-depth';
      break;
    }
    if (nextFp === 0n) {
      stopReason = 'chain-end';
      break;
    }
    if ((nextFp & 7n) !== 0n || nextFp <= curFp || (nextFp - curFp) > 0x100000n) {
      stopReason = 'non-ascending-fp';
      break;
    }
    if (nextFp < stackBase || nextFp + 16n > stackEnd) {
      stopReason = 'stack-snapshot-exhausted';
      break;
    }
    curFp = nextFp;
  }

  if (unwoundFromStack > 0) {
    const note = stopReason === 'stack-snapshot-exhausted'
      ? `Unwound ${chain.length} frame(s) via ARM64 x29/x30 + ${avail}-byte captured stack before FP exceeded stackBytes (increase stackBytes up to 16384 for deeper callers).`
      : undefined;
    return { chain, truncated, source: 'ebpf-fp-stack-unwind', stopReason, ...(note ? { note } : {}) };
  }
  return {
    chain,
    truncated: false,
    source: 'ebpf-pc-lr-only',
    stopReason,
    note: 'Could not read a valid ARM64 [next_fp, saved_lr] frame record at x29 (likely frame-pointer omission); chain contains [pc, x30] only.',
  };
}

export function annotateRootWatchStatus<T extends Record<string, any>>(
  state: T,
  spec?: { allThreads?: boolean; backend?: string },
): T & { note?: string; scopeNote?: string } {
  let out: any = state;
  const isAllThreads = spec?.allThreads === true || state?.allThreads === true;
  const samples = typeof state?.samples === 'number' ? state.samples : Number(state?.committedSeq ?? 0);
  if (isAllThreads && samples === 0 && !out?.note) {
    out = { ...out, note: ALL_THREADS_ZERO_SAMPLES_NOTE };
  }
  const isEbpf = spec?.backend === 'ebpf_uprobe' || state?.backend === 'ebpf_uprobe';
  if (isEbpf && !out?.scopeNote) {
    out = { ...out, scopeNote: EBPF_UPROBE_SCOPE_NOTE };
  }
  return out;
}

export function projectRootSample(record: any, a: Record<string, any>) {
  const { regs, stack, ...event } = record;
  if (Array.isArray(record.mem)) event.mem = record.mem.map((window: any) => projectMemoryWindow(window, regs, stack));
  if (
    record?.backend === 'ebpf_uprobe' &&
    (!Array.isArray(record.chain) || record.chain.length === 0)
  ) {
    const unwound = unwindArm64FpChainFromSample(regs, stack, record.ip);
    event.chain = unwound.chain;
    event.chainTruncated = unwound.truncated;
    event.chainSource = unwound.source;
    event.chainStopReason = unwound.stopReason;
    if (unwound.note) event.chainNote = unwound.note;
  }
  if (a.registers === true) {
    event.regs = regs;
    if (Array.isArray(regs)) event.regOrder = [...ARM64_REG_ORDER];
  }
  const size = integer(a.stackSize, 0, 0, 2048, 'stackSize');
  if (stack && typeof stack === 'object' && typeof stack.addr === 'string') {
    event.stack = { addr: stack.addr, requested: stack.requested, got: stack.got, short: stack.got < stack.requested };
    if (size) {
      const start = a.stackAddress === undefined ? BigInt(stack.addr) : address(a.stackAddress, 'stackAddress');
      const offset = start - BigInt(stack.addr);
      if (offset < 0n || offset > BigInt(stack.got)) throw new Error('stackAddress is outside the kernel snapshot');
      const bytes = Buffer.from(stack.hex ?? '', 'hex').subarray(Number(offset), Number(offset) + size);
      event.stackWindow = { addr: '0x' + start.toString(16), requested: size, got: bytes.length, short: bytes.length < size, hex: bytes.toString('hex') };
    }
  } else {
    event.stack = null;
    if (size) throw new Error('stack snapshot is not present in this sample');
  }
  return event;
}
