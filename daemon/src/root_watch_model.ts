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
  if (outputFormat === 'bin') throw new Error('invalid outputFormat "bin": the binary sidecar has no bounded authenticated transfer; outputFormat must be "json"');
  if (outputFormat !== 'json') throw new Error('outputFormat must be "json"');

  // Memory windows are read by the collector at the moment of the hit; ebpf_uprobe V2 supports
  // 1KB-chunked reads up to 32 KiB per window / 64 KiB total and signed per-hop offsets (@-0x28).
  // Offsets/lengths are base-16 only with an explicit 0x prefix; otherwise decimal without leading
  // zeros (matches the C parser, which must never interpret 010 as octal).
  const rawMem = a.mem === undefined ? [] : typeof a.mem === 'string' ? [a.mem] : a.mem;
  if (!Array.isArray(rawMem) || rawMem.length > 6) throw new Error('mem must be a string or an array of at most 6 specs');
  const MEM_SPEC = /^(@{0,3})(x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)([+-](?:0x[0-9a-f]+|0|[1-9][0-9]*))?((?:@[+-]?(?:0x[0-9a-f]+|0|[1-9][0-9]*))*)(?::([1-9][0-9]*|0x[1-9a-f][0-9a-f]{0,4}))?$/i;
  const maxWin = isEbpfUprobe ? 32768 : 1024;
  const maxTotal = isEbpfUprobe ? 65536 : 4096;
  let totalMemBytes = 0;
  const memSizes: number[] = [];
  const mem = rawMem.map((spec: unknown, index: number) => {
    const match = typeof spec === 'string' && spec.length > 0 && spec.length <= 60 ? MEM_SPEC.exec(spec) : null;
    if (!match)
      throw new Error(`mem[${index}] must look like [@[@]]REG[+/-OFFSET][@+/-HOP][:LEN] with REG=x0..x30, sp, lr or pc (decimal without leading zeros or 0x hex)`);
    const depth = match[1].length;
    const hopCount = match[4] ? match[4].split('@').length - 1 : 0;
    if (hopCount > depth) throw new Error(`mem[${index}] hop count must not exceed the number of leading @ dereferences`);
    let size = 16;
    if (match[5] !== undefined) {
      size = /^0x/i.test(match[5]) ? parseInt(match[5].slice(2), 16) : Number(match[5]);
      if (!Number.isInteger(size) || size < 1 || size > maxWin) throw new Error(`mem[${index}] length must be 1..${maxWin}`);
    }
    totalMemBytes += size;
    if (totalMemBytes > maxTotal) throw new Error(`total bytes across all mem windows must not exceed ${maxTotal}`);
    memSizes.push(size);
    return (spec as string).toLowerCase();
  });
  if (postFilter !== undefined) {
    const POST_FILTER_MIN_MEM: Record<string, number> = {
      aes128_sched: 176, aes256_sched: 240, aes_sched: 176,
      zlib_magic: 2, min_entropy:64, ascii_prefix: 8,
    };
    const need = POST_FILTER_MIN_MEM[postFilter];
    if (!memSizes.some(size => size >= need))
      throw new Error(`postFilter="${postFilter}" requires at least one mem window of >= ${need} bytes`);
  }
  if (fallbackPerf) {
    if (postFilter !== undefined) throw new Error('fallbackPerf:true cannot be combined with postFilter; the perf fallback cannot honor collector-side filtering');
    if (gate !== undefined) throw new Error('fallbackPerf:true cannot be combined with gate; the perf fallback cannot evaluate the eBPF TID gate');
    if (tid > 0) throw new Error('fallbackPerf:true requires tid=0; the perf fallback is per-CPU process-wide and cannot filter one thread');
    if (mode === 'ret' || breakpoints.some(bp => bp.endsWith(':ret'))) throw new Error('fallbackPerf:true requires entry/x breakpoints; the perf fallback cannot emulate return uretprobes');
    if (maxEvents > 2048) throw new Error('fallbackPerf:true requires maxEvents <= 2048');
    if (memSizes.some(size => size > 1024) || memSizes.reduce((sum, size) => sum + size, 0) > 4096)
      throw new Error('fallbackPerf:true requires each mem window <= 1024 bytes and total <= 4096 bytes');
  }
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
  };
}

// perf snapshots registers and the user stack in the kernel. In contrast, the
// helper's process_vm_readv happens later, after the target has resumed (unless
// stopOnHit paused the target via SIGSTOP and confirmed TASK_STOPPED, or the
// ebpf_uprobe backend snapshotted user memory synchronously inside the kernel
// uprobe handler via bpf_probe_read_user). Recover windows from the kernel
// stack when every dereference and byte is covered; never label an asynchronous
// heap read as an event-time snapshot.
function projectMemoryWindow(window: any, regs: string[], stack: any) {
  const alreadyConsistent =
    (window?.source === 'process-memory-sigstop-paused' || window?.source === 'ebpf-uprobe-in-kernel') &&
    window?.snapshotConsistent === true;
  if (window?.source === 'ebpf-uprobe-in-kernel') return { ...window };
  const delayed = alreadyConsistent
    ? { ...window }
    : { ...window, source: 'process-memory-after-sample', snapshotConsistent: false };
  const match = /^(@{0,3})(x(?:[0-9]|[12][0-9]|30)|sp|lr|pc)([+-](?:0x[0-9a-f]+|0|[1-9][0-9]*))?((?:@[+-]?(?:0x[0-9a-f]+|0|[1-9][0-9]*))*)(?::(0x[1-9a-f][0-9a-f]{0,4}|[1-9][0-9]*))?$/i.exec(window.spec ?? '');
  if (!match || !Array.isArray(regs) || typeof stack?.hex !== 'string') return delayed;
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
  const offsetText = match[3];
  const initialOffset = !offsetText ? 0n : (offsetText[0] === '-' ? -1n : 1n) * BigInt(offsetText.slice(1));
  let at = BigInt.asUintN(64, BigInt(regs[index]) + initialOffset);
  const hops = match[4] ? match[4].slice(1).split('@').map(value => {
    const negative = value[0] === '-';
    const body = value[0] === '-' || value[0] === '+' ? value.slice(1) : value;
    const magnitude = BigInt(body);
    return negative ? -magnitude : magnitude;
  }) : [];
  if (hops.length > match[1].length) return delayed;
  for (let i = 0; i < match[1].length; i++) {
    const pointer = read(at, 8);
    if (!pointer || pointer.readBigUInt64LE() === 0n) return delayed;
    at = BigInt.asUintN(64, pointer.readBigUInt64LE() + (hops[i] ?? 0n));
  }
  const size = match[5] ? (/^0x/i.test(match[5]) ? parseInt(match[5].slice(2), 16) : Number(match[5])) : 16;
  if (!Number.isSafeInteger(size) || size < 1 || size > 1024) return delayed;
  const captured = read(at, size);
  if (!captured) return delayed;
  const { error: _error, ...original } = window;
  return { ...original, addr: '0x' + at.toString(16), hex: captured.toString('hex'),
    source: 'kernel-stack-sample', snapshotConsistent: true };
}


export function projectRootSample(record: any, a: Record<string, any>) {
  const { regs, stack, ...event } = record;
  if (Array.isArray(record.mem)) event.mem = record.mem.map((window: any) => projectMemoryWindow(window, regs, stack));
  if (a.registers === true) event.regs = regs;
  const size = integer(a.stackSize, 0, 0, 2048, 'stackSize');
  event.stack = { addr: stack.addr, requested: stack.requested, got: stack.got, short: stack.got < stack.requested };
  if (size) {
    const start = a.stackAddress === undefined ? BigInt(stack.addr) : address(a.stackAddress, 'stackAddress');
    const offset = start - BigInt(stack.addr);
    if (offset < 0n || offset > BigInt(stack.got)) throw new Error('stackAddress is outside the kernel snapshot');
    const bytes = Buffer.from(stack.hex, 'hex').subarray(Number(offset), Number(offset) + size);
    event.stackWindow = { addr: '0x' + start.toString(16), requested: size, got: bytes.length, short: bytes.length < size, hex: bytes.toString('hex') };
  }
  return event;
}
