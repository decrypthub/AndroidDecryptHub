// Host-side VMP trace analysis engine:
// - Memory-aware backward taint slicing (follows str -> ldr across VM register files & stack spills)
// - Differential trace comparison (first PC divergence, first register/memory data divergence)
// - VMP dispatcher / handler detection, handler folding, lookup-table (S-box/T-table/WB-AES) & VM-state hotspot detection.
// Pure PC-side analysis over persisted JSONL rows; zero device/agent complexity.

export interface TraceMemAccess {
  op: 'r' | 'w' | 'rw';
  addr: string;
  size: number;
  val: string;
}

export interface TraceRow {
  seq: number;
  addr: string;
  text: string;
  mem?: TraceMemAccess[];
  sp?: string;
  regs?: string[];
}

const regName = (s: string): string => {
  const lower = s.trim().toLowerCase();
  if (/^w([0-9]+)$/.test(lower)) return 'x' + lower.slice(1);
  if (lower === 'wsp') return 'sp';
  if (lower === 'fp') return 'x29';
  if (lower === 'lr') return 'x30';
  return lower;
};

const isCanonicalReg = (r: string): boolean => /^(x(?:[0-9]|[12][0-9]|30)|sp)$/.test(r);
const isZeroReg = (s: string): boolean => {
  const l = s.trim().toLowerCase();
  return l === 'xzr' || l === 'wzr';
};

function parseHexAddr(v: string): bigint {
  return BigInt(/^0x/i.test(v) ? v : `0x${v}`);
}

function addBytes(set: Set<bigint>, base: bigint, size: number) {
  const capped = Math.max(1, Math.min(size, 64));
  for (let i = 0; i < capped; i++) set.add(base + BigInt(i));
}

function overlapsBytes(set: Set<bigint>, base: bigint, size: number): boolean {
  const capped = Math.max(1, Math.min(size, 64));
  for (let i = 0; i < capped; i++) if (set.has(base + BigInt(i))) return true;
  return false;
}

function clearBytes(set: Set<bigint>, base: bigint, size: number) {
  const capped = Math.max(1, Math.min(size, 64));
  for (let i = 0; i < capped; i++) set.delete(base + BigInt(i));
}

function mergeByteRanges(bytes: Set<bigint>): Array<{ addr: string; size: number }> {
  if (bytes.size === 0) return [];
  const sorted = [...bytes].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const ranges: Array<{ addr: string; size: number }> = [];
  let start = sorted[0], prev = sorted[0];
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i] === prev + 1n) {
      prev = sorted[i];
    } else {
      ranges.push({ addr: `0x${start.toString(16)}`, size: Number(prev - start + 1n) });
      start = sorted[i];
      prev = sorted[i];
    }
  }
  ranges.push({ addr: `0x${start.toString(16)}`, size: Number(prev - start + 1n) });
  return ranges;
}

const HARMLESS_MNEM = /^(nop|hint|ret|b|b\.[a-z]+|cbz|cbnz|tbz|tbnz|cmp|cmn|tst|dmb|dsb|isb|prfm)$/;
const STORE_MNEM = /^(str|strb|strh|stur|sturb|sturh|stp|stnp|stlr|stlrb|stlrh)$/;
const LOAD_MNEM = /^(ldr|ldrb|ldrh|ldrsw|ldrsh|ldrsb|ldur|ldurb|ldurh|ldursw|ldursh|ldursb|ldp|ldnp|ldar|ldarb|ldarh)$/;
const SUPPORTED_ALU = /^(mov|movz|movn|movk|add|adds|sub|subs|adc|adcs|sbc|sbcs|neg|negs|eor|eon|and|ands|orr|orn|bic|bics|mvn|lsl|lsr|asr|ror|extr|rev|rev16|rev32|rbit|uxtb|uxth|uxtw|sxtb|sxth|sxtw|ubfx|sbfx|bfi|bfxil|ubfm|sbfm|bfm|adr|adrp|mul|madd|msub|smull|umull|umulh|smulh|udiv|sdiv|csel|csinc|csinv|csneg|cset|csetm|cinc|cinv|cneg)$/;

export interface SliceOptions {
  register?: string;
  memAddr?: string;
  memSize?: number;
  includeAddressDeps?: boolean;
}

export function sliceTraceRows(rows: TraceRow[], opts: SliceOptions) {
  const neededRegs = new Set<string>();
  const neededBytes = new Set<bigint>();
  let seedReg: string | null = null;
  let seedMem: { addr: string; size: number } | null = null;

  if (opts.register !== undefined && String(opts.register).trim() !== '') {
    const reg = regName(String(opts.register));
    if (!isCanonicalReg(reg)) throw new Error('register must be x0..x30/w0..w30/sp');
    neededRegs.add(reg);
    seedReg = reg;
  }
  if (opts.memAddr !== undefined && String(opts.memAddr).trim() !== '') {
    const raw = String(opts.memAddr).trim();
    if (!/^(?:0x)?[0-9a-f]{1,16}$/i.test(raw)) throw new Error('memAddr must be a hexadecimal address');
    const base = parseHexAddr(raw);
    const size = opts.memSize === undefined ? 8 : Math.trunc(Number(opts.memSize));
    if (!Number.isSafeInteger(size) || size < 1 || size > 64) throw new Error('memSize must be 1..64');
    addBytes(neededBytes, base, size);
    seedMem = { addr: `0x${base.toString(16)}`, size };
  }
  if (!seedReg && !seedMem) throw new Error('slice requires register or memAddr');

  const includeAddrDeps = opts.includeAddressDeps === true;
  const selected: any[] = [];
  let barrier: { seq: number; reason: string } | null = null;
  let memoryHops = 0;

  for (let i = rows.length - 1; i >= 0 && (neededRegs.size > 0 || neededBytes.size > 0); i--) {
    const r = rows[i];
    const parts = r.text.trim().toLowerCase().split(/\s+/);
    const m = parts[0] ?? '';
    const operands = parts.slice(1).join(' ');
    const bracketIdx = operands.indexOf('[');
    const preBracket = bracketIdx >= 0 ? operands.slice(0, bracketIdx) : operands;
    const inBracket = bracketIdx >= 0 ? operands.slice(bracketIdx) : '';
    const regTokens = (text: string) => [...text.matchAll(/\b(?:[xw](?:[12]?[0-9]|30|zr)|wsp|sp|fp|lr)\b/g)].map(x => x[0]);
    const preRegs = regTokens(preBracket);
    const addrRegs = regTokens(inBracket).filter(t => !isZeroReg(t)).map(regName).filter(isCanonicalReg);
    const allRegs = regTokens(operands).filter(t => !isZeroReg(t)).map(regName).filter(isCanonicalReg);
    const hasWriteback = /\]!|\],/.test(operands);

    if (HARMLESS_MNEM.test(m) && !hasWriteback) continue;

    // 1. Store instructions: propagate byte taint back into stored source register(s).
    if (STORE_MNEM.test(m)) {
      const writes = (r.mem ?? []).filter(a => a.op === 'w' || a.op === 'rw');
      let touched = false;
      const touchedMem: TraceMemAccess[] = [];
      if (writes.length > 0 && neededBytes.size > 0) {
        const isPair = m === 'stp' || m === 'stnp';
        if (isPair && preRegs.length >= 2) {
          if (writes.length >= 2) {
            const w0 = writes[0], w1 = writes[1];
            const b0 = parseHexAddr(w0.addr), b1 = parseHexAddr(w1.addr);
            if (overlapsBytes(neededBytes, b0, w0.size)) {
              clearBytes(neededBytes, b0, w0.size);
              if (!isZeroReg(preRegs[0])) neededRegs.add(regName(preRegs[0]));
              touchedMem.push(w0); touched = true;
            }
            if (overlapsBytes(neededBytes, b1, w1.size)) {
              clearBytes(neededBytes, b1, w1.size);
              if (!isZeroReg(preRegs[1])) neededRegs.add(regName(preRegs[1]));
              touchedMem.push(w1); touched = true;
            }
          } else {
            const w = writes[0];
            const base = parseHexAddr(w.addr);
            const half = Math.max(1, Math.floor(w.size / 2));
            if (overlapsBytes(neededBytes, base, half)) {
              clearBytes(neededBytes, base, half);
              if (!isZeroReg(preRegs[0])) neededRegs.add(regName(preRegs[0]));
              touched = true;
            }
            if (overlapsBytes(neededBytes, base + BigInt(half), w.size - half)) {
              clearBytes(neededBytes, base + BigInt(half), w.size - half);
              if (!isZeroReg(preRegs[1])) neededRegs.add(regName(preRegs[1]));
              touched = true;
            }
            if (touched) touchedMem.push(w);
          }
        } else {
          for (const w of writes) {
            const base = parseHexAddr(w.addr);
            if (overlapsBytes(neededBytes, base, w.size)) {
              clearBytes(neededBytes, base, w.size);
              if (preRegs[0] && !isZeroReg(preRegs[0])) neededRegs.add(regName(preRegs[0]));
              touchedMem.push(w); touched = true;
            }
          }
        }
      }
      if (touched) {
        memoryHops++;
        if (includeAddrDeps) for (const ar of addrRegs) neededRegs.add(ar);
        selected.push({ ...r, reason: 'memory-write', memTouched: touchedMem });
        continue;
      }
      if (hasWriteback && addrRegs.length > 0 && neededRegs.has(addrRegs[0])) {
        selected.push({ ...r, reason: 'writeback-base' });
        continue;
      }
      continue;
    }

    // 2. Load instructions: if recorded mem reads exist, cross memory seamlessly; else preserve conservative barrier.
    if (LOAD_MNEM.test(m)) {
      const isPair = m === 'ldp' || m === 'ldnp';
      const rawDests = isPair ? preRegs.slice(0, 2) : preRegs.slice(0, 1);
      const dests = rawDests.map((t, idx) => ({ idx, raw: t, reg: isZeroReg(t) ? '' : regName(t) }));
      const matched = dests.filter(d => d.reg && neededRegs.has(d.reg));
      if (matched.length === 0) {
        if (hasWriteback && addrRegs.length > 0 && neededRegs.has(addrRegs[0])) {
          selected.push({ ...r, reason: 'writeback-base' });
        }
        continue;
      }
      const reads = (r.mem ?? []).filter(a => a.op === 'r' || a.op === 'rw');
      if (reads.length === 0) {
        selected.push({ ...r, reason: 'memory input' });
        barrier = { seq: r.seq, reason: 'memory provenance requires recorded access addresses and values' };
        break;
      }
      const touchedMem: TraceMemAccess[] = [];
      if (isPair && dests.length === 2) {
        if (reads.length >= 2) {
          for (const d of matched) {
            neededRegs.delete(d.reg);
            const acc = reads[d.idx];
            if (acc) { addBytes(neededBytes, parseHexAddr(acc.addr), acc.size); touchedMem.push(acc); }
          }
        } else {
          const acc = reads[0];
          const base = parseHexAddr(acc.addr);
          const half = Math.max(1, Math.floor(acc.size / 2));
          for (const d of matched) {
            neededRegs.delete(d.reg);
            addBytes(neededBytes, d.idx === 0 ? base : base + BigInt(half), d.idx === 0 ? half : acc.size - half);
          }
          touchedMem.push(acc);
        }
      } else {
        for (const d of matched) neededRegs.delete(d.reg);
        for (const acc of reads) { addBytes(neededBytes, parseHexAddr(acc.addr), acc.size); touchedMem.push(acc); }
      }
      memoryHops++;
      if (includeAddrDeps) for (const ar of addrRegs) neededRegs.add(ar);
      selected.push({ ...r, reason: 'memory-read', memTouched: touchedMem });
      continue;
    }

    // 3. Supported ALU / bitfield / conditional-select instructions.
    if (!SUPPORTED_ALU.test(m)) {
      if (neededRegs.size > 0 || neededBytes.size > 0) {
        barrier = { seq: r.seq, reason: `unsupported instruction or call: ${m}` };
        break;
      }
      continue;
    }
    const destination = (operands.split(',')[0] ?? '').trim();
    if (isZeroReg(destination)) continue;
    const dst = regName(destination);
    if (!isCanonicalReg(dst)) {
      barrier = { seq: r.seq, reason: 'unrecognized destination operand' };
      break;
    }
    if (!neededRegs.has(dst)) continue;
    selected.push(r);
    neededRegs.delete(dst);
    if (m === 'movk' || m === 'bfi' || m === 'bfxil') neededRegs.add(dst);
    // Source operands are every non-zero register after the first operand.
    const restOps = operands.slice(operands.indexOf(',') + 1);
    const srcRegs = operands.includes(',')
      ? regTokens(restOps).filter(t => !isZeroReg(t)).map(regName).filter(isCanonicalReg)
      : allRegs.slice(1);
    for (const src of srcRegs) neededRegs.add(src);
  }

  const unresolvedRegs = [...neededRegs];
  const unresolvedMem = mergeByteRanges(neededBytes);
  return {
    register: seedReg,
    memSeed: seedMem,
    selected: selected.reverse(),
    memoryHops,
    unresolved: unresolvedRegs,
    unresolvedMem,
    barrier,
    complete: !barrier && unresolvedRegs.length === 0 && unresolvedMem.length === 0,
  };
}

export function diffTraceRows(rowsA: TraceRow[], rowsB: TraceRow[]) {
  const minLen = Math.min(rowsA.length, rowsB.length);
  let firstPcDivergence: any = null;
  let firstDataDivergence: any = null;
  const divergentWritesMap = new Map<string, { addr: string; pc: string; seq: number; valA: string; valB: string; count: number }>();
  const pcsA = new Map<string, number>();
  const pcsB = new Map<string, number>();

  for (const r of rowsA) pcsA.set(r.addr, (pcsA.get(r.addr) ?? 0) + 1);
  for (const r of rowsB) pcsB.set(r.addr, (pcsB.get(r.addr) ?? 0) + 1);

  for (let i = 0; i < minLen; i++) {
    const a = rowsA[i], b = rowsB[i];
    if (a.addr !== b.addr) {
      if (!firstPcDivergence) {
        firstPcDivergence = {
          index: i,
          seqA: a.seq,
          seqB: b.seq,
          pcA: a.addr,
          pcB: b.addr,
          textA: a.text,
          textB: b.text,
          contextBefore: rowsA.slice(Math.max(0, i - 3), i).map(x => ({ seq: x.seq, addr: x.addr, text: x.text })),
        };
      }
      break;
    }
    // Same PC: check memory and register data divergence.
    const memA = a.mem ?? [], memB = b.mem ?? [];
    const memDiffs: any[] = [];
    const mLen = Math.max(memA.length, memB.length);
    for (let mi = 0; mi < mLen; mi++) {
      const ma = memA[mi], mb = memB[mi];
      if (!ma || !mb || ma.op !== mb.op || ma.addr !== mb.addr || ma.val !== mb.val || ma.size !== mb.size) {
        memDiffs.push({ a: ma ?? null, b: mb ?? null });
        if (ma && mb && (ma.op === 'w' || ma.op === 'rw') && ma.addr === mb.addr && ma.val !== mb.val) {
          const prev = divergentWritesMap.get(ma.addr);
          if (prev) prev.count++;
          else if (divergentWritesMap.size < 64) {
            divergentWritesMap.set(ma.addr, { addr: ma.addr, pc: a.addr, seq: a.seq, valA: ma.val, valB: mb.val, count: 1 });
          }
        }
      }
    }
    const regDiffs: Array<{ reg: string; valA: string; valB: string }> = [];
    if (Array.isArray(a.regs) && Array.isArray(b.regs)) {
      const rLen = Math.min(a.regs.length, b.regs.length);
      for (let ri = 0; ri < rLen; ri++) {
        if (a.regs[ri] !== b.regs[ri]) {
          regDiffs.push({ reg: `x${ri}`, valA: a.regs[ri], valB: b.regs[ri] });
        }
      }
      if (a.sp && b.sp && a.sp !== b.sp) regDiffs.push({ reg: 'sp', valA: a.sp, valB: b.sp });
    }
    if (!firstDataDivergence && (memDiffs.length > 0 || regDiffs.length > 0)) {
      firstDataDivergence = {
        index: i,
        seq: a.seq,
        pc: a.addr,
        text: a.text,
        memDiffs: memDiffs.slice(0, 4),
        regDiffs: regDiffs.slice(0, 12),
      };
    }
  }

  let sharedPcs = 0;
  const onlyInA: Array<{ pc: string; hits: number }> = [];
  const onlyInB: Array<{ pc: string; hits: number }> = [];
  for (const [pc, hits] of pcsA) {
    if (pcsB.has(pc)) sharedPcs++;
    else onlyInA.push({ pc, hits });
  }
  for (const [pc, hits] of pcsB) {
    if (!pcsA.has(pc)) onlyInB.push({ pc, hits });
  }
  onlyInA.sort((x, y) => y.hits - x.hits);
  onlyInB.sort((x, y) => y.hits - x.hits);

  return {
    countA: rowsA.length,
    countB: rowsB.length,
    alignedPrefix: firstPcDivergence ? firstPcDivergence.index : minLen,
    identicalControlFlow: !firstPcDivergence && rowsA.length === rowsB.length,
    firstPcDivergence,
    firstDataDivergence,
    divergentMemoryWrites: [...divergentWritesMap.values()],
    pcSummary: {
      uniquePcsA: pcsA.size,
      uniquePcsB: pcsB.size,
      sharedPcs,
      onlyInA: onlyInA.slice(0, 16),
      onlyInB: onlyInB.slice(0, 16),
    },
  };
}

const INDIRECT_BRANCH = /^(br|blr|braa|braaz|brab|brabz|blraa|blraaz|blrab|blrabz)$/;
const CRYPTO_OP = /^(eor|eon|ror|lsl|lsr|asr|and|ands|orr|orn|bic|bics|madd|msub|mul|umull|smull|rev|rev16|rev32|rbit|aese|aesd|aesmc|aesimc|sha256h|sha256h2|sha256su0|sha256su1|sha1c|sha1p|sha1m|sha1su0|sha1su1|pmull|pmull2)$/;

interface PageProfile {
  pageBase: bigint;
  reads: number;
  writes: number;
  minAddr: bigint;
  maxAddr: bigint;
  readOffsets: Set<number>;
  writeOffsets: Set<number>;
  readerPcs: Map<string, number>;
  writerPcs: Map<string, number>;
}

function classifyTableSpan(span: number): string {
  if (span >= 192 && span <= 320) return '~256B (S-box / byte-table candidate)';
  if (span >= 900 && span <= 1280) return '~1KB (single T-table / 256x32b LUT candidate)';
  if (span >= 3500 && span <= 4608) return '~4KB (4xT-table / AES lookup-table candidate)';
  if (span > 4608 && span <= 65536) return `${span}B (large / white-box LUT candidate)`;
  return `${span}B (read-only lookup table candidate)`;
}

export function analyzeVmpRows(rows: TraceRow[]) {
  const dispatchers = new Map<string, { insn: string; hits: number; targets: Map<string, number>; seqs: Array<{ seq: number; target: string }> }>();
  const pages = new Map<string, PageProfile>();
  let totalMemReads = 0, totalMemWrites = 0, totalCryptoOps = 0;

  const bucketCount = Math.min(16, Math.max(1, rows.length));
  const bucketSize = Math.max(1, Math.ceil(rows.length / bucketCount));
  const windows = Array.from({ length: bucketCount }, (_, bi) => ({
    window: bi,
    startSeq: bi * bucketSize,
    endSeq: Math.min(rows.length - 1, (bi + 1) * bucketSize - 1),
    totalInsns: 0,
    cryptoOps: 0,
    indirectBranches: 0,
    memReads: 0,
    memWrites: 0,
  }));

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const m = (r.text.trim().split(/\s+/)[0] ?? '').toLowerCase();
    const bi = Math.min(bucketCount - 1, Math.floor(i / bucketSize));
    const win = windows[bi];
    win.totalInsns++;

    if (CRYPTO_OP.test(m)) {
      totalCryptoOps++;
      win.cryptoOps++;
    }
    if (INDIRECT_BRANCH.test(m)) {
      win.indirectBranches++;
      if (i + 1 < rows.length) {
        const nextPc = rows[i + 1].addr;
        let d = dispatchers.get(r.addr);
        if (!d) {
          d = { insn: r.text.trim(), hits: 0, targets: new Map(), seqs: [] };
          dispatchers.set(r.addr, d);
        }
        d.hits++;
        d.targets.set(nextPc, (d.targets.get(nextPc) ?? 0) + 1);
        if (d.seqs.length < 256) d.seqs.push({ seq: r.seq, target: nextPc });
      }
    }

    if (Array.isArray(r.mem)) {
      for (const acc of r.mem) {
        const addr = parseHexAddr(acc.addr);
        const pageBase = addr & ~0xfffn;
        const pageKey = pageBase.toString(16);
        let p = pages.get(pageKey);
        if (!p) {
          p = {
            pageBase,
            reads: 0,
            writes: 0,
            minAddr: addr,
            maxAddr: addr + BigInt(Math.max(1, acc.size) - 1),
            readOffsets: new Set(),
            writeOffsets: new Set(),
            readerPcs: new Map(),
            writerPcs: new Map(),
          };
          pages.set(pageKey, p);
        }
        if (addr < p.minAddr) p.minAddr = addr;
        const hi = addr + BigInt(Math.max(1, acc.size) - 1);
        if (hi > p.maxAddr) p.maxAddr = hi;
        const off = Number(addr - pageBase);
        if (acc.op === 'r' || acc.op === 'rw') {
          p.reads++; totalMemReads++; win.memReads++;
          if (p.readOffsets.size < 4096) p.readOffsets.add(off);
          if (p.readerPcs.size < 64 || p.readerPcs.has(r.addr)) {
            p.readerPcs.set(r.addr, (p.readerPcs.get(r.addr) ?? 0) + 1);
          }
        }
        if (acc.op === 'w' || acc.op === 'rw') {
          p.writes++; totalMemWrites++; win.memWrites++;
          if (p.writeOffsets.size < 4096) p.writeOffsets.add(off);
          if (p.writerPcs.size < 64 || p.writerPcs.has(r.addr)) {
            p.writerPcs.set(r.addr, (p.writerPcs.get(r.addr) ?? 0) + 1);
          }
        }
      }
    }
  }

  const allIndirect = [...dispatchers.entries()].map(([pc, d]) => ({
    pc,
    insn: d.insn,
    hits: d.hits,
    uniqueTargets: d.targets.size,
    likelyVmpDispatcher: (d.hits >= 4 && d.targets.size >= 3) || (d.hits >= 8 && d.targets.size >= 2),
    topTargets: [...d.targets.entries()].sort((a, b) => b[1] - a[1]).slice(0, 24).map(([target, hits]) => ({ target, hits })),
    _seqs: d.seqs,
  })).sort((a, b) => (b.hits * b.uniqueTargets) - (a.hits * a.uniqueTargets));

  const primary = allIndirect.find(d => d.likelyVmpDispatcher) ?? null;
  let foldedHandlers: any = null;
  if (primary) {
    const seqs = primary._seqs;
    const transitions = seqs.slice(0, 128).map((item, idx) => ({
      dispatchIndex: idx,
      dispatchSeq: item.seq,
      handlerPc: item.target,
      insnsInHandler: idx + 1 < seqs.length ? seqs[idx + 1].seq - item.seq : null,
    }));
    const spans = transitions.map(t => t.insnsInHandler).filter((v): v is number => v !== null && v > 0);
    const avgInsns = spans.length ? Math.round((spans.reduce((a, b) => a + b, 0) / spans.length) * 10) / 10 : null;
    foldedHandlers = {
      dispatcherPc: primary.pc,
      dispatcherInsn: primary.insn,
      totalDispatches: primary.hits,
      uniqueHandlers: primary.uniqueTargets,
      avgArmInsnsPerHandler: avgInsns,
      sequencePreview: transitions,
    };
  }

  const topPcs = (m: Map<string, number>) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([pc, count]) => ({ pc, count }));
  const lookupTableCandidates: any[] = [];
  const vmStateRegionCandidates: any[] = [];

  for (const p of pages.values()) {
    const span = Number(p.maxAddr - p.minAddr + 1n);
    if (p.writes === 0 && p.reads >= 16 && p.readOffsets.size >= 8 && span <= 65536) {
      lookupTableCandidates.push({
        base: `0x${p.minAddr.toString(16)}`,
        end: `0x${(p.maxAddr + 1n).toString(16)}`,
        spanBytes: span,
        reads: p.reads,
        uniqueOffsets: p.readOffsets.size,
        hint: classifyTableSpan(span),
        topReaderPcs: topPcs(p.readerPcs),
      });
    } else if (p.reads >= 8 && p.writes >= 8 && p.readOffsets.size + p.writeOffsets.size <= 256) {
      vmStateRegionCandidates.push({
        base: `0x${p.minAddr.toString(16)}`,
        end: `0x${(p.maxAddr + 1n).toString(16)}`,
        spanBytes: span,
        reads: p.reads,
        writes: p.writes,
        uniqueReadOffsets: p.readOffsets.size,
        uniqueWriteOffsets: p.writeOffsets.size,
        topReaderPcs: topPcs(p.readerPcs),
        topWriterPcs: topPcs(p.writerPcs),
      });
    }
  }
  lookupTableCandidates.sort((a, b) => b.reads - a.reads);
  vmStateRegionCandidates.sort((a, b) => (b.reads + b.writes) - (a.reads + a.writes));

  const windowSummaries = windows.map(w => ({
    ...w,
    cryptoRatio: w.totalInsns ? Math.round((w.cryptoOps / w.totalInsns) * 1000) / 1000 : 0,
  }));
  const cryptoHotspots = [...windowSummaries]
    .filter(w => w.cryptoOps >= 4)
    .sort((a, b) => b.cryptoRatio - a.cryptoRatio || b.cryptoOps - a.cryptoOps)
    .slice(0, 5);

  return {
    totalInstructions: rows.length,
    hasMemoryTrace: totalMemReads + totalMemWrites > 0,
    totalMemReads,
    totalMemWrites,
    totalCryptoOps,
    cryptoOpRatio: rows.length ? Math.round((totalCryptoOps / rows.length) * 1000) / 1000 : 0,
    indirectBranches: allIndirect.slice(0, 16).map(({ _seqs, ...rest }) => rest),
    likelyVmpDispatchers: allIndirect.filter(d => d.likelyVmpDispatcher).slice(0, 8).map(({ _seqs, ...rest }) => rest),
    foldedHandlers,
    lookupTableCandidates: lookupTableCandidates.slice(0, 16),
    vmStateRegionCandidates: vmStateRegionCandidates.slice(0, 16),
    cryptoHotspots,
    windows: windowSummaries,
  };
}
