// Host-side ARM64 memory-aware backward taint slicer (`str -> ldr` hops) & differential trace comparator.
// Pure leaf module (zero imports from daemon/src) so trace_store and vmp_trace_analyzer stay acyclic.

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
  edgeIndex?: number;
  from?: string;
  to?: string;
  hits?: number;
  firstSeq?: number;
  lastSeq?: number;
  mem?: TraceMemAccess[];
  sp?: string;
  regs?: string[];
}

export const regName = (s: string): string => {
  const lower = s.trim().toLowerCase();
  if (/^w([0-9]+)$/.test(lower)) return 'x' + lower.slice(1);
  if (lower === 'wsp') return 'sp';
  if (lower === 'fp') return 'x29';
  if (lower === 'lr') return 'x30';
  return lower;
};

export const isCanonicalReg = (r: string): boolean => /^(x(?:[0-9]|[12][0-9]|30)|sp)$/.test(r);
export const isZeroReg = (s: string): boolean => {
  const l = s.trim().toLowerCase();
  return l === 'xzr' || l === 'wzr';
};

export function parseHexAddr(v: string): bigint {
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

const HARMLESS_MNEM = /^(nop|hint|ret|retaa|retab|b|b\.[a-z]+|br|braa|braaz|brab|brabz|bti|cbz|cbnz|tbz|tbnz|dmb|dsb|isb|prfm)$/;
const FLAG_ONLY_SET_MNEM = /^(cmp|cmn|tst|ccmp|ccmn)$/;
const FLAG_READ_ALU = /^(csel|csinc|csinv|csneg|cset|csetm|cinc|cinv|cneg|adc|adcs|sbc|sbcs)$/;
const FLAG_SET_ALU = /^(adds|subs|ands|bics|negs|adcs|sbcs)$/;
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
  let neededFlags = false;

  for (let i = rows.length - 1; i >= 0 && (neededRegs.size > 0 || neededBytes.size > 0 || neededFlags); i--) {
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

    if (FLAG_ONLY_SET_MNEM.test(m)) {
      if (neededFlags) {
        selected.push({ ...r, reason: 'flags' });
        if (m !== 'ccmp' && m !== 'ccmn') neededFlags = false;
        for (const reg of allRegs) neededRegs.add(reg);
      }
      continue;
    }

    if (HARMLESS_MNEM.test(m) && !hasWriteback) continue;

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
              if (!preRegs[0]) {
                barrier = { seq: r.seq, reason: `non-GPR store provenance not tracked: ${m}` };
                break;
              }
              clearBytes(neededBytes, base, w.size);
              if (!isZeroReg(preRegs[0])) neededRegs.add(regName(preRegs[0]));
              touchedMem.push(w); touched = true;
            }
          }
          if (barrier) break;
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

    if (!SUPPORTED_ALU.test(m)) {
      const isBl = /^(?:bl|blr|blra[a-z]*)$/.test(m);
      if (isBl) {
        const nextRow = i + 1 < rows.length ? rows[i + 1] : null;
        const steppedInto = nextRow !== null && parseHexAddr(nextRow.addr) !== parseHexAddr(r.addr) + 4n;
        if (steppedInto) {
          if (neededRegs.has('x30')) {
            neededRegs.delete('x30');
            selected.push({ ...r, reason: 'call-link' });
          }
          continue;
        }
        if (neededRegs.size > 0 || neededBytes.size > 0) {
          barrier = { seq: r.seq, reason: `unsupported instruction or call: ${m}` };
          break;
        }
        continue;
      }
      const isSysCall = /^(?:svc|hvc|smc)$/.test(m);
      if (isSysCall) {
        if (neededRegs.size > 0 || neededBytes.size > 0) {
          barrier = { seq: r.seq, reason: `unsupported instruction or call: ${m}` };
          break;
        }
        continue;
      }
      const writesMem = (r.mem ?? []).filter(a => a.op === 'w' || a.op === 'rw');
      const isAtomicMem = /^(?:stxr|stlxr|stxp|stlxp|cas|swp|ldadd|ldclr|ldeor|ldset)/.test(m);
      if (neededBytes.size > 0 && (isAtomicMem || writesMem.some(w => overlapsBytes(neededBytes, parseHexAddr(w.addr), w.size)))) {
        barrier = { seq: r.seq, reason: `unsupported memory write: ${m}` };
        break;
      }
      const firstTok = (operands.split(',')[0] ?? '').trim();
      const candDst = firstTok && !isZeroReg(firstTok) ? regName(firstTok) : '';
      if (candDst && neededRegs.has(candDst)) {
        barrier = { seq: r.seq, reason: `unsupported instruction or call: ${m}` };
        break;
      }
      continue;
    }
    const destination = (operands.split(',')[0] ?? '').trim();
    const writesFlags = FLAG_SET_ALU.test(m);
    if (isZeroReg(destination)) {
      if (writesFlags && neededFlags) {
        selected.push({ ...r, reason: 'flags' });
        neededFlags = false;
        const restOps = operands.slice(operands.indexOf(',') + 1);
        for (const src of regTokens(restOps).filter(t => !isZeroReg(t)).map(regName).filter(isCanonicalReg)) neededRegs.add(src);
      }
      continue;
    }
    const dst = regName(destination);
    if (!isCanonicalReg(dst)) {
      barrier = { seq: r.seq, reason: 'unrecognized destination operand' };
      break;
    }
    const matchesReg = neededRegs.has(dst);
    const matchesFlags = writesFlags && neededFlags;
    if (!matchesReg && !matchesFlags) continue;
    selected.push(matchesReg ? r : { ...r, reason: 'flags' });
    if (matchesReg) {
      neededRegs.delete(dst);
      if (m === 'movk' || m === 'bfi' || m === 'bfxil' || m === 'bfm') neededRegs.add(dst);
    }
    if (matchesFlags) neededFlags = false;
    if (FLAG_READ_ALU.test(m)) neededFlags = true;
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
    complete: !barrier && unresolvedRegs.length === 0 && unresolvedMem.length === 0 && !neededFlags,
  };
}

export function diffTraceRows(rowsA: TraceRow[], rowsB: TraceRow[]) {
  const minLen = Math.min(rowsA.length, rowsB.length);
  let firstPcDivergence: any = null;
  let firstDataDivergence: any = null;
  const divergentWritesMap = new Map<string, { addr: string; pc: string; seq: number; valA: string; valB: string; count: number; postPcDivergence?: boolean }>();
  const pcsA = new Map<string, number>();
  const pcsB = new Map<string, number>();

  for (const r of rowsA) pcsA.set(r.addr, (pcsA.get(r.addr) ?? 0) + 1);
  for (const r of rowsB) pcsB.set(r.addr, (pcsB.get(r.addr) ?? 0) + 1);

  let divergeIdx = minLen;
  for (let i = 0; i < minLen; i++) {
    const a = rowsA[i], b = rowsB[i];
    if (a.addr !== b.addr || a.from !== b.from || a.to !== b.to) {
      if (!firstPcDivergence) {
        firstPcDivergence = {
          index: i,
          seqA: a.seq,
          seqB: b.seq,
          pcA: a.from && a.to ? `${a.from}->${a.to}` : a.addr,
          pcB: b.from && b.to ? `${b.from}->${b.to}` : b.addr,
          textA: a.text,
          textB: b.text,
          contextBefore: rowsA.slice(Math.max(0, i - 3), i).map(x => ({ seq: x.seq, addr: x.addr, text: x.text })),
        };
      }
      divergeIdx = i;
      break;
    }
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

  // Post-PC-divergence memory-write reconciliation: collect divergent final writes across
  // remaining rows so control-flow-dependent (e.g. OLLVM/VMP) data differences are never lost.
  if (divergeIdx < rowsA.length || divergeIdx < rowsB.length) {
    const writesA = new Map<string, { pc: string; seq: number; val: string; count: number }>();
    const writesB = new Map<string, { pc: string; seq: number; val: string; count: number }>();
    for (let i = divergeIdx; i < rowsA.length; i++) {
      const r = rowsA[i];
      for (const m of r.mem ?? []) {
        if (m.op === 'w' || m.op === 'rw') {
          const prev = writesA.get(m.addr);
          writesA.set(m.addr, { pc: r.addr, seq: r.seq, val: m.val, count: (prev?.count ?? 0) + 1 });
        }
      }
    }
    for (let i = divergeIdx; i < rowsB.length; i++) {
      const r = rowsB[i];
      for (const m of r.mem ?? []) {
        if (m.op === 'w' || m.op === 'rw') {
          const prev = writesB.get(m.addr);
          writesB.set(m.addr, { pc: r.addr, seq: r.seq, val: m.val, count: (prev?.count ?? 0) + 1 });
        }
      }
    }
    for (const [addr, wa] of writesA) {
      if (divergentWritesMap.size >= 64) break;
      const wb = writesB.get(addr);
      if (wb && wb.val !== wa.val && !divergentWritesMap.has(addr)) {
        divergentWritesMap.set(addr, {
          addr, pc: wa.pc, seq: wa.seq, valA: wa.val, valB: wb.val,
          count: Math.max(wa.count, wb.count), postPcDivergence: true,
        });
      }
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
