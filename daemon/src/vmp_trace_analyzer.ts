// Host-side streaming VMP dispatcher / handler / LUT / VM-state / crypto-density analyzer.
// Composes with `./trace_slicer.ts` (re-exporting `sliceTraceRows`, `diffTraceRows`, and row types).

import {
  parseHexAddr,
  sliceTraceRows,
  diffTraceRows,
  type TraceMemAccess,
  type TraceRow,
  type SliceOptions,
} from './trace_slicer.ts';

export { sliceTraceRows, diffTraceRows, type TraceMemAccess, type TraceRow, type SliceOptions };

const INDIRECT_BRANCH = /^(br|blr|braa|braaz|brab|brabz|blraa|blraaz|blrab|blrabz)$/;
const RET_BRANCH = /^(ret|retaa|retab)$/;
const LR_COMPUTE_RE = /^(?:add|adds|sub|subs|eor|orr|and|bic|mov|movz|movk|adr|adrp|ldr|ldrb|ldrh|ldrsw|ldur)\s+(?:x30|w30|lr)\b/;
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
  if (span > 4608 && span <= 524288) return `${span}B (large / white-box LUT candidate)`;
  return `${span}B (read-only lookup table candidate)`;
}

export interface VmpFinishOptions {
  detail?: boolean;
}

export interface VmpTraceAccumulator {
  push(row: TraceRow): void;
  finish(opts?: VmpFinishOptions): ReturnType<typeof finalizeVmpAcc>;
}

interface DispatcherState {
  insn: string;
  hits: number;
  targets: Map<string, number>;
  seqs: Array<{ seq: number; target: string }>;
}

interface VmpAccState {
  expectedRows: number;
  totalRows: number;
  edgeRows: number;
  compactRows: number;
  fullRows: number;
  prevRow: TraceRow | null;
  prevWasIndirect: boolean;
  pendingSparseRet: { addr: string; insn: string; seq: number; target: string } | null;
  recentTexts: string[];
  dispatchers: Map<string, DispatcherState>;
  compactTransitions: Map<string, DispatcherState>;
  pages: Map<string, PageProfile>;
  totalMemReads: number;
  totalMemWrites: number;
  totalCryptoOps: number;
  bucketCount: number;
  bucketSize: number;
  windows: Array<{
    window: number;
    startSeq: number;
    endSeq: number;
    totalInsns: number;
    cryptoOps: number;
    indirectBranches: number;
    memReads: number;
    memWrites: number;
  }>;
}

function recordDispatcherHit(
  map: Map<string, DispatcherState>,
  fromPc: string,
  insn: string,
  seq: number,
  targetPc: string,
  weight = 1,
) {
  const w = Number.isFinite(weight) && weight > 0 ? Math.floor(weight) : 1;
  let d = map.get(fromPc);
  if (!d) {
    if (map.size >= 32768) return;
    d = { insn, hits: 0, targets: new Map(), seqs: [] };
    map.set(fromPc, d);
  }
  d.hits += w;
  if (d.targets.size < 4096 || d.targets.has(targetPc)) {
    d.targets.set(targetPc, (d.targets.get(targetPc) ?? 0) + w);
  }
  if (d.seqs.length < 256) d.seqs.push({ seq, target: targetPc });
}

export function resolveIndirectTargetFromRegs(text: string, regs?: string[]): string | null {
  if (!Array.isArray(regs) || regs.length < 31) return null;
  const parts = text.trim().toLowerCase().split(/\s+/);
  const m = parts[0] ?? '';
  if (INDIRECT_BRANCH.test(m) && parts.length >= 2) {
    const tok = parts[1].replace(/,+$/, '');
    if (tok === 'lr') return regs[30];
    if (/^x([0-9]|[12][0-9]|30)$/.test(tok)) return regs[Number(tok.slice(1))];
  } else if (/^(?:ret|retaa|retab)$/.test(m)) {
    let idx = 30;
    if (parts.length >= 2 && /^x([0-9]|[12][0-9]|30)$/.test(parts[1])) idx = Number(parts[1].slice(1));
    return regs[idx];
  }
  return null;
}

function selectBoundedWindows<T extends { totalInsns: number; cryptoOps: number; indirectBranches: number; memReads: number; memWrites: number }>(
  windows: T[],
  limit: number,
): { windows: T[]; totalWindows: number; windowsTruncated: boolean } {
  const totalWindows = windows.length;
  if (totalWindows <= limit) {
    return { windows, totalWindows, windowsTruncated: false };
  }
  const picked = new Set<number>([0, totalWindows - 1]);
  // Always keep the highest-activity windows (crypto/dispatcher/memory dense)
  const ranked = windows
    .map((w, i) => ({ i, score: w.cryptoOps * 4 + w.indirectBranches * 2 + w.memReads + w.memWrites + w.totalInsns }))
    .sort((a, b) => b.score - a.score || a.i - b.i);
  const topActivityQuota = Math.min(4, Math.max(0, limit - picked.size));
  for (const entry of ranked) {
    if (picked.size >= 2 + topActivityQuota) break;
    picked.add(entry.i);
  }
  // Fill remaining slots evenly across the timeline
  if (picked.size < limit) {
    const step = (totalWindows - 1) / Math.max(1, limit - 1);
    for (let k = 0; k < limit && picked.size < limit; k++) {
      picked.add(Math.round(k * step));
    }
    for (let i = 0; i < totalWindows && picked.size < limit; i++) {
      picked.add(i);
    }
  }
  const selected = [...picked].sort((a, b) => a - b).map((i) => windows[i]);
  return { windows: selected, totalWindows, windowsTruncated: true };
}

function finalizeVmpAcc(state: VmpAccState, opts?: VmpFinishOptions) {
  const detail = opts?.detail === true;
  const maxTopTargets = detail ? 24 : 12;
  const maxIndirect = detail ? 16 : 8;
  const maxTransitions = detail ? 128 : 32;
  const maxTables = detail ? 16 : 8;
  const maxVmState = detail ? 16 : 8;
  const maxWindows = detail ? state.windows.length : 16;

  const merged = new Map<string, DispatcherState>(state.dispatchers);
  for (const [pc, d] of state.compactTransitions) {
    if (d.targets.size >= 2 && !merged.has(pc)) {
      merged.set(pc, d);
    }
  }

  const allIndirect = [...merged.entries()]
    .filter(([, d]) => !(d.targets.size <= 1 && /^br\s+x1[67]\b/i.test(d.insn)))
    .map(([pc, d]) => ({
    pc,
    insn: d.insn,
    hits: d.hits,
    uniqueTargets: d.targets.size,
    likelyVmpDispatcher: (d.hits >= 4 && d.targets.size >= 3) || (d.hits >= 8 && d.targets.size >= 2),
    topTargets: [...d.targets.entries()].sort((a, b) => b[1] - a[1]).slice(0, maxTopTargets).map(([target, hits]) => ({ target, hits })),
    _seqs: d.seqs,
  })).sort((a, b) => {
    const tierA = a.uniqueTargets >= 3 ? 1 : 0;
    const tierB = b.uniqueTargets >= 3 ? 1 : 0;
    if (tierA !== tierB) return tierB - tierA;
    return (b.hits * b.uniqueTargets * b.uniqueTargets) - (a.hits * a.uniqueTargets * a.uniqueTargets);
  });

  const primary = allIndirect.find(d => d.likelyVmpDispatcher) ?? null;
  let foldedHandlers: any = null;
  if (primary) {
    const seqs = primary._seqs;
    const allTransitions = seqs.slice(0, 128).map((item, idx) => ({
      dispatchIndex: idx,
      dispatchSeq: item.seq,
      handlerPc: item.target,
      insnsInHandler: idx + 1 < seqs.length ? seqs[idx + 1].seq - item.seq : null,
    }));
    const spans = allTransitions.map(t => t.insnsInHandler).filter((v): v is number => v !== null && v > 0);
    const avgInsns = spans.length ? Math.round((spans.reduce((a, b) => a + b, 0) / spans.length) * 10) / 10 : null;
    const transitions = allTransitions.slice(0, maxTransitions);
    foldedHandlers = {
      dispatcherPc: primary.pc,
      dispatcherInsn: primary.insn,
      totalDispatches: primary.hits,
      totalTransitions: primary.hits,
      uniqueHandlers: primary.uniqueTargets,
      avgArmInsnsPerHandler: avgInsns,
      sequencePreview: transitions,
      ...(allTransitions.length > maxTransitions ? { sequencePreviewTruncated: true } : {}),
    };
  }

  const topPcs = (m: Map<string, number>) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([pc, count]) => ({ pc, count }));
  const lookupTableCandidates: any[] = [];
  const vmStateRegionCandidates: any[] = [];

  // Merge adjacent LUT 4KB pages up to 512 KiB (both static read-only tables and dynamically
  // decrypted/initialized heap/stack LUTs where reads dominate writes >= 4x).
  const lutPages = [...state.pages.values()]
    .filter(p => p.reads > 0 && (p.writes === 0 || (p.reads >= 16 && p.reads >= p.writes * 4 && p.readOffsets.size >= 8)))
    .sort((a, b) => (a.pageBase < b.pageBase ? -1 : a.pageBase > b.pageBase ? 1 : 0));
  const mergedRo: Array<{
    minAddr: bigint; maxAddr: bigint; lastPageBase: bigint; dynamic: boolean;
    reads: number; writes: number; uniqueOffsets: number; readerPcs: Map<string, number>;
  }> = [];
  for (const p of lutPages) {
    const isDyn = p.writes > 0;
    const prev = mergedRo[mergedRo.length - 1];
    if (prev && prev.dynamic === isDyn && p.pageBase === prev.lastPageBase + 0x1000n && Number(p.maxAddr - prev.minAddr + 1n) <= 524288) {
      prev.lastPageBase = p.pageBase;
      if (p.maxAddr > prev.maxAddr) prev.maxAddr = p.maxAddr;
      prev.reads += p.reads;
      prev.writes += p.writes;
      prev.uniqueOffsets += p.readOffsets.size;
      for (const [pc, cnt] of p.readerPcs.entries()) {
        prev.readerPcs.set(pc, (prev.readerPcs.get(pc) ?? 0) + cnt);
      }
    } else {
      mergedRo.push({
        minAddr: p.minAddr,
        maxAddr: p.maxAddr,
        lastPageBase: p.pageBase,
        dynamic: isDyn,
        reads: p.reads,
        writes: p.writes,
        uniqueOffsets: p.readOffsets.size,
        readerPcs: new Map(p.readerPcs),
      });
    }
  }
  for (const r of mergedRo) {
    const span = Number(r.maxAddr - r.minAddr + 1n);
    if (r.reads >= 16 && r.uniqueOffsets >= 8 && span <= 524288) {
      lookupTableCandidates.push({
        base: `0x${r.minAddr.toString(16)}`,
        end: `0x${(r.maxAddr + 1n).toString(16)}`,
        spanBytes: span,
        reads: r.reads,
        ...(r.writes > 0 ? { writes: r.writes } : {}),
        kind: r.dynamic ? 'dynamic-rw' : 'static-ro',
        uniqueOffsets: r.uniqueOffsets,
        hint: classifyTableSpan(span),
        topReaderPcs: topPcs(r.readerPcs),
      });
    }
  }
  for (const p of state.pages.values()) {
    const span = Number(p.maxAddr - p.minAddr + 1n);
    if (p.writes > 0 && p.reads >= 8 && p.writes >= 8 && p.readOffsets.size + p.writeOffsets.size <= 256) {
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

  const allWindowSummaries = state.windows
    .filter(w => w.totalInsns > 0 || state.totalRows === 0)
    .map(w => ({
      ...w,
      cryptoRatio: w.totalInsns ? Math.round((w.cryptoOps / w.totalInsns) * 1000) / 1000 : 0,
    }));
  const cryptoHotspots = [...allWindowSummaries]
    .filter(w => w.cryptoOps >= 4)
    .sort((a, b) => b.cryptoRatio - a.cryptoRatio || b.cryptoOps - a.cryptoOps)
    .slice(0, 5);
  const boundedWindows = selectBoundedWindows(allWindowSummaries, Math.max(1, maxWindows));

  const traceKind = state.edgeRows > 0 && state.fullRows === 0
    ? 'edge'
    : (state.compactRows > 0 && state.fullRows === 0 ? 'compact' : 'full');

  const trimmed =
    !detail && (
      boundedWindows.windowsTruncated ||
      foldedHandlers?.sequencePreviewTruncated === true ||
      allIndirect.length > maxIndirect ||
      allIndirect.some(d => d.uniqueTargets > maxTopTargets) ||
      lookupTableCandidates.length > maxTables ||
      vmStateRegionCandidates.length > maxVmState
    );

  return {
    traceKind,
    totalInstructions: state.totalRows,
    hasMemoryTrace: state.totalMemReads + state.totalMemWrites > 0,
    totalMemReads: state.totalMemReads,
    totalMemWrites: state.totalMemWrites,
    totalCryptoOps: state.totalCryptoOps,
    cryptoOpRatio: state.totalRows ? Math.round((state.totalCryptoOps / state.totalRows) * 1000) / 1000 : 0,
    indirectBranches: allIndirect.slice(0, maxIndirect).map(({ _seqs, ...rest }) => rest),
    likelyVmpDispatchers: allIndirect.filter(d => d.likelyVmpDispatcher).slice(0, 8).map(({ _seqs, ...rest }) => rest),
    foldedHandlers,
    lookupTableCandidates: lookupTableCandidates.slice(0, maxTables),
    vmStateRegionCandidates: vmStateRegionCandidates.slice(0, maxVmState),
    cryptoHotspots,
    totalWindows: boundedWindows.totalWindows,
    ...(boundedWindows.windowsTruncated ? { windowsTruncated: true } : {}),
    windows: boundedWindows.windows,
    ...(trimmed ? { detailHint: 'Compact VMP summary; pass detail:true for full topTargets, sequencePreview, and windows.' } : {}),
  };
}

export function createVmpTraceAccumulator(expectedRows = 0): VmpTraceAccumulator {
  const est = Math.max(1, expectedRows || 16);
  const bucketCount = expectedRows > 1000 ? 32 : Math.min(16, Math.max(1, expectedRows > 0 ? expectedRows : 16));
  const bucketSize = Math.max(1, Math.ceil(est / bucketCount));
  const state: VmpAccState = {
    expectedRows,
    totalRows: 0,
    edgeRows: 0,
    compactRows: 0,
    fullRows: 0,
    prevRow: null,
    prevWasIndirect: false,
    pendingSparseRet: null,
    recentTexts: [],
    dispatchers: new Map(),
    compactTransitions: new Map(),
    pages: new Map(),
    totalMemReads: 0,
    totalMemWrites: 0,
    totalCryptoOps: 0,
    bucketCount,
    bucketSize,
    windows: Array.from({ length: bucketCount }, (_, bi) => ({
      window: bi,
      startSeq: bi * bucketSize,
      endSeq: expectedRows > 0 ? Math.min(expectedRows - 1, (bi + 1) * bucketSize - 1) : (bi + 1) * bucketSize - 1,
      totalInsns: 0,
      cryptoOps: 0,
      indirectBranches: 0,
      memReads: 0,
      memWrites: 0,
    })),
  };

  return {
    push(r: TraceRow) {
      const idx = state.totalRows++;
      const bi = Math.min(state.bucketCount - 1, Math.floor(idx / state.bucketSize));
      const win = state.windows[bi];
      if (win.totalInsns === 0) win.startSeq = r.seq;
      win.endSeq = r.seq;
      win.totalInsns++;

      if (state.pendingSparseRet) {
        if (parseHexAddr(r.addr) !== parseHexAddr(state.pendingSparseRet.target)) {
          win.indirectBranches++;
          recordDispatcherHit(
            state.dispatchers,
            state.pendingSparseRet.addr,
            state.pendingSparseRet.insn,
            state.pendingSparseRet.seq,
            state.pendingSparseRet.target,
          );
        }
        state.pendingSparseRet = null;
      }

      if (typeof r.from === 'string' && typeof r.to === 'string') {
        const weight = Math.max(1, Number(r.hits) || 1);
        state.edgeRows++;
        if (parseHexAddr(r.from) !== 0n) {
          recordDispatcherHit(state.compactTransitions, r.from, 'edge', r.seq, r.to, weight);
          if ((state.compactTransitions.get(r.from)?.targets.size ?? 0) >= 2) {
            win.indirectBranches += weight;
          }
        }
        state.prevRow = r;
        state.prevWasIndirect = false;
        return;
      }

      if (state.prevRow && state.prevWasIndirect) {
        recordDispatcherHit(state.dispatchers, state.prevRow.addr, state.prevRow.text.trim(), state.prevRow.seq, r.addr);
      }

      const trimmed = (r.text ?? '').trim();
      if (!trimmed) {
        state.compactRows++;
        if (state.prevRow && !state.prevRow.from) {
          const prevPc = parseHexAddr(state.prevRow.addr);
          const curPc = parseHexAddr(r.addr);
          if (prevPc + 4n !== curPc) {
            recordDispatcherHit(state.compactTransitions, state.prevRow.addr, 'compact-jump', state.prevRow.seq, r.addr);
            if ((state.compactTransitions.get(state.prevRow.addr)?.targets.size ?? 0) >= 2) {
              win.indirectBranches++;
            }
          }
        }
        state.prevRow = r;
        state.prevWasIndirect = false;
        return;
      }

      state.fullRows++;
      const parts = trimmed.split(/\s+/);
      const m = (parts[0] ?? '').toLowerCase();
      if (CRYPTO_OP.test(m)) {
        state.totalCryptoOps++;
        win.cryptoOps++;
      }
      const isX30Ret = RET_BRANCH.test(m) && state.recentTexts.some(t => LR_COMPUTE_RE.test(t) && !/\[\s*(?:sp|x29|fp)\b/.test(t));
      // Do NOT blindly drop `br x16`/`br x17`: OLLVM & commercial VMP frequently dispatch through x16/x17.
      // Monomorphic PLT veneers (uniqueTargets <= 1) are filtered out in finalizeVmpTrace().
      const isIndirect = INDIRECT_BRANCH.test(m) || isX30Ret;
      const isCandidateSparseRet = RET_BRANCH.test(m) && !isX30Ret && Array.isArray(r.regs) && r.regs.length >= 31;
      const regTgt = (isIndirect || isCandidateSparseRet) ? resolveIndirectTargetFromRegs(trimmed, r.regs) : null;
      if (regTgt !== null && isIndirect) {
        win.indirectBranches++;
        recordDispatcherHit(state.dispatchers, r.addr, trimmed, r.seq, regTgt);
        state.prevRow = r;
        state.prevWasIndirect = false;
      } else if (regTgt !== null && isCandidateSparseRet) {
        state.pendingSparseRet = { addr: r.addr, insn: trimmed, seq: r.seq, target: regTgt };
        state.prevRow = r;
        state.prevWasIndirect = false;
      } else {
        if (isIndirect) {
          win.indirectBranches++;
        }
        state.prevRow = r;
        state.prevWasIndirect = isIndirect;
      }
      state.recentTexts.push(trimmed.toLowerCase());
      if (state.recentTexts.length > 4) state.recentTexts.shift();

      if (Array.isArray(r.mem)) {
        for (const acc of r.mem) {
          const addr = parseHexAddr(acc.addr);
          const pageBase = addr & ~0xfffn;
          const pageKey = pageBase.toString(16);
          let p = state.pages.get(pageKey);
          if (!p) {
            if (state.pages.size >= 4096) continue;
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
            state.pages.set(pageKey, p);
          }
          if (addr < p.minAddr) p.minAddr = addr;
          const hi = addr + BigInt(Math.max(1, acc.size) - 1);
          if (hi > p.maxAddr) p.maxAddr = hi;
          const off = Number(addr - pageBase);
          if (acc.op === 'r' || acc.op === 'rw') {
            p.reads++; state.totalMemReads++; win.memReads++;
            if (p.readOffsets.size < 4096) p.readOffsets.add(off);
            if (p.readerPcs.size < 64 || p.readerPcs.has(r.addr)) {
              p.readerPcs.set(r.addr, (p.readerPcs.get(r.addr) ?? 0) + 1);
            }
          }
          if (acc.op === 'w' || acc.op === 'rw') {
            p.writes++; state.totalMemWrites++; win.memWrites++;
            if (p.writeOffsets.size < 4096) p.writeOffsets.add(off);
            if (p.writerPcs.size < 64 || p.writerPcs.has(r.addr)) {
              p.writerPcs.set(r.addr, (p.writerPcs.get(r.addr) ?? 0) + 1);
            }
          }
        }
      }
    },
    finish(opts?: VmpFinishOptions) {
      if (state.pendingSparseRet && state.dispatchers.has(state.pendingSparseRet.addr)) {
        recordDispatcherHit(
          state.dispatchers,
          state.pendingSparseRet.addr,
          state.pendingSparseRet.insn,
          state.pendingSparseRet.seq,
          state.pendingSparseRet.target,
        );
        state.pendingSparseRet = null;
      }
      return finalizeVmpAcc(state, opts);
    },
  };
}

export function analyzeVmpRows(rows: TraceRow[], opts?: VmpFinishOptions) {
  const acc = createVmpTraceAccumulator(rows.length);
  for (let i = 0; i < rows.length; i++) acc.push(rows[i]);
  return acc.finish(opts);
}
