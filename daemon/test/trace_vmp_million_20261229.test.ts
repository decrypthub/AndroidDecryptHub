import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  recordTrace,
  queryTrace,
  traceStats,
  sliceTrace,
  diffTraces,
  analyzeVmpTrace,
  exportTraceDb,
} from '../src/trace_store.ts';
import { describeTool } from '../src/operation_registry.ts';

function encodeCompactPage(pcs: bigint[]): string {
  const buf = Buffer.allocUnsafe(pcs.length * 8);
  for (let i = 0; i < pcs.length; i++) buf.writeBigUInt64LE(pcs[i], i * 8);
  return buf.toString('base64');
}

function encodeEdgePage(edges: Array<{ seq: bigint; from: bigint; to: bigint }>): string {
  const buf = Buffer.allocUnsafe(edges.length * 24);
  for (let i = 0; i < edges.length; i++) {
    const off = i * 24;
    buf.writeBigUInt64LE(edges[i].seq, off);
    buf.writeBigUInt64LE(edges[i].from, off + 8);
    buf.writeBigUInt64LE(edges[i].to, off + 16);
  }
  return buf.toString('base64');
}

test('compact mode drains 250,000 PCs over binary base64 pages and detects VMP dispatcher via streaming analyzer', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-million-compact-'));
  try {
    const total = 250_000;
    const handlers = [0x7000105000n, 0x7000105100n, 0x7000105200n, 0x7000105300n];
    const dispPc = 0x7000104000n;
    // 5-insn cycle: dispatcher -> handler+0 -> handler+4 -> handler+8 -> handler+12 -> back to dispatcher
    const pcAt = (idx: number): bigint => {
      const cycle = Math.floor(idx / 5);
      const step = idx % 5;
      if (step === 0) return dispPc;
      return handlers[cycle % handlers.length] + BigInt((step - 1) * 4);
    };

    let readCalls = 0;
    let released = false;
    let seenMode = '';
    const cmd = async (op: string, a: any) => {
      if (op === 'qbdi_trace') {
        seenMode = a.mode;
        assert.equal(a.capacity, 250_000);
        return {
          ok: true,
          traceId: 42,
          mode: 'compact',
          binaryRead: true,
          count: total,
          seen: total,
          complete: true,
          stopReason: 'completed',
        };
      }
      if (a.release === 'true') {
        released = true;
        return { ok: true };
      }
      readCalls++;
      assert.equal(a.format, 'bin');
      const count = Math.min(a.limit, total - a.offset);
      const pcs: bigint[] = new Array(count);
      for (let i = 0; i < count; i++) pcs[i] = pcAt(a.offset + i);
      return {
        ok: true,
        traceId: 42,
        mode: 'compact',
        format: 'bin',
        recordBytes: 8,
        offset: a.offset,
        nextOffset: a.offset + count,
        total,
        dataB64: encodeCompactPage(pcs),
      };
    };

    const receipt = await recordTrace(root, 's1', {
      confirm: true,
      addr: '0x7000104000',
      mode: 'compact',
      capacity: total,
      budget: 500_000,
      timeMs: 30_000,
    }, cmd);

    assert.equal(seenMode, 'compact');
    assert.equal(receipt.mode, 'compact');
    assert.equal(receipt.binaryDrained, true);
    assert.equal(receipt.recorded, total);
    assert.equal(receipt.complete, true);
    assert.equal(released, true);
    // 250,000 / 4,096 = 62 binary pages (vs 1,954 legacy JSON pages!)
    assert.equal(readCalls, Math.ceil(total / 4096));

    // Query tail beyond old 65,536 seq cap
    const tail = await queryTrace(root, receipt.id, { afterSeq: 249_990, limit: 16 });
    assert.equal(tail.rows.length, 9);
    assert.equal(tail.rows[0].seq, 249_991);
    assert.equal(tail.rows.at(-1)?.seq, 249_999);
    assert.equal(tail.more, false);

    // Stats & streaming VMP analysis over 250,000 rows
    const stats = await traceStats(root, receipt.id);
    assert.equal(stats.count, total);
    assert.equal(stats.uniquePcs, 1 + handlers.length * 4);

    const vmp = await analyzeVmpTrace(root, receipt.id);
    assert.equal(vmp.traceKind, 'compact');
    assert.equal(vmp.totalInstructions, total);
    assert.equal(vmp.likelyVmpDispatchers.length, 1);
    assert.equal(vmp.likelyVmpDispatchers[0].pc, '0x7000104000');
    assert.equal(vmp.likelyVmpDispatchers[0].uniqueTargets, 4);
    assert.equal(vmp.foldedHandlers.totalDispatches, 50_000);
    assert.equal(vmp.foldedHandlers.avgArmInsnsPerHandler, 5);

    // Slicing a compact trace must fail cleanly with actionable hint
    await assert.rejects(sliceTrace(root, receipt.id, { register: 'x0' }), /mode="full"/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('edge mode drains 100,000 edges covering 2,000,000 ARM64 insns and exports xdec-compatible TraceDB', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-million-edge-'));
  try {
    const totalEdges = 100_000;
    const totalInsnsSeen = 2_000_000;
    const modBase = 0x7000000000n;
    const modEnd = 0x7000200000n;
    const dispPc = modBase + 0x104000n;
    const handlers = [modBase + 0x105000n, modBase + 0x105100n, modBase + 0x105200n, modBase + 0x105300n, modBase + 0x105400n];
    const extLibc = 0x7100008000n;

    let readCalls = 0;
    let released = false;
    const cmd = async (op: string, a: any) => {
      if (op === 'qbdi_trace') {
        assert.equal(a.mode, 'edge');
        assert.equal(a.budget, 10_000_000);
        return {
          ok: true,
          traceId: 99,
          mode: 'edge',
          binaryRead: true,
          count: totalEdges,
          seen: totalInsnsSeen,
          complete: true,
          stopReason: 'completed',
        };
      }
      if (a.release === 'true') {
        released = true;
        return { ok: true };
      }
      readCalls++;
      assert.equal(a.format, 'bin');
      const count = Math.min(a.limit, totalEdges - a.offset);
      const edges: Array<{ seq: bigint; from: bigint; to: bigint }> = new Array(count);
      for (let i = 0; i < count; i++) {
        const idx = a.offset + i;
        const seq = BigInt(idx * 20);
        if (idx === 500) {
          edges[i] = { seq, from: modBase + 0x105010n, to: extLibc };
        } else if (idx === 501) {
          edges[i] = { seq, from: extLibc + 0x20n, to: modBase + 0x105014n };
        } else {
          edges[i] = { seq, from: dispPc, to: handlers[idx % handlers.length] };
        }
      }
      return {
        ok: true,
        traceId: 99,
        mode: 'edge',
        format: 'bin',
        recordBytes: 24,
        offset: a.offset,
        nextOffset: a.offset + count,
        total: totalEdges,
        dataB64: encodeEdgePage(edges),
      };
    };

    const receipt = await recordTrace(root, 's1', {
      confirm: true,
      addr: '0x7000104000',
      mode: 'edge',
      capacity: 100_000,
      budget: 10_000_000,
      timeMs: 60_000,
    }, cmd);

    assert.equal(receipt.mode, 'edge');
    assert.equal(receipt.binaryDrained, true);
    assert.equal(receipt.recorded, totalEdges);
    assert.equal(receipt.seen, totalInsnsSeen);
    assert.equal(receipt.complete, true);
    assert.equal(released, true);
    assert.equal(readCalls, Math.ceil(totalEdges / 1536));

    const stats = await traceStats(root, receipt.id);
    assert.equal(stats.edgeRows, totalEdges);
    assert.equal(stats.hotEdgeSources?.[0].value, '0x7000104000');

    const vmp = await analyzeVmpTrace(root, receipt.id);
    assert.equal(vmp.traceKind, 'edge');
    assert.equal(vmp.seen, totalInsnsSeen);
    assert.equal(vmp.likelyVmpDispatchers.length, 1);
    assert.equal(vmp.likelyVmpDispatchers[0].pc, '0x7000104000');
    assert.equal(vmp.likelyVmpDispatchers[0].uniqueTargets, 5);
    assert.equal(vmp.foldedHandlers.avgArmInsnsPerHandler, 20);

    // Export xdec-compatible TraceDB with moduleBase/moduleEnd rebasing
    const dbDir = join(root, 'xdec-db');
    const exported = await exportTraceDb(root, receipt.id, {
      outDir: dbDir,
      moduleBase: `0x${modBase.toString(16)}`,
      moduleEnd: `0x${modEnd.toString(16)}`,
    });
    assert.equal(exported.ok, true);
    assert.equal(exported.format, 'adh-tracedb/v6-compat');
    assert.equal(exported.edgeCount, totalEdges);
    assert.equal(exported.callEvents, 2); // external_call + external_return
    assert.equal(exported.topDispatchers[0].pc, '0x7000104000');
    assert.ok(existsSync(exported.files.trace));
    assert.ok(existsSync(exported.files.flow));
    assert.ok(existsSync(exported.files.callgraph));
    assert.ok(existsSync(exported.files.manifest));
    assert.ok(existsSync(exported.files.idaScript));
    assert.ok(existsSync(exported.files.ghidraScript));
    assert.match(readFileSync(exported.files.idaScript, 'utf8'), /ida_xref\.add_cref/);
    assert.match(readFileSync(exported.files.ghidraScript, 'utf8'), /COMPUTED_JUMP/);

    const firstFlowLine = readFileSync(exported.files.flow, 'utf8').split('\n')[0];
    assert.match(firstFlowLine, /^0\t0x7000104000\t0x7000105000\t0x104000\t0x105000\tedge$/);
    const cgLines = readFileSync(exported.files.callgraph, 'utf8').trim().split('\n').map(l => JSON.parse(l));
    assert.equal(cgLines.length, 2);
    assert.equal(cgLines[0].kind, 'external_call');
    assert.equal(cgLines[1].kind, 'external_return');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('edge mode transparently falls back to JSON 128-row paging if gateway rejects binary format', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-edge-fallback-'));
  try {
    const edges = Array.from({ length: 200 }, (_, i) => ({
      seq: i,
      execSeq: i * 16,
      from: '0x4000',
      to: `0x${(0x5000 + (i % 4) * 0x100).toString(16)}`,
      addr: `0x${(0x5000 + (i % 4) * 0x100).toString(16)}`,
      text: '',
    }));
    let binAttempted = false;
    let released = false;
    const cmd = async (op: string, a: any) => {
      if (op === 'qbdi_trace') {
        return { ok: true, traceId: 5, mode: 'edge', binaryRead: true, count: edges.length, seen: 3200, complete: true, stopReason: 'completed' };
      }
      if (a.release === 'true') { released = true; return { ok: true }; }
      if (a.format === 'bin') {
        binAttempted = true;
        throw new Error('INVALID_ARGUMENT: trace bulk requires an explicit trace id, offset and limit 1..128');
      }
      const slice = edges.slice(a.offset, a.offset + a.limit);
      return { ok: true, traceId: 5, mode: 'edge', offset: a.offset, nextOffset: a.offset + slice.length, total: edges.length, insns: slice };
    };

    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x4000', mode: 'edge', capacity: 500 }, cmd);
    assert.equal(binAttempted, true);
    assert.equal(rec.binaryDrained, false);
    assert.equal(rec.complete, true);
    assert.equal(rec.recorded, 200);
    assert.equal(released, true);

    const vmp = await analyzeVmpTrace(root, rec.id);
    assert.equal(vmp.likelyVmpDispatchers[0].pc, '0x4000');
    assert.equal(vmp.foldedHandlers.avgArmInsnsPerHandler, 16);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('streaming lockstep diffTraces compares 300,000-row edge traces past old 65k/262k caps', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-million-diff-'));
  try {
    const total = 300_000;
    const divergeAt = 280_000;
    const dispPc = 0x7000104000n;
    const handlers = [0x7000105000n, 0x7000105100n, 0x7000105200n, 0x7000105300n];

    const makeCmd = (tid: number, altTarget: bigint | null) => async (op: string, a: any) => {
      if (op === 'qbdi_trace') {
        return { ok: true, traceId: tid, mode: 'edge', binaryRead: true, count: total, seen: total * 10, complete: true, stopReason: 'completed' };
      }
      if (a.release === 'true') return { ok: true };
      const count = Math.min(a.limit, total - a.offset);
      const edges: Array<{ seq: bigint; from: bigint; to: bigint }> = new Array(count);
      for (let i = 0; i < count; i++) {
        const idx = a.offset + i;
        const to = (altTarget !== null && idx === divergeAt) ? altTarget : handlers[idx % handlers.length];
        edges[i] = { seq: BigInt(idx * 10), from: dispPc, to };
      }
      return {
        ok: true,
        traceId: tid,
        mode: 'edge',
        format: 'bin',
        recordBytes: 24,
        offset: a.offset,
        nextOffset: a.offset + count,
        total,
        dataB64: encodeEdgePage(edges),
      };
    };

    const recA = await recordTrace(root, 's1', { confirm: true, addr: '0x7000104000', mode: 'edge', capacity: total }, makeCmd(101, null));
    const recB = await recordTrace(root, 's1', { confirm: true, addr: '0x7000104000', mode: 'edge', capacity: total }, makeCmd(102, 0x7000109999n));

    const diff = await diffTraces(root, recA.id, recB.id);
    assert.equal(diff.countA, total);
    assert.equal(diff.countB, total);
    assert.equal(diff.truncatedA, false);
    assert.equal(diff.truncatedB, false);
    assert.equal(diff.identicalControlFlow, false);
    assert.equal(diff.alignedPrefix, divergeAt);
    assert.equal(diff.firstPcDivergence.index, divergeAt);
    assert.equal(diff.firstPcDivergence.pcA, '0x7000105000');
    assert.equal(diff.firstPcDivergence.pcB, '0x7000109999');
    assert.equal(diff.pcSummary.onlyInB[0].pc, '0x7000109999');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('sliceTrace skips unrelated stack-canary mrs and stepped-into internal bl while preserving opaque external bl barrier', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-slice-mrs-bl-'));
  try {
    const rows = [
      { addr: '0x1000', text: 'mov x1, #0x41' },
      { addr: '0x1004', text: 'bl #0x2000' }, // stepped INTO 0x2000 (recorded below!)
      { addr: '0x2000', text: 'eor x0, x1, #0x1a' },
      { addr: '0x2004', text: 'str x0, [x27, #0]', mem: [{ op: 'w', addr: '0x70001000', size: 8, val: '0x5b' }] },
      { addr: '0x2008', text: 'ret' },
      { addr: '0x1008', text: 'mrs x8, tpidr_el0' }, // Android stack canary epilogue — must NOT stop slice!
      { addr: '0x100c', text: 'ret' },
    ];
    const cmd = async (op: string, a: any) => {
      if (op === 'qbdi_trace') return { ok: true, traceId: 77, count: rows.length, seen: rows.length, complete: true, stopReason: 'completed', recordMem: true };
      if (a.release === 'true') return { ok: true };
      const slice = rows.slice(a.offset, a.offset + a.limit).map((r, i) => ({ ...r, seq: a.offset + i }));
      return { ok: true, traceId: 77, offset: a.offset, nextOffset: a.offset + slice.length, total: rows.length, insns: slice };
    };
    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x1000', recordMem: true }, cmd);
    const sliced = await sliceTrace(root, rec.id, { memAddr: '0x70001000', memSize: 8 });
    assert.equal(sliced.complete, true);
    assert.equal(sliced.barrier, null);
    assert.deepEqual(sliced.selected.map((x: any) => x.seq), [0, 2, 3]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('analyzeVmpTrace resolves br xN target directly from PREINST regs on onlyAtPcs checkpoint traces and exportTraceDb emits zero self-loops', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-onlyatpcs-regs-'));
  try {
    const handlers = ['0x5000', '0x5100', '0x5200', '0x5300'];
    const rows = Array.from({ length: 24 }, (_, i) => {
      const regs = Array.from({ length: 31 }, () => '0x0');
      regs[13] = handlers[i % handlers.length];
      return { addr: '0x4000', text: 'br x13', sp: '0x7f0000', regs };
    });
    const cmd = async (op: string, a: any) => {
      if (op === 'qbdi_trace') return { ok: true, traceId: 88, count: rows.length, seen: 2400, complete: true, stopReason: 'completed', recordRegs: true };
      if (a.release === 'true') return { ok: true };
      const slice = rows.slice(a.offset, a.offset + a.limit).map((r, i) => ({ ...r, seq: a.offset + i }));
      return { ok: true, traceId: 88, offset: a.offset, nextOffset: a.offset + slice.length, total: rows.length, insns: slice };
    };
    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x4000', recordRegs: true, onlyAtPcs: ['0x4000'] }, cmd);
    const vmp = await analyzeVmpTrace(root, rec.id);
    assert.equal(vmp.likelyVmpDispatchers.length, 1);
    assert.equal(vmp.likelyVmpDispatchers[0].pc, '0x4000');
    assert.equal(vmp.likelyVmpDispatchers[0].uniqueTargets, 4);
    assert.equal(vmp.likelyVmpDispatchers[0].hits, 24);

    // Regression: exportTraceDb on onlyAtPcs + recordRegs MUST emit all 24 dispPc -> handlerPc edges (0 self-loops!)
    const dbDir = join(root, 'onlyatpcs-db');
    const exp = await exportTraceDb(root, rec.id, { outDir: dbDir, moduleBase: '0x1000', moduleEnd: '0x9000' });
    assert.equal(exp.edgeCount, 24);
    assert.equal(exp.topDispatchers[0].pc, '0x4000');
    assert.equal(exp.topDispatchers[0].uniqueTargets, 4);
    const flowLines = readFileSync(exp.files.flow, 'utf8').trim().split('\n');
    assert.equal(flowLines.length, 24);
    assert.ok(flowLines.every(l => !l.includes('0x4000\t0x4000')), 'must not emit dispPc -> dispPc self-loops');
    assert.match(flowLines[0], /\t0x4000\t0x5000\t0x3000\t0x4000\tindirect-reg$/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('audit regressions: ordinary multi-caller helper ret in full+recordRegs trace is never misclassified as VMP dispatcher, 0x0 pseudo-edge is ignored, and sliceTrace handles offset/sparse seq', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-audit-reg-'));
  try {
    // 1. A small utility helper at 0x2000..0x200c (even with cbz branch to ret and stack ldr x30, [sp])
    //    called from 4 distinct call sites in a full+recordRegs trace MUST NOT become a VMP dispatcher.
    const callSites = [0x1000, 0x1020, 0x1040, 0x1060];
    const fullRows: any[] = [];
    const mkRegs = (lr: number) => {
      const r = Array.from({ length: 31 }, () => '0x0');
      r[30] = `0x${lr.toString(16)}`;
      return r;
    };
    for (let round = 0; round < 3; round++) {
      for (const cs of callSites) {
        const retSite = cs + 4;
        fullRows.push({ addr: `0x${cs.toString(16)}`, text: 'bl #0x2000', regs: mkRegs(0x9000) });
        fullRows.push({ addr: '0x2000', text: 'cbz x0, #0x200c', regs: mkRegs(retSite) });
        if (round % 2 === 0) {
          fullRows.push({ addr: '0x2004', text: 'eor x0, x0, #0x55', regs: mkRegs(retSite) });
          fullRows.push({ addr: '0x2008', text: 'ldr x30, [sp], #0x10', regs: mkRegs(retSite) });
        }
        fullRows.push({ addr: '0x200c', text: 'ret', regs: mkRegs(retSite) });
        fullRows.push({ addr: `0x${retSite.toString(16)}`, text: 'add x1, x1, x0', regs: mkRegs(0x9000) });
      }
    }
    const cmdFull = async (op: string, a: any) => {
      if (op === 'qbdi_trace') return { ok: true, traceId: 121, count: fullRows.length, seen: fullRows.length, complete: true, stopReason: 'completed', recordRegs: true };
      if (a.release === 'true') return { ok: true };
      const slice = fullRows.slice(a.offset, a.offset + a.limit).map((r, i) => ({ ...r, seq: a.offset + i }));
      return { ok: true, traceId: 121, offset: a.offset, nextOffset: a.offset + slice.length, total: fullRows.length, insns: slice };
    };
    const recFull = await recordTrace(root, 's1', { confirm: true, addr: '0x1000', recordRegs: true }, cmdFull);
    assert.equal(recFull.complete, true);
    assert.equal(recFull.recorded, fullRows.length);
    const vmpFull = await analyzeVmpTrace(root, recFull.id);
    assert.deepEqual(vmpFull.likelyVmpDispatchers, [], 'normal helper ret must NOT be classified as VMP dispatcher');

    // Rewrite persisted JSONL seqs to simulate offset/sparse sequences (100,000 + i * 10) and verify sliceTrace ring buffer
    const jsonlPath = join(root, 'traces', `${recFull.id}.jsonl`);
    const sparseLines = readFileSync(jsonlPath, 'utf8').trim().split('\n').map((ln, idx) => {
      const obj = JSON.parse(ln);
      obj.seq = 100_000 + idx * 10;
      return JSON.stringify(obj);
    });
    writeFileSync(jsonlPath, sparseLines.join('\n') + '\n', 'utf8');
    const sliced = await sliceTrace(root, recFull.id, { register: 'x1', maxScan: 8 });
    assert.equal(sliced.scanned, 8, `expected 8 scanned rows across sparse seqs, got ${sliced.scanned}`);
    assert.ok(sliced.selected.length >= 2);

    // 2. Legacy 0x0 -> entry pseudo-edge must not pollute TraceDB callgraph.row with external_return
    const edgeCmd = async (op: string, a: any) => {
      const edges = [
        { seq: 0n, from: 0x0n, to: 0x7000104000n },
        { seq: 10n, from: 0x7000104000n, to: 0x7000105000n },
        { seq: 20n, from: 0x7000104000n, to: 0x7000105100n },
        { seq: 30n, from: 0x7000104000n, to: 0x7000105200n },
        { seq: 40n, from: 0x7000104000n, to: 0x7000105000n },
      ];
      if (op === 'qbdi_trace') return { ok: true, traceId: 122, mode: 'edge', binaryRead: true, count: edges.length, seen: 50, complete: true, stopReason: 'completed' };
      if (a.release === 'true') return { ok: true };
      return { ok: true, traceId: 122, mode: 'edge', format: 'bin', recordBytes: 24, offset: 0, nextOffset: edges.length, total: edges.length, dataB64: encodeEdgePage(edges) };
    };
    const recEdge = await recordTrace(root, 's1', { confirm: true, addr: '0x7000104000', mode: 'edge' }, edgeCmd);
    const dbEdge = await exportTraceDb(root, recEdge.id, { outDir: join(root, 'edge0-db'), moduleBase: '0x7000000000', moduleEnd: '0x7000200000' });
    assert.equal(dbEdge.edgeCount, 4);
    assert.equal(dbEdge.callEvents, 0, '0x0 -> entry pseudo-edge must not emit bogus external_return');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('operation_registry classifies trace_session diff/vmp as read and export_tracedb as global analysis', () => {
  assert.equal(describeTool('trace_session', { action: 'vmp', id: '00000000-0000-4000-8000-000000000001' }).mode, 'read');
  assert.equal(describeTool('trace_session', { action: 'diff', id: '00000000-0000-4000-8000-000000000001', otherId: '00000000-0000-4000-8000-000000000002' }).mode, 'read');
  const exp = describeTool('trace_session', { action: 'export_tracedb', id: '00000000-0000-4000-8000-000000000001' });
  assert.equal(exp.mode, 'analysis');
  assert.equal(exp.global, true);
});
