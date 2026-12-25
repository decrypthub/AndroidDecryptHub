import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { nativeObservationPayload, ensureNativeObservationSupport } from '../src/native_hook_args.ts';
import { normalizeRootWatch } from '../src/root_watch_model.ts';
import { recordTrace, sliceTrace, diffTraces, analyzeVmpTrace } from '../src/trace_store.ts';

test('native_hook memFilter validates prefix, contains, hex, hexcontains and deref forms', async () => {
  const ok1 = nativeObservationPayload({ memFilter: 'x1:prefix=azYB' });
  assert.equal(ok1.memFilter, 'x1:prefix=azYB');
  const ok2 = nativeObservationPayload({ memFilter: '@x2+16:hex=deadbeef' });
  assert.equal(ok2.memFilter, '@x2+16:hex=deadbeef');
  const ok3 = nativeObservationPayload({ memFilter: 'x0-8:contains=sign' });
  assert.equal(ok3.memFilter, 'x0-8:contains=sign');
  const ok4 = nativeObservationPayload({ memFilter: 'x3:hexcontains=010203' });
  assert.equal(ok4.memFilter, 'x3:hexcontains=010203');

  for (const bad of [
    'x9:prefix=abc',
    'x1:unknown=abc',
    'x1:hex=abc',
    'x1:hex=zzzz',
    'x1:prefix=',
    `x1:prefix=${'a'.repeat(65)}`,
    'x1:contains=foo\nbar',
  ]) {
    assert.throws(() => nativeObservationPayload({ memFilter: bad }), `expected rejection for ${bad}`);
  }

  let probed = false;
  const supported = await ensureNativeObservationSupport('s1', { memFilter: 'x1:prefix=azYB' }, async () => {
    probed = true;
    return { ok: true, status: { observationControlsVersion: 1 } };
  });
  assert.equal(probed, true);
  assert.equal(supported.memFilter, 'x1:prefix=azYB');
});

test('root_watch 2.0 validates profile mode, allThreads auto-attach, and two-stage dynamicWatch', () => {
  const prof = normalizeRootWatch({ mode: 'profile', allThreads: true, periodUs: 250, maxEvents: 4096 });
  assert.deepEqual(prof, {
    tid: 0, addr: '0x0', width: 0, mode: 'profile', durationMs: 5000, maxEvents: 4096,
    stackBytes: 0, breakpoints: [], mem: [], allThreads: true, periodUs: 250,
  });

  const dyn = normalizeRootWatch({
    allThreads: true, mode: 'x', addr: '0x70001000',
    dynamicWatch: { reg: 'x27', offset: 8, width: 8, mode: 'w' },
  });
  assert.equal(dyn.tid, 0);
  assert.equal(dyn.allThreads, true);
  assert.equal(dyn.dynamicWatch, 'dyn=x27+8:8:w');

  for (const bad of [
    { allThreads: true, tid: 42, addr: '0x1000', mode: 'w' },
    { mode: 'profile', addr: '0x1000', tid: 42 },
    { mode: 'profile', tid: 42, periodUs: 50 },
    { mode: 'profile', tid: 42, breakpoints: [{ addr: '0x1000' }] },
    { mode: 'w', tid: 42, addr: '0x1000', periodUs: 500 },
    { mode: 'w', tid: 42, addr: '0x1000', dynamicWatch: { reg: 'x27' } },
    { mode: 'x', tid: 42, addr: '0x1000', dynamicWatch: { reg: 'x99' } },
    { mode: 'x', tid: 42, addr: '0x1000', dynamicWatch: { reg: 'x27', mode: 'x' } },
  ]) {
    assert.throws(() => normalizeRootWatch(bad), `expected invalid root_watch spec: ${JSON.stringify(bad)}`);
  }
});

function mockTraceCmd(rows: any[], extraMeta: any = {}) {
  let receivedArgs: any = null;
  return {
    get receivedArgs() { return receivedArgs; },
    run: async (op: string, args: any) => {
      if (op === 'qbdi_trace') {
        receivedArgs = args;
        return { ok: true, traceId: 11, count: rows.length, seen: rows.length, complete: true, stopReason: 'completed', ...extraMeta };
      }
      if (args.release === 'true') return { ok: true };
      const slice = rows.slice(args.offset, args.offset + args.limit).map((r, i) => ({ ...r, seq: args.offset + i }));
      return { ok: true, traceId: 11, offset: args.offset, nextOffset: args.offset + slice.length, total: rows.length, insns: slice };
    },
  };
}

test('memory-aware backward taint slice crosses VMP str->ldr hops and supports memAddr seeds', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-vmp-slice-'));
  try {
    const vmRegAddr = '0x7f00001010';
    const rows = [
      { addr: '0x1000', text: 'mov x1, #0x41' },
      { addr: '0x1004', text: 'str x1, [x27, #0x10]', mem: [{ op: 'w', addr: vmRegAddr, size: 8, val: '0x41' }] },
      { addr: '0x1008', text: 'mov x9, #0x999' },
      { addr: '0x100c', text: 'ldr x2, [x27, #0x10]', mem: [{ op: 'r', addr: vmRegAddr, size: 8, val: '0x41' }] },
      { addr: '0x1010', text: 'eor x0, x2, #0x5a' },
      { addr: '0x1014', text: 'str x0, [x27, #0x20]', mem: [{ op: 'w', addr: '0x7f00001020', size: 8, val: '0x1b' }] },
    ];
    const cmd = mockTraceCmd(rows, { recordMem: true, recordRegs: false });
    const rec = await recordTrace(root, 's', {
      confirm: true, addr: '0x1000', recordMem: true, skipInsns: 0,
      onlyAtPcs: ['0x1000', '0x1004'], pcRanges: [{ start: '0x1000', end: '0x2000' }],
    }, cmd.run);
    assert.equal(cmd.receivedArgs.recordMem, 'true');
    assert.equal(cmd.receivedArgs.onlyAtPcs, '0x1000,0x1004');
    assert.equal(cmd.receivedArgs.pcRanges, '0x1000-0x2000');

    const byReg = await sliceTrace(root, rec.id, { register: 'x0' });
    assert.equal(byReg.complete, true);
    assert.equal(byReg.memoryHops, 2);
    assert.deepEqual(byReg.selected.map((x: any) => x.seq), [0, 1, 3, 4]);

    const byMem = await sliceTrace(root, rec.id, { memAddr: '0x7f00001020', memSize: 8 });
    assert.equal(byMem.complete, true);
    assert.equal(byMem.memoryHops, 3);
    assert.deepEqual(byMem.selected.map((x: any) => x.seq), [0, 1, 3, 4, 5]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('trace diff detects constant-time data divergence and branch PC divergence', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-vmp-diff-'));
  try {
    const baseRegs = Array.from({ length: 31 }, () => '0x0');
    const aRows = [
      { addr: '0x2000', text: 'eor x0, x1, #0x1', sp: '0x7f00', regs: ['0x10', ...baseRegs.slice(1)] },
      { addr: '0x2004', text: 'str x0, [x27, #8]', sp: '0x7f00', regs: ['0x11', ...baseRegs.slice(1)], mem: [{ op: 'w', addr: '0x9008', size: 8, val: '0x11' }] },
      { addr: '0x2008', text: 'ret', sp: '0x7f00', regs: ['0x11', ...baseRegs.slice(1)] },
    ];
    const bRows = [
      { addr: '0x2000', text: 'eor x0, x1, #0x1', sp: '0x7f00', regs: ['0x10', ...baseRegs.slice(1)] },
      { addr: '0x2004', text: 'str x0, [x27, #8]', sp: '0x7f00', regs: ['0x22', ...baseRegs.slice(1)], mem: [{ op: 'w', addr: '0x9008', size: 8, val: '0x22' }] },
      { addr: '0x2010', text: 'ret', sp: '0x7f00', regs: ['0x22', ...baseRegs.slice(1)] },
    ];
    const rA = await recordTrace(root, 's', { confirm: true, addr: '0x2000', recordMem: true, recordRegs: true }, mockTraceCmd(aRows, { recordMem: true, recordRegs: true }).run);
    const rB = await recordTrace(root, 's', { confirm: true, addr: '0x2000', recordMem: true, recordRegs: true }, mockTraceCmd(bRows, { recordMem: true, recordRegs: true }).run);

    const diff = await diffTraces(root, rA.id, rB.id);
    assert.equal(diff.identicalControlFlow, false);
    assert.equal(diff.firstDataDivergence.seq, 1);
    assert.equal(diff.firstDataDivergence.regDiffs[0].reg, 'x0');
    assert.equal(diff.divergentMemoryWrites.length, 1);
    assert.equal(diff.divergentMemoryWrites[0].addr, '0x9008');
    assert.equal(diff.firstPcDivergence.index, 2);
    assert.equal(diff.firstPcDivergence.pcA, '0x2008');
    assert.equal(diff.firstPcDivergence.pcB, '0x2010');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('VMP analyzer detects dispatcher, folds handlers, and finds S-box LUT + VM state region', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-vmp-analyze-'));
  try {
    const handlers = ['0x5000', '0x5100', '0x5200', '0x5300'];
    const rows: any[] = [];
    for (let round = 0; round < 20; round++) {
      const h = handlers[round % handlers.length];
      rows.push({ addr: '0x4000', text: 'br x8' });
      rows.push({ addr: h, text: 'ldrb w1, [x20, x2]', mem: [{ op: 'r', addr: `0x6000${(0x100 + ((round * 13) % 256)).toString(16)}`, size: 1, val: '0x63' }] });
      rows.push({ addr: `0x${(parseInt(h, 16) + 4).toString(16)}`, text: 'eor w0, w0, w1' });
      rows.push({ addr: `0x${(parseInt(h, 16) + 8).toString(16)}`, text: 'ror w0, w0, #7' });
      rows.push({ addr: `0x${(parseInt(h, 16) + 12).toString(16)}`, text: 'ldr x3, [x27, #0x8]', mem: [{ op: 'r', addr: `0x700010${((round % 4) * 8).toString(16).padStart(2, '0')}`, size: 8, val: '0x1' }] });
      rows.push({ addr: `0x${(parseInt(h, 16) + 16).toString(16)}`, text: 'str x0, [x27, #0x8]', mem: [{ op: 'w', addr: `0x700010${((round % 4) * 8).toString(16).padStart(2, '0')}`, size: 8, val: '0x2' }] });
    }
    const rec = await recordTrace(root, 's', { confirm: true, addr: '0x4000', recordMem: true }, mockTraceCmd(rows, { recordMem: true }).run);
    const vmp = await analyzeVmpTrace(root, rec.id);
    assert.equal(vmp.hasMemoryTrace, true);
    assert.equal(vmp.likelyVmpDispatchers.length, 1);
    assert.equal(vmp.likelyVmpDispatchers[0].pc, '0x4000');
    assert.equal(vmp.likelyVmpDispatchers[0].uniqueTargets, 4);
    assert.equal(vmp.foldedHandlers.totalDispatches, 20);
    assert.equal(vmp.lookupTableCandidates.length, 1);
    assert.match(vmp.lookupTableCandidates[0].hint, /256B|S-box/);
    assert.equal(vmp.vmStateRegionCandidates.length, 1);
    assert.ok(vmp.cryptoHotspots.length > 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
