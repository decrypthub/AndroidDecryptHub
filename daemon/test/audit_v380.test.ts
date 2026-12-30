import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { decodeAdrp, decodeAdr, decodeBranchImm, decodeLdrLiteral, findReferences } from '../src/elf_xref.ts';
import { createVmpTraceAccumulator, diffTraceRows } from '../src/vmp_trace_analyzer.ts';
import { inspectArm64PatchWindow, checkLiveVmpHazard } from '../src/vmp_patch_guard.ts';
import { recordTrace, queryTrace } from '../src/trace_store.ts';
import { fetchAllMaps, invalidateMapsCache } from '../src/maps_query.ts';

test('ADH-06: decodeAdrp uses BigInt without Int32 << 12 wrap and finds BL/ADR/LDR-lit with windowBytes=0', () => {
  const pc = 0x7a80100000;
  // imm21 = +0x20000 (+512 MiB): immlo = 0, immhi = 0x8000
  const adrpWord = (0x90000000 | (0x8000 << 5) | 0) >>> 0;
  assert.equal(decodeAdrp(adrpWord, pc), pc + 0x20000 * 4096);

  const buf = Buffer.alloc(0x40);
  buf.writeUInt32LE((0x94000000 | (0x100 / 4)) >>> 0, 0x00); // BL 0x1100
  const adrImm = 0xfc;
  buf.writeUInt32LE((0x10000000 | ((adrImm & 3) << 29) | (((adrImm >>> 2) & 0x7ffff) << 5) | 1) >>> 0, 0x04);
  buf.writeUInt32LE((0x58000000 | (((0xf8 / 4) & 0x7ffff) << 5) | 2) >>> 0, 0x08);
  // ADRP x3, page +1 (0x1000 -> 0x2000) + ADD x3, x3, #0x40 (-> 0x2040)
  buf.writeUInt32LE((0x90000000 | (1 << 29) | 3) >>> 0, 0x0c);
  buf.writeUInt32LE((0x91000000 | (0x40 << 10) | (3 << 5) | 3) >>> 0, 0x10);

  assert.deepEqual(decodeBranchImm(buf.readUInt32LE(0), 0x1000), { form: 'bl', target: 0x1100 });
  assert.equal(decodeAdr(buf.readUInt32LE(4), 0x1004), 0x1100);
  assert.equal(decodeLdrLiteral(buf.readUInt32LE(8), 0x1008), 0x1100);

  const segs = [{ fileOffset: 0, vaddr: 0x1000, fileSize: buf.length, executable: true }];
  const readU32 = (off: number) => buf.readUInt32LE(off);
  const hitsExact = findReferences(readU32, segs, 0x1100, 0);
  assert.deepEqual(hitsExact.map(h => h.form), ['bl', 'adr', 'ldr-lit']);
  assert.equal(hitsExact.every(h => h.value === 0x1100), true);

  // Target 0x2000 with windowBytes=0: ADRP x3, 0x2000 is consumed to +0x40, so no false-positive adrp-only!
  const hitsOther = findReferences(readU32, segs, 0x2000, 0);
  assert.equal(hitsOther.length, 0);
});

test('ADH-05: polymorphic br x16 is kept as dispatcher while monomorphic PLT br x16 is dropped; dynamic-rw LUT detected', () => {
  const acc = createVmpTraceAccumulator(200);
  // Monomorphic PLT br x16 -> always 0x9000
  for (let i = 0; i < 6; i++) {
    acc.push({ seq: i * 2, addr: '0x1000', text: 'br x16' });
    acc.push({ seq: i * 2 + 1, addr: '0x9000', text: 'nop' });
  }
  // Polymorphic VMP dispatcher br x16 -> 4 distinct handlers
  const handlers = ['0x2000', '0x2100', '0x2200', '0x2300'];
  for (let i = 0; i < 20; i++) {
    const seqBase = 20 + i * 2;
    acc.push({ seq: seqBase, addr: '0x1800', text: 'br x16' });
    acc.push({ seq: seqBase + 1, addr: handlers[i % handlers.length], text: 'nop' });
  }
  // Runtime-decrypted LUT on page 0x500000: 2 writes (decrypt) + 20 reads across 12 distinct offsets
  acc.push({
    seq: 80,
    addr: '0x3000',
    text: 'stp x0, x1, [x2]',
    mem: [
      { op: 'w', addr: '0x500000', size: 8, val: '0x1122334455667788' },
      { op: 'w', addr: '0x500008', size: 8, val: '0x99aabbccddeeff00' },
    ],
  });
  for (let i = 0; i < 20; i++) {
    const off = (i % 12) * 4;
    acc.push({
      seq: 81 + i,
      addr: '0x3100',
      text: 'ldr w4, [x5]',
      mem: [{ op: 'r', addr: `0x${(0x500000 + off).toString(16)}`, size: 4, val: '0x12345678' }],
    });
  }
  const summary = acc.finish();
  assert.equal(summary.indirectBranches.some(d => d.pc === '0x1000'), false, 'monomorphic PLT br x16 must be filtered');
  const poly = summary.likelyVmpDispatchers.find(d => d.pc === '0x1800');
  assert.ok(poly, 'polymorphic VMP br x16 must be retained');
  assert.equal(poly.uniqueTargets, 4);
  const dynLut = summary.lookupTableCandidates.find(t => t.base === '0x500000');
  assert.ok(dynLut, 'dynamic-rw LUT must be detected');
  assert.equal(dynLut.kind, 'dynamic-rw');
});

test('ADH-09: vmp_patch_guard tracks copied-LR alias (mov x9, x30; ldr x10, [x9, #8]) and supports bypass', async () => {
  const buf = Buffer.alloc(48);
  buf.writeUInt32LE(0xaa1e03e9, 0); // mov x9, x30
  buf.writeUInt32LE(0xf940052a, 4); // ldr x10, [x9, #8]
  for (let off = 8; off < 48; off += 4) buf.writeUInt32LE(0xd503201f, off);

  const v = inspectArm64PatchWindow(buf, 'inline_hook');
  assert.equal(v.ok, false);
  assert.equal(v.code, 'VMP_LR_DISPATCH_HAZARD');
  assert.equal(v.hazardKind, 'copied-lr-dereference');

  const bypassed = await checkLiveVmpHazard(
    's1',
    { addr: '0x7000001000', kind: 'inline_hook', allowVmpHazard: true },
    async () => ({ ok: true, b64: buf.toString('base64') }),
  );
  assert.equal(bypassed.ok, true);
  assert.equal(bypassed.bypassed, true);
});

test('ADH-02: fetchAllMaps drains multi-page maps with hasMore and forwards exec/anon filters', async () => {
  invalidateMapsCache('s-maps');
  let calls = 0;
  const seenArgs: Array<Record<string, unknown>> = [];
  const cmdFn = async (_op: string, args: Record<string, unknown> = {}) => {
    calls++;
    seenArgs.push({ ...args });
    if ((args.offset ?? 0) === 0) {
      return {
        ok: true,
        regions: [
          { start: '1000', end: '2000', perms: 'r-xp', path: '/a.so' },
          { start: '2000', end: '3000', perms: 'rw-p', path: '/a.so' },
        ],
        hasMore: true,
        nextOffset: 2,
      };
    }
    return {
      ok: true,
      regions: [{ start: '3000', end: '4000', perms: 'r-xp', path: '/b.so' }],
      hasMore: false,
    };
  };
  const r1 = await fetchAllMaps('s-maps', { exec: true }, cmdFn);
  assert.equal(r1.length, 3);
  assert.equal(calls, 2);
  assert.equal(seenArgs[0].exec, '1');
  assert.equal(seenArgs[1].offset, 2);
});

test('ADH-14: QFL1 full binary trace decoding (4 mem, 128-bit valHex, nzcv) + post-divergence memory diff', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adh-qfl1-'));
  try {
    const textBuf = Buffer.from('stp q0, q1, [x0]', 'utf8');
    const parts: Buffer[] = [];
    const hdr = Buffer.alloc(8);
    hdr.write('QFL1', 0, 'ascii');
    hdr.writeUInt32LE(1, 4);
    parts.push(hdr);

    const rh = Buffer.alloc(12);
    rh.writeBigUInt64LE(0x70001000n, 0);
    rh[8] = textBuf.length;
    rh[9] = 1; // 1 mem entry
    rh[10] = 1; // has regs
    rh[11] = 0;
    parts.push(rh, textBuf);

    const mem = Buffer.alloc(28);
    mem.writeBigUInt64LE(0x7fff0000n, 0);
    mem.writeBigUInt64LE(0x0102030405060708n, 8);
    mem.writeBigUInt64LE(0x1112131415161718n, 16);
    mem[24] = 2; // write
    mem[25] = 16; // 128-bit
    parts.push(mem);

    const regs = Buffer.alloc(33 * 8);
    regs.writeBigUInt64LE(0xaaaa1111n, 0);
    regs.writeBigUInt64LE(0x7fff8000n, 31 * 8); // sp
    regs.writeBigUInt64LE(0x60000000n, 32 * 8); // nzcv
    parts.push(regs);

    const qfl1B64 = Buffer.concat(parts).toString('base64');
    const meta = await recordTrace(dir, 'sess-1', { confirm: true, addr: '0x70001000', mode: 'full', recordMem: true, recordRegs: true }, async (op, args) => {
      if (op === 'qbdi_trace') {
        return { ok: true, traceId: 42, count: 1, seen: 1, mode: 'full', binaryRead: true, stopReason: 'returned' };
      }
      if (op === 'qbdi_read' && args.release === 'true') return { ok: true, released: true };
      assert.equal(args.format, 'bin');
      return { ok: true, traceId: 42, offset: 0, total: 1, nextOffset: 1, format: 'bin', recordBytes: 0, dataB64: qfl1B64 };
    });
    assert.equal(meta.binaryDrained, true);
    const page = await queryTrace(dir, meta.id, { limit: 10 });
    assert.equal(page.rows.length, 1);
    const row = page.rows[0];
    assert.equal(row.nzcv, '0x60000000');
    assert.equal(row.sp, '0x7fff8000');
    assert.equal(row.mem?.length, 1);
    assert.equal((row.mem?.[0] as any).valHex, '08070605040302011817161514131211');

    const diff = diffTraceRows(
      [
        { seq: 0, addr: '0x1000', text: 'nop' },
        { seq: 1, addr: '0x1004', text: 'str x0, [x1]', mem: [{ op: 'w', addr: '0x8000', size: 8, val: '0x11' }] },
      ],
      [
        { seq: 0, addr: '0x1000', text: 'nop' },
        { seq: 1, addr: '0x2000', text: 'str x0, [x1]', mem: [{ op: 'w', addr: '0x8000', size: 8, val: '0x22' }] },
      ],
    );
    assert.ok(diff.firstPcDivergence, 'must detect PC divergence');
    assert.ok(diff.divergentMemoryWrites.length >= 1, 'must capture post-PC-divergence memory writes');
    assert.equal(diff.divergentMemoryWrites[0].addr, '0x8000');
    assert.equal(diff.divergentMemoryWrites[0].postPcDivergence, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
