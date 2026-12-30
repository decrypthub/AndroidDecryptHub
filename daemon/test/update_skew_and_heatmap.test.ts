import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { HOST_VERSION } from '../src/version.ts';
import { sessions } from '../src/session_store.ts';
import { buildQuickTriage } from '../src/quick_triage.ts';
import { recordTrace, sliceTrace } from '../src/trace_store.ts';

test('buildQuickTriage distinguishes host_behind_agent vs agent_behind_host accurately', () => {
  const prev = [...sessions.entries()];
  sessions.clear();
  try {
    // 1. Phone Agent is NEWER than PC Host -> must recommend `adh host update`, never downgrade phone!
    sessions.set('sess-newer', {
      sessionId: 'sess-newer',
      package: 'com.demo.newer',
      process: 'com.demo.newer',
      pid: 1234,
      online: true,
      agentVer: '9.9.9',
      entry: 'zygisk',
    } as any);
    const tNewer = buildQuickTriage({}, 95);
    assert.equal(tNewer.sessions.versionMismatches?.length, 1);
    assert.equal(tNewer.sessions.versionMismatches?.[0].direction, 'host_behind_agent');
    assert.match(tNewer.sessions.versionMismatches?.[0].hint ?? '', /adh host update/);
    assert.equal(tNewer.updateNotice?.versionSkew, 'host_behind_agent');
    assert.ok(tNewer.updateNotice?.recommendedCommands.includes('adh host update'));

    // 2. Phone Agent is OLDER than PC Host -> must tell user to update phone Zygisk module
    sessions.clear();
    sessions.set('sess-older', {
      sessionId: 'sess-older',
      package: 'com.demo.older',
      process: 'com.demo.older',
      pid: 5678,
      online: true,
      agentVer: '0.1.0',
      entry: 'zygisk',
    } as any);
    const tOlder = buildQuickTriage({}, 95);
    assert.equal(tOlder.sessions.versionMismatches?.length, 1);
    assert.equal(tOlder.sessions.versionMismatches?.[0].direction, 'agent_behind_host');
    assert.match(tOlder.sessions.versionMismatches?.[0].hint ?? '', new RegExp(`v${HOST_VERSION.replace(/\./g, '\\.')}`));
    assert.equal(tOlder.updateNotice?.versionSkew, 'agent_behind_host');
    assert.ok(!tOlder.updateNotice?.recommendedCommands.includes('adh host update'));
  } finally {
    sessions.clear();
    for (const [k, v] of prev) sessions.set(k, v);
  }
});

test('recordTrace drains 40-byte binary heatmap pages and rejects sliceTrace on heatmap mode', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-heatmap-test-'));
  try {
    // Pack 2 QHeatmapEntry structs (40 bytes each: from_pc, to_pc, hits, first_seq, last_seq)
    const buf = Buffer.alloc(80);
    buf.writeBigUInt64LE(0x10002000n, 0);
    buf.writeBigUInt64LE(0x10002100n, 8);
    buf.writeBigUInt64LE(50000n, 16);
    buf.writeBigUInt64LE(120n, 24);
    buf.writeBigUInt64LE(9999900n, 32);

    buf.writeBigUInt64LE(0x10002000n, 40);
    buf.writeBigUInt64LE(0x10002200n, 48);
    buf.writeBigUInt64LE(12000n, 56);
    buf.writeBigUInt64LE(140n, 64);
    buf.writeBigUInt64LE(9999800n, 72);

    let released = false;
    const cmd = async (op: string, args: Record<string, unknown>) => {
      if (op === 'qbdi_trace') {
        assert.equal(args.mode, 'heatmap');
        return { ok: true, traceId: 77, mode: 'heatmap', binaryRead: true, count: 2, seen: 10000000, complete: true };
      }
      if (op === 'qbdi_read' && args.release === 'true') {
        released = true;
        return { ok: true, released: true };
      }
      if (op === 'qbdi_read') {
        assert.equal(args.format, 'bin');
        return {
          ok: true,
          traceId: 77,
          mode: 'heatmap',
          format: 'bin',
          recordBytes: 40,
          offset: 0,
          nextOffset: 2,
          total: 2,
          count: 2,
          dataB64: buf.toString('base64'),
        };
      }
      throw new Error(`unexpected op ${op}`);
    };

    const receipt = await recordTrace(root, 'sess-hm', {
      confirm: true,
      addr: '0x10002000',
      mode: 'heatmap',
      budget: 10000000,
    }, cmd);

    assert.equal(receipt.mode, 'heatmap');
    assert.equal(receipt.binaryDrained, true);
    assert.equal(receipt.recorded, 2);
    assert.equal(released, true);

    const lines = readFileSync(join(root, 'traces', `${receipt.id}.jsonl`), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    assert.equal(lines[0].from, '0x10002000');
    assert.equal(lines[0].to, '0x10002100');
    assert.equal(lines[0].hits, 50000);
    assert.equal(lines[0].firstSeq, 120);
    assert.equal(lines[0].lastSeq, 9999900);

    await assert.rejects(() => sliceTrace(root, receipt.id, { register: 'x0' }), /mode="heatmap"/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
