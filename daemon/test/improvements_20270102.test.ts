import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { armTrace, collectTrace, disarmTrace, recordTrace, traceStats, queryTrace } from '../src/trace_store.ts';
import { resolveTargetAddress } from '../src/memory.ts';
import { MCP_MAP } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';

test('non-blocking armTrace -> collectTrace auto-hooks, preserves next-hit-hook metadata, cleans up autoHook, and puts stats first', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-arm-trace-'));
  const calls: Array<{ op: string; args: Record<string, unknown> }> = [];
  let armed = false;
  let ready = false;
  const rows = [
    { addr: '0x70001000', text: 'mov x0, #1' },
    { addr: '0x70001004', text: 'add x0, x0, #2' },
    { addr: '0x70001008', text: 'ret' },
  ];
  const cmd = async (op: string, args: Record<string, unknown>) => {
    calls.push({ op, args });
    if (op === 'native_hook' && args.action === 'status') {
      return { ok: true, status: { hooks: [] } };
    }
    if (op === 'native_hook' && args.action === 'hook') {
      return { ok: true, hookId: 42 };
    }
    if (op === 'native_hook' && args.action === 'unhook') {
      return { ok: true, hookId: args.hookId, hard: true };
    }
    if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') {
      assert.equal(args.recordTimeMs, 15000);
      assert.equal(args.capacity, 65536, 'defaultCap should scale up to explicit budget when recordRegs=true');
      armed = true;
      return { ok: true, t: 'cmdResult', op: 'qbdi_trace', armed: true, state: 'armed', traceId: 9, targetAddr: args.addr };
    }
    if (op === 'qbdi_trace' && args.trigger === 'poll_next_hit') {
      if (!ready) return { ok: true, ready: false, state: 'armed', traceId: 9, targetAddr: '0x70001000' };
      armed = false;
      return {
        ok: true,
        t: 'cmdResult',
        op: 'qbdi_trace',
        ready: true,
        state: 'ready',
        traceId: 9,
        mode: 'full',
        execution: 'next-hit-hook',
        count: rows.length,
        seen: rows.length,
        complete: true,
        stopReason: 'completed',
        recordRegs: true,
      };
    }
    if (op === 'qbdi_read') {
      if (args.release) return { ok: true, released: true };
      const off = Number(args.offset ?? 0);
      const lim = Number(args.limit ?? 128);
      const slice = rows.slice(off, off + lim).map((r, i) => ({ ...r, seq: off + i }));
      return { ok: true, traceId: 9, offset: off, nextOffset: off + slice.length, total: rows.length, insns: slice };
    }
    throw new Error(`unexpected op ${op}`);
  };

  try {
    const armedRes = await armTrace('sess-arm', {
      confirm: true,
      addr: '0x70001000',
      budget: 65536,
      recordRegs: true,
      recordTimeMs: 15000,
    }, cmd);
    assert.equal(armedRes.ok, true);
    assert.equal(armedRes.armed, true);
    assert.equal(armedRes.autoHookId, 42);
    assert.equal(armedRes.agentTraceId, 9);
    assert.equal((armedRes as any).t, undefined);
    assert.equal(armed, true);

    // Poll before hit: returns non-error ready:false
    const pending = await collectTrace(root, 'sess-arm', { waitMs: 0 }, cmd);
    assert.equal(pending.ok, true);
    assert.equal(pending.ready, false);
    assert.equal(pending.state, 'armed');

    // Simulate hit completion, then collect
    ready = true;
    const receipt = await collectTrace(root, 'sess-arm', { waitMs: 100 }, cmd);
    assert.equal(receipt.ok, true);
    assert.equal(receipt.execution, 'next-hit-hook');
    assert.equal(receipt.agentTraceId, 9);
    assert.equal((receipt as any).traceId, undefined);
    assert.equal((receipt as any).t, undefined);
    assert.equal(receipt.recorded, 3);
    assert.equal(receipt.autoHookRemoved, true);
    assert.match(receipt.limits[0], /real target thread hit/i);

    // Auto-hook was hard-unhooked on collect
    const unhookCall = calls.find((c) => c.op === 'native_hook' && c.args.action === 'unhook');
    assert.ok(unhookCall);
    assert.equal(unhookCall.args.hookId, 42);
    assert.equal(unhookCall.args.hard, 'true');

    // Passing numeric agentTraceId gives a helpful UUID hint
    await assert.rejects(() => queryTrace(root, '9'), /UUID from receipt\.id, not numeric agentTraceId/);

    // traceStats places summary fields BEFORE metadata keys
    const stats = await traceStats(root, receipt.id);
    const keys = Object.keys(stats);
    assert.ok(keys.indexOf('count') < keys.indexOf('limits'));
    assert.ok(keys.indexOf('hotPcs') < keys.indexOf('limits'));
    assert.equal(stats.count, 3);
    assert.equal(stats.execution, 'next-hit-hook');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('disarmTrace cancels armed state and cleans up auto-installed temporary hook', async () => {
  const unhooks: number[] = [];
  const cmd = async (op: string, args: Record<string, unknown>) => {
    if (op === 'native_hook' && args.action === 'status') return { ok: true, status: { hooks: [] } };
    if (op === 'native_hook' && args.action === 'hook') return { ok: true, hookId: 77 };
    if (op === 'native_hook' && args.action === 'unhook') { unhooks.push(Number(args.hookId)); return { ok: true }; }
    if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') return { ok: true, armed: true, state: 'armed', traceId: 12 };
    if (op === 'qbdi_trace' && args.trigger === 'disarm_next_hit') return { ok: true, disarmed: true, state: 'idle', traceId: 12 };
    throw new Error(`unexpected ${op}`);
  };
  await armTrace('sess-disarm', { confirm: true, addr: '0x70002000' }, cmd);
  const res = await disarmTrace('sess-disarm', cmd);
  assert.equal(res.disarmed, true);
  assert.equal(res.autoHookRemoved, true);
  assert.deepEqual(unhooks, [77]);
});

test('recordTrace strips envelope keys and forwards recordTimeMs', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-rec-trace-'));
  let seenRecordTimeMs: unknown;
  const cmd = async (op: string, args: Record<string, unknown>) => {
    if (op === 'qbdi_trace') {
      seenRecordTimeMs = args.recordTimeMs;
      return { ok: true, t: 'cmdResult', op: 'qbdi_trace', traceId: 5, count: 1, seen: 1, complete: true, execution: 'next-hit-hook' };
    }
    if (args.release) return { ok: true };
    return { ok: true, traceId: 5, offset: 0, nextOffset: 1, total: 1, insns: [{ seq: 0, addr: '0x1000', text: 'ret' }] };
  };
  try {
    const rec = await recordTrace(root, 'sess-r', { confirm: true, addr: '0x1000', trigger: 'next_hit', recordTimeMs: 12000 }, cmd);
    assert.equal(seenRecordTimeMs, 12000);
    assert.equal(rec.execution, 'next-hit-hook');
    assert.equal(rec.agentTraceId, 5);
    assert.equal((rec as any).traceId, undefined);
    assert.equal((rec as any).t, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('live_captures treats committed/idle/reading dataHealth with 0 gaps as healthy (no false overflow alarm)', async () => {
  const sid = 'test-20270102-committed-session';
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.adh.sandbox',
    process: 'com.adh.sandbox',
    pid: 4321,
    uid: 10300,
    starttimeTicks: '100',
    online: true,
    connectedAt: Date.now(),
    dataHealth: { state: 'committed', complete: true, gaps: 0, cursor: '10', retained: 10 },
  } as any);
  try {
    const tool = MCP_MAP.get('live_captures');
    assert.ok(tool);
    const res: any = await tool.handler({ session: sid, limit: 10 });
    assert.equal(res.ring.runtimeComplete, true);
    assert.equal(res.ring.runtimeEventGaps, 0);
    assert.equal(res.ring.lossWarning, undefined);
    assert.equal(res.ring.gappedSessions, undefined);

    // Non-healthy state with 0 gaps reports non-overflow diagnostic instead of "overflowed (0 gap(s))"
    sessions.get(sid)!.dataHealth = { state: 'backpressure', complete: false, gaps: 0, cursor: '10', retained: 10 } as any;
    const res2: any = await tool.handler({ session: sid, limit: 10 });
    assert.equal(res2.ring.runtimeComplete, false);
    assert.match(String(res2.ring.lossWarning), /non-healthy state.*backpressure/i);
    assert.doesNotMatch(String(res2.ring.lossWarning), /overflowed \(0 gap/i);
  } finally {
    sessions.delete(sid);
  }
});

test('resolveTargetAddress resolves module+offset string, separate module/offset, and raw hex', async () => {
  const fakeMaps = async () => ({
    ok: true,
    regions: [
      { start: '7000000000', end: '7000100000', perms: 'r--p', offset: '0', path: '/data/app/lib/arm64/libdemo.so' },
      { start: '7000100000', end: '7000200000', perms: 'r-xp', offset: '100000', path: '/data/app/lib/arm64/libdemo.so' },
    ],
  });
  const r1 = await resolveTargetAddress('s1', { addr: 'libdemo.so+0x1234' }, fakeMaps);
  assert.equal(r1?.addr, '0x7000001234');
  assert.equal(r1?.resolvedFrom, 'libdemo.so+0x1234');

  const r2 = await resolveTargetAddress('s1', { module: 'libdemo.so', offset: '0x100040' }, fakeMaps);
  assert.equal(r2?.addr, '0x7000100040');
  assert.equal(r2?.resolvedFrom, 'libdemo.so+0x100040');

  const r3 = await resolveTargetAddress('s1', { addr: '0x7000100080' }, fakeMaps);
  assert.equal(r3?.addr, '0x7000100080');
  assert.equal(r3?.resolvedFrom, undefined);
});
