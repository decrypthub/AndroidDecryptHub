import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { inspectArm64PatchWindow } from '../src/vmp_patch_guard.ts';
import { Operations } from '../src/operations.ts';
import { executionContext } from '../src/execution_context.ts';
import { describeTool, describeHttp } from '../src/operation_registry.ts';
import { inspectSessionControlHealth } from '../src/runtime_gateway.ts';
import { installSymbolHooks } from '../src/native_hook_all.ts';
import { recordTrace, exportTraceDb } from '../src/trace_store.ts';
import { sliceTraceRows, diffTraceRows } from '../src/trace_slicer.ts';
import { analyzeVmpRows } from '../src/vmp_trace_analyzer.ts';
import { sessions } from '../src/session_store.ts';
import type { AgentSession } from '../src/host_types.ts';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

function wordsToBuf(words: number[]): Buffer {
  const b = Buffer.alloc(words.length * 4);
  for (let i = 0; i < words.length; i++) b.writeUInt32LE(words[i] >>> 0, i * 4);
  return b;
}

function makeRuntimeSession(sid: string, devId: string, pkg: string): AgentSession {
  return {
    sessionId: sid, pid: 2222, uid: 10022, starttimeTicks: '999',
    package: pkg, process: pkg, abi: 'arm64-v8a', android: '15', sdk: 35,
    entry: 'device-runtime', agentVer: '3.6.0', connectedAt: Date.now(), lastSeen: Date.now(),
    online: true, mapsCount: 0, regionsSample: [],
    route: {
      kind: 'device-runtime',
      target: {
        deviceId: devId,
        bootId: '00000000-0000-4000-8000-000000000001',
        agentInstanceId: 'b'.repeat(32),
        package: pkg,
        process: pkg,
        pid: 2222, uid: 10022, starttimeTicks: '999',
      },
      connectionId: 'conn-audit',
      daemonInstanceId: '00000000-0000-4000-8000-000000000002',
    },
  };
}

test('H1: vmp_patch_guard catches STP [sp,#-16]!, reg-offset LDR [x30,x1,lsl#3], ADD x30+RET, and x16 PLT', () => {
  // 1. Short function (<16B) followed by STP x29, x30, [sp, #-16]! (0xa9bf7bfd)
  const shortFn = wordsToBuf([0x52800020, 0xd65f03c0, 0xa9bf7bfd, 0x910003fd]);
  const vShort = inspectArm64PatchWindow(shortFn, 'inline_hook');
  assert.equal(vShort.ok, false);
  assert.equal(vShort.code, 'SHORT_FUNCTION_PATCH_CLOBBER');

  // 2. Register-offset load from x30: LDR x0, [x30, x1, lsl #3] (0xf8617bc0)
  const regOff = wordsToBuf([0xf8617bc0, 0xd61f0000, 0xd503201f, 0xd503201f]);
  const vRegOff = inspectArm64PatchWindow(regOff, 'inline_hook');
  assert.equal(vRegOff.ok, false);
  assert.equal(vRegOff.code, 'VMP_LR_DISPATCH_HAZARD');

  // 3. ADD x30, x30, w0, uxtw (0x8b2043de) followed by RET (0xd65f03c0)
  const addRet = wordsToBuf([0x8b2043de, 0xd65f03c0, 0xd503201f, 0xd503201f]);
  const vAddRet = inspectArm64PatchWindow(addRet, 'qbdi_trace');
  assert.equal(vAddRet.ok, false);
  assert.equal(vAddRet.code, 'VMP_LR_DISPATCH_HAZARD');

  // 4. PLT stub using x16: ADRP x16, #0; LDR x16, [x16, #0]; BR x16
  const plt16 = wordsToBuf([0x90000010, 0xf9400210, 0xd61f0200, 0xd503201f]);
  const vPlt = inspectArm64PatchWindow(plt16, 'inline_hook');
  assert.equal(vPlt.ok, false);
  assert.equal(vPlt.code, 'PLT_TRAMPOLINE_HAZARD');
});

test('H2: inspectSessionControlHealth detects real Operations.snapshot() uncertain and paused states', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-health-audit-'));
  const devId = '00000000-0000-4000-8000-000000000055';
  const sid = 'r_health_audit_1';
  const s = makeRuntimeSession(sid, devId, 'com.example.health');
  sessions.set(sid, s);
  const engine = new Operations(dir, id => id === sid ? `target:${sid}:${s.pid}:${s.uid}:${s.starttimeTicks}` : `target:${id}`);
  try {
    // Pause device resource via real Operations ledger
    const opPrincipal = { role: 'operator' as const, id: 'op-1', source: 'test' };
    const devSnap = engine.snapshot(`device:${devId}`);
    engine.control('pause', `device:${devId}`, opPrincipal, {
      expectedRevision: devSnap.revision, controlEpoch: devSnap.epoch, hostEpoch: devSnap.hostEpoch,
    });
    const pausedHealth = inspectSessionControlHealth(sid, res => engine.snapshot(res));
    assert.equal(pausedHealth.state, 'control_held');
    assert.equal(pausedHealth.writableByAi, false);
    assert.equal(pausedHealth.blockingResource, `device:${devId}`);

    // Release and inject a real uncertain state on target resource
    const devSnap2 = engine.snapshot(`device:${devId}`);
    engine.control('release', `device:${devId}`, opPrincipal, {
      expectedRevision: devSnap2.revision, controlEpoch: devSnap2.epoch, hostEpoch: devSnap2.hostEpoch,
    });
    const tRes = `target:${sid}:${s.pid}:${s.uid}:${s.starttimeTicks}`;
    const snap = engine.snapshot(tRes);
    await engine.execute(
      { name: 'native_hook', mode: 'write', session: sid },
      { session: sid },
      { role: 'ai', id: 'ai-1', source: 'test' },
      { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch },
      async () => {
        const ctx = executionContext.getStore()!;
        const eid = ctx.dispatched({ kind: 'runtime', action: 'test', session: sid });
        ctx.acknowledged(true, eid, true);
        throw new Error('simulated timeout');
      },
    );
    const unkHealth = inspectSessionControlHealth(sid, res => engine.snapshot(res));
    assert.equal(unkHealth.state, 'unknown_execution');
    assert.equal(unkHealth.writableByAi, false);
    assert.ok(unkHealth.blockingOperationId);
  } finally {
    sessions.delete(sid);
    engine.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('B4: device-scoped analyze_app checkpoint allows same-device target session and blocks other-device session', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-devscope-audit-'));
  const devA = '00000000-0000-4000-8000-0000000000a1';
  const devB = '00000000-0000-4000-8000-0000000000b2';
  const sidA = 'r_scope_a', sidB = 'r_scope_b';
  const sA = makeRuntimeSession(sidA, devA, 'com.example.a');
  const sB = makeRuntimeSession(sidB, devB, 'com.example.b');
  sessions.set(sidA, sA);
  sessions.set(sidB, sB);
  const engine = new Operations(
    dir,
    id => id === sidA ? `target:${sidA}:${sA.pid}:${sA.uid}:${sA.starttimeTicks}` : `target:${sidB}:${sB.pid}:${sB.uid}:${sB.starttimeTicks}`,
    id => id === sidA ? { deviceId: devA, package: 'com.example.a' } : { deviceId: devB, package: 'com.example.b' },
  );
  try {
    const spec = describeTool('analyze_app', { package: 'com.example.a', deviceId: devA });
    assert.equal(spec.deviceId, devA);
    assert.equal(spec.global, false);
    const snap = engine.snapshot(`device:${devA}`);
    const opOk = await engine.execute(
      spec,
      { package: 'com.example.a', deviceId: devA },
      { role: 'ai', id: 'ai-1', source: 'test' },
      { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch },
      async () => {
        executionContext.getStore()!.checkpoint(sidA); // same device: must pass!
        return { ok: true };
      },
    );
    assert.equal(opOk.state, 'succeeded');

    const snap2 = engine.snapshot(`device:${devA}`);
    const opCross = await engine.execute(
      spec,
      { package: 'com.example.a', deviceId: devA },
      { role: 'ai', id: 'ai-1', source: 'test' },
      { expectedRevision: snap2.revision, controlEpoch: snap2.epoch, hostEpoch: snap2.hostEpoch },
      async () => {
        executionContext.getStore()!.checkpoint(sidB); // different device: must fail TARGET_CHANGED!
        return { ok: true };
      },
    );
    assert.equal(opCross.state, 'failed');
    assert.equal(opCross.error?.code, 'TARGET_CHANGED');
  } finally {
    sessions.delete(sidA);
    sessions.delete(sidB);
    engine.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('H3: installSymbolHooks accepts excludeMainThread:true without throwing boolean validation error', async () => {
  const sentPayloads: any[] = [];
  const fakeSend = (async (_sid: string, op: string, args: any) => {
    if (op === 'native_hook' && args.action === 'status') {
      return { ok: true, status: { observationControlsVersion: 2 } };
    }
    sentPayloads.push(args);
    return { ok: true, hookId: sentPayloads.length };
  }) as any;
  const res = await installSymbolHooks(
    's_hookall',
    0x1000n,
    [{ name: 'fn_a', address: '0x100', offset: '0x100', size: 64 }],
    { excludeMainThread: true, threadName: 'worker' },
    fakeSend,
  );
  assert.equal(res.failures.length, 0);
  assert.equal(res.hooks.length, 1);
  assert.equal(sentPayloads[0].excludeMainThread, 'true');
  assert.equal(sentPayloads[0].threadName, 'worker');
});

test('H8 & H9: exportTraceDb blocks path traversal and recordTrace degrades binary paging on DeviceError code', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-trace-audit-'));
  try {
    const cmd = async (op: string, a: any) => {
      if (op === 'qbdi_trace') return { ok: true, traceId: 7, mode: 'compact', binaryRead: true, count: 2, seen: 2, complete: true, stopReason: 'completed' };
      if (a.release === 'true') return { ok: true };
      if (a.format === 'bin') {
        const err: any = new Error('explicit bounded Agent target/op/args required; nothing dispatched');
        err.code = 'INVALID_ARGUMENT';
        throw err;
      }
      return {
        ok: true, traceId: 7, offset: 0, nextOffset: 2, total: 2,
        insns: [{ seq: 0, addr: '0x1000', text: '' }, { seq: 1, addr: '0x1004', text: '' }],
      };
    };
    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x1000', mode: 'compact' }, cmd);
    assert.equal(rec.recorded, 2);
    assert.equal(rec.binaryDrained, false);

    await assert.rejects(
      () => exportTraceDb(root, rec.id, { outDir: join(root, '..', 'escaped-tracedb') }),
      /path traversal|inside the Host data root/i,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('H10 & M12: trace_slicer handles br/non-GPR-store/bfm/flags and vmp_trace_analyzer merges cross-page LUT', () => {
  // 1. br x8 must NOT trip barrier; cmp + cset tracks flags
  const s1 = sliceTraceRows([
    { seq: 0, addr: '0x1000', text: 'cmp x1, x2' },
    { seq: 1, addr: '0x1004', text: 'br x8' },
    { seq: 2, addr: '0x2000', text: 'cset x0, eq' },
  ], { register: 'x0' });
  assert.equal(s1.barrier, null);
  assert.deepEqual(s1.unresolved.sort(), ['x1', 'x2']);

  // 2. Non-GPR store (str q0) to tracked mem must set barrier instead of silent complete:true
  const s2 = sliceTraceRows([
    { seq: 0, addr: '0x1000', text: 'str q0, [x1]', mem: [{ op: 'w', addr: '0x8000', size: 16, val: '0x0' }] },
  ], { memAddr: '0x8000', memSize: 8 });
  assert.ok(s2.barrier?.reason.includes('non-GPR store'));
  assert.equal(s2.complete, false);

  // 3. bfm preserves destination register input dependency
  const s3 = sliceTraceRows([
    { seq: 0, addr: '0x1000', text: 'bfm x0, x1, #0, #7' },
  ], { register: 'x0' });
  assert.deepEqual(s3.unresolved.sort(), ['x0', 'x1']);

  // 4. diffTraceRows catches edge `from`/`to` divergence even when `addr` matches
  const d = diffTraceRows(
    [{ seq: 0, addr: '0x2000', from: '0x1000', to: '0x2000', text: '' }],
    [{ seq: 0, addr: '0x2000', from: '0x1004', to: '0x2000', text: '' }],
  );
  assert.ok(d.firstPcDivergence);

  // 5. Adjacent read-only 4KB pages merge into a >4KB white-box LUT candidate
  const lutRows = [];
  for (let i = 0; i < 32; i++) {
    const addr = 0x50000 + i * 256; // spans 0x50000..0x51f00 across 2 adjacent 4KB pages (span ~8KB)
    lutRows.push({ seq: i, addr: `0x${(0x1000 + i * 4).toString(16)}`, text: 'ldr x0, [x1]', mem: [{ op: 'r' as const, addr: `0x${addr.toString(16)}`, size: 4, val: '0x1' }] });
  }
  const vmp = analyzeVmpRows(lutRows);
  assert.equal(vmp.lookupTableCandidates.length, 1);
  assert.ok(vmp.lookupTableCandidates[0].spanBytes > 4608);
  assert.match(vmp.lookupTableCandidates[0].hint, /white-box LUT/);
});

test('H11: operation_registry batch_ops multi-session escalation, describeHttp runtimeEffect, and trace_digest non-readonlyProbe', () => {
  const devId = '00000000-0000-4000-8000-0000000000c3';
  const sid = 'r_reg_audit_1';
  sessions.set(sid, makeRuntimeSession(sid, devId, 'com.example.reg'));
  try {
    assert.equal(describeTool('trace_digest', { session: sid }).readonlyProbe, undefined);
    const multi = describeTool('batch_ops', {
      steps: [
        { tool: 'native_hook', arguments: { session: 's1', action: 'status' } },
        { tool: 'native_hook', arguments: { session: 's2', action: 'status' } },
      ],
    });
    assert.equal(multi.global, true);
    for (const p of ['/api/native/got_enum', '/api/art/dexfiles', '/api/file/probe', '/api/memory/scan_magic']) {
      const h = describeHttp(p, 'POST', { session: sid });
      assert.equal(h.mode, 'write', `${p} must elevate to write on device-runtime`);
    }
  } finally {
    sessions.delete(sid);
  }
});

test('Native C & Kotlin source contracts for B2, B3, H4, and M-level fixes', () => {
  const rtTransfers = readFileSync(join(REPO_ROOT, 'agent/src/bootstrap/runtime_transfers.c'), 'utf8');
  assert.match(rtTransfers, /int body_cap=bin\?60000:30000;/);

  const gotC = readFileSync(join(REPO_ROOT, 'agent/src/hook/got.c'), 'utf8');
  assert.match(gotC, /g_ro_page_lock/);
  assert.match(gotC, /__atomic_store_n\(slot,\s*newval,\s*__ATOMIC_SEQ_CST\)/);

  const qbdiC = readFileSync(join(REPO_ROOT, 'agent/src/trace/qbdi_trace.c'), 'utf8');
  assert.match(qbdiC, /return ctx\.seen > 0 \? n : -1;/);

  const jniEnvC = readFileSync(join(REPO_ROOT, 'agent/src/runtime/jni_env_hooks.c'), 'utf8');
  assert.doesNotMatch(jniEnvC, /slot_active\(i\)\s*\?\s*"true"\s*:\s*"false"/);

  const agentRuntimeKt = readFileSync(join(REPO_ROOT, 'device/core/src/main/java/com/adh/core/AgentRuntime.kt'), 'utf8');
  assert.match(agentRuntimeKt, /MAX_REQUEST_BUDGET_MS/);

  const connectorKt = readFileSync(join(REPO_ROOT, 'device/daemon/src/main/java/com/adh/daemon/device/AndroidAgentConnector.kt'), 'utf8');
  assert.match(connectorKt, /timeoutMs in 1\.\.AgentRuntime\.MAX_REQUEST_BUDGET_MS/);
});
