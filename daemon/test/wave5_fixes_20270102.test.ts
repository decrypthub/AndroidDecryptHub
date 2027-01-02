import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateJavaCallArgs } from '../src/java_call_args.ts';
import { classifyError, errorHint } from '../src/error_codes.ts';
import { describeTool } from '../src/operation_registry.ts';
import { defaultOperationTimeoutMs } from '../src/operations.ts';
import { MCP_MAP } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';
import { inspectArm64PatchWindow, checkLiveVmpHazard } from '../src/vmp_patch_guard.ts';
import { armTrace, collectTrace, disarmTrace } from '../src/trace_store.ts';
import type { AgentSession } from '../src/host_types.ts';

test('java_call_args accepts java.net.URI, java.net.URL, and {"$uri":...} wrapper', () => {
  assert.deepEqual(
    validateJavaCallArgs({
      params: 'java.net.URI,java.net.URL',
      args: ['https://api.m.jd.com/client.action', 'https://api.m.jd.com/v2'],
    }),
    { ok: true },
  );
  assert.deepEqual(
    validateJavaCallArgs({
      params: 'java.net.URI',
      args: [{ $uri: 'https://api.m.jd.com/client.action?functionId=test' }],
    }),
    { ok: true },
  );
  assert.deepEqual(
    validateJavaCallArgs({
      params: 'int,java.lang.Object[]',
      args: [101, [{ $uri: 'https://api.m.jd.com/' }, { $bytes: 'payload' }]],
    }),
    { ok: true },
  );
  const badUriOnInt = validateJavaCallArgs({ params: 'int', args: [{ $uri: 'https://example.com' }] });
  assert.equal(badUriOnInt.ok, false);
  if (!badUriOnInt.ok) {
    assert.match(badUriOnInt.error, /java\.net\.URI/);
  }
  const badUriNonString = validateJavaCallArgs({ params: 'java.net.URI', args: [{ $uri: 123 }] });
  assert.equal(badUriNonString.ok, false);
  if (!badUriNonString.ok) {
    assert.match(badUriNonString.error, /\$uri value must be a string/);
  }
});

test('java_call_args only appends numeric-primitive hint for numeric types, never arbitrary reference types', () => {
  // Non-primitive reference type must NOT emit misleading numeric primitive hint.
  const refRes = validateJavaCallArgs({
    params: 'android.content.Context,java.util.Map',
    args: ['not-a-context', null],
  });
  assert.equal(refRes.ok, false);
  if (!refRes.ok) {
    assert.equal(refRes.code, 'INVALID_ARGUMENT');
    assert.equal(refRes.argIndex, 0);
    assert.ok(
      !refRes.error.includes('numeric primitives require a JSON number'),
      `misleading numeric hint leaked on reference type: ${refRes.error}`,
    );
    assert.match(refRes.error, /java\.net\.URI/);
  }

  // Numeric primitive & boxed wrapper MUST keep the numeric hint.
  for (const numType of ['int', 'long', 'byte', 'short', 'float', 'double', 'java.lang.Integer', 'java.lang.Long']) {
    const numRes = validateJavaCallArgs({ params: numType, args: ['42'] });
    assert.equal(numRes.ok, false, `expected string rejection for ${numType}`);
    if (!numRes.ok) {
      assert.match(numRes.error, /numeric primitives require a JSON number/);
    }
  }

  // Boolean string mismatch emits boolean hint, not numeric hint.
  const boolRes = validateJavaCallArgs({ params: 'boolean', args: ['true'] });
  assert.equal(boolRes.ok, false);
  if (!boolRes.ok) {
    assert.ok(!boolRes.error.includes('numeric primitives require a JSON number'));
    assert.match(boolRes.error, /boolean requires a JSON true\/false literal/);
  }
});

test('error_codes classifies and hints INFLIGHT_UNRESOLVED cleanly', () => {
  assert.equal(classifyError('INFLIGHT_UNRESOLVED'), 'INFLIGHT_UNRESOLVED');
  assert.equal(classifyError('controller recovery blocked: INFLIGHT_UNRESOLVED (inflight=1)'), 'INFLIGHT_UNRESOLVED');
  const hint = errorHint('INFLIGHT_UNRESOLVED');
  assert.ok(hint, 'expected hint for INFLIGHT_UNRESOLVED');
  assert.match(hint!, /java_call_result/);
  assert.match(hint!, /forceRestart=true/);
});

test('qbdi_trace.c passes run_stop and registers QBDI_EXEC_TRANSFER_CALL to prevent JNI return wedge', () => {
  const src = readFileSync(new URL('../../agent/src/trace/qbdi_trace.c', import.meta.url), 'utf8');
  assert.match(src, /strip_pac_addr\s*\(/, 'expected ARM64 PAC stripping helper');
  assert.match(src, /QBDI_EXEC_TRANSFER_CALL,\s*qbdi_exec_transfer_cb,/, 'armed paged trace must register EXEC_TRANSFER_CALL');
  assert.match(src, /QBDI_EXEC_TRANSFER_CALL,\s*qbdi_exec_transfer_cb_tv,/, 'thread_vm must register EXEC_TRANSFER_CALL');
  assert.match(src, /api->run\(vm,\s*\(rword\)pc,\s*run_stop\)/, 'adh_qbdi_try_run_armed_paged must pass run_stop to api->run');
  assert.match(src, /api->run\(tv->vm,\s*\(rword\)pc,\s*run_stop\)/, 'adh_qbdi_run_from_watch must pass run_stop to api->run');
  assert.ok(!/api->run\([^,]+,\s*\(rword\)pc,\s*0\)/.test(src), 'api->run must not hardcode stop=0 on in-hook/armed runs');

  const javaCallCpp = readFileSync(new URL('../../agent/src/runtime/java_call.cpp', import.meta.url), 'utf8');
  assert.match(javaCallCpp, /make_java_uri/);
  assert.match(javaCallCpp, /make_java_url/);
  assert.match(javaCallCpp, /"\\"\$uri\\""/);

  const traceStore = readFileSync(new URL('../src/trace_store.ts', import.meta.url), 'utf8');
  assert.match(traceStore, /detach=true/);

  // Part 3: real pthread stack slice + live x18 + stack redzone guard for Android ART JNI->Java callbacks
  assert.match(src, /pthread_getattr_np\s*\(/, 'expected pthread_getattr_np real stack detection');
  assert.match(src, /alloca\s*\(\s*guest_area_sz\s*\)/, 'expected alloca real guest stack slice');
  assert.match(src, /__attribute__\(\(noinline\)\)/, 'inner runner must be noinline below alloca slice');
  assert.match(src, /seed_live_x18\s*\(/, 'expected live x18 ShadowCallStack seeding');
  assert.match(src, /guest_stack_lo/, 'expected guest stack bottom redzone guard');
  assert.match(src, /\\"realStack\\":%s/, 'receipt must report realStack boolean');
});

test('batch_ops infers shared session from agreeing steps and refuses conflicting step sessions with TARGET_REQUIRED', (t) => {
  const prev = [...sessions.entries()];
  sessions.clear();
  t.after(() => {
    sessions.clear();
    for (const [k, v] of prev) sessions.set(k, v);
  });
  const mkSess = (id: string, pkg: string): AgentSession => ({
    sessionId: id,
    package: pkg,
    pid: 1000,
    uid: 10000,
    online: true,
    connectedAt: Date.now(),
    route: {
      kind: 'device-runtime',
      connectionId: 'conn-1',
      target: { deviceId: 'dev-1', bootId: 'b-1', package: pkg, process: pkg, pid: 1000, uid: 10000, starttimeTicks: '99', agentInstanceId: 'inst-' + id },
    },
  } as any);
  sessions.set('sess-a', mkSess('sess-a', 'com.app.a'));
  sessions.set('sess-b', mkSess('sess-b', 'com.app.b'));

  // 1. Omitted top-level session + all explicit step sessions agree on 'sess-a' (even if another step omits session)
  const inferred = describeTool('batch_ops', {
    steps: [
      { tool: 'trace_session', arguments: { session: 'sess-a', action: 'arm', addr: '0x1000', confirm: true } },
      { tool: 'java_call', arguments: { className: 'os.a', method: 'Z', args: [] } },
      { tool: 'trace_session', arguments: { session: 'sess-a', action: 'collect' } },
    ],
  });
  assert.equal(inferred.mode, 'write');
  assert.equal(inferred.session, 'sess-a');
  assert.equal(inferred.global, false);

  // 2. Omitted top-level session + steps disagree on session -> TARGET_REQUIRED with clear guidance
  assert.throws(
    () =>
      describeTool('batch_ops', {
        steps: [
          { tool: 'java_call', arguments: { session: 'sess-a', className: 'a.B', method: 'm' } },
          { tool: 'java_call', arguments: { session: 'sess-b', className: 'c.D', method: 'n' } },
        ],
      }),
    (err: any) => {
      assert.equal(err.code, 'TARGET_REQUIRED');
      assert.match(err.message, /disagree on session/);
      assert.match(err.message, /sess-a/);
      assert.match(err.message, /sess-b/);
      return true;
    },
  );
});

test('P2 polish: native_hook memAfter docs and devices write-control hints are explicit', () => {
  const nativeHook = MCP_MAP.get('native_hook')!;
  assert.match(nativeHook.description, /1\.\.512 bytes/);
  assert.match(nativeHook.description, /ENTRY-saved registers/i);
  assert.match(nativeHook.description, /"ret" reads the RETURN value/i);
  const memAfterSchema = (nativeHook.inputSchema as any).properties.memAfter;
  assert.match(String(memAfterSchema?.description ?? ''), /1\.\.512/);
  assert.match(String(memAfterSchema?.description ?? ''), /entry-saved/i);

  const ctrlHint = errorHint('CONTROL_REQUIRED') ?? '';
  assert.match(ctrlHint, /operations\(action="snapshot", tool="devices", arguments=\.\.\.\)/);
  const staleHint = errorHint('STALE_CONTROL') ?? '';
  assert.match(staleHint, /operations\(action="snapshot", tool="devices", arguments=\.\.\.\)/);
});

test('Wave6C: defaultOperationTimeoutMs grants 300s/180s tiers and index.ts raises httpServer.requestTimeout', () => {
  assert.equal(defaultOperationTimeoutMs('dump_all_dex'), 300_000);
  assert.equal(defaultOperationTimeoutMs('unpack_package'), 300_000);
  assert.equal(defaultOperationTimeoutMs('dex_recover'), 300_000);
  assert.equal(defaultOperationTimeoutMs('so_dump'), 300_000);
  assert.equal(defaultOperationTimeoutMs('trace_session'), 180_000);
  assert.equal(defaultOperationTimeoutMs('batch_ops'), 180_000);
  assert.equal(defaultOperationTimeoutMs('dex_index_search'), 180_000);
  assert.equal(defaultOperationTimeoutMs('java_call'), 120_000);

  const indexSrc = readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8');
  assert.match(indexSrc, /httpServer\.requestTimeout\s*=\s*360_000/);
});

function u32Words(words: number[]): Buffer {
  const b = Buffer.alloc(words.length * 4);
  words.forEach((w, i) => b.writeUInt32LE(w >>> 0, i * 4));
  return b;
}

test('Wave7C P0: vmp_patch_guard catches mid-function scratch regs, x29 deref, NZCV flags, bare epilogues, and fall-through predecessors without false positives', async () => {
  // 1. Mid-function reading undefined caller-saved scratch x10: ldr x0, [x10, #8] (0xf9400540)
  const scratchUse = u32Words([0xf9400540, 0x91000400, 0xd65f03c0, 0xd503201f]);
  const vScratch = inspectArm64PatchWindow(scratchUse, 'trace_session');
  assert.equal(vScratch.ok, false);
  assert.equal(vScratch.code, 'VMP_PATCH_HAZARD');
  assert.equal(vScratch.hazardKind, 'mid-function-scratch-reg-use');
  // Writing x10 before reading x10 is a valid leaf function!
  const safeScratchDef = u32Words([0xaa0003ea, 0xf9400540, 0xd65f03c0, 0xd503201f]); // mov x10, x0; ldr x0, [x10, #8]; ret
  assert.equal(inspectArm64PatchWindow(safeScratchDef, 'trace_session').ok, true);

  // 2. Mid-function dereferencing FP x29 without prologue: ldur x0, [x29, #-0x10] (0xf85f03a0)
  const fpDeref = u32Words([0xf85f03a0, 0x91000400, 0xd65f03c0, 0xd503201f]);
  const vFp = inspectArm64PatchWindow(fpDeref, 'trace_session');
  assert.equal(vFp.ok, false);
  assert.equal(vFp.hazardKind, 'mid-function-fp-deref');

  // 3. Mid-function reading NZCV flags before any flag-setter: b.eq +0x10 (0x54000080)
  const flagBranch = u32Words([0x54000080, 0x52800020, 0xd65f03c0, 0xd503201f]);
  const vFlag = inspectArm64PatchWindow(flagBranch, 'trace_session');
  assert.equal(vFlag.ok, false);
  assert.equal(vFlag.hazardKind, 'mid-function-flag-use');
  // cmp x0, #0 (0xf100001f) BEFORE b.eq +0x10 IS a valid leaf function!
  const safeCmpBranch = u32Words([0xf100001f, 0x54000080, 0x52800020, 0xd65f03c0]);
  assert.equal(inspectArm64PatchWindow(safeCmpBranch, 'trace_session').ok, true);

  // 4. Mid-function stack epilogue without prologue: ldp x29, x30, [sp], #0x20 (0xa8c27bfd); ret
  const epilogue = u32Words([0x52800020, 0xa8c27bfd, 0xd65f03c0, 0xd503201f]);
  const vEpi = inspectArm64PatchWindow(epilogue, 'trace_session');
  assert.equal(vEpi.ok, false);
  assert.equal(vEpi.hazardKind, 'mid-function-epilogue');

  // 5. Fall-through predecessor at [addr-4] catches pure x0..x2 mid-function blocks (e.g. libmtguard.so+0x41e6c)
  const pureLeafBody = u32Words([0x0b010000, 0x4a020000, 0xd65f03c0, 0xd503201f]); // add w0,w0,w1; eor w0,w0,w2; ret
  const fallthroughRead = async (_sid: string, _op: string, a: Record<string, unknown>) => {
    if (a.size === 4) return { ok: true, b64: u32Words([0xf100001f]).toString('base64') }; // prev insn = cmp x0, #0
    return { ok: true, b64: pureLeafBody.toString('base64') };
  };
  const vFall = await checkLiveVmpHazard('s1', { addr: '0x761ab53e6c', kind: 'trace_session' }, fallthroughRead);
  assert.equal(vFall.ok, false);
  assert.equal(vFall.code, 'VMP_PATCH_HAZARD');
  assert.equal(vFall.hazardKind, 'mid-function-fallthrough-entry');
  assert.match(String(vFall.hint), /root_watch/);
  assert.match(String(vFall.hint), /allowMidFunction:true/);

  // Same leaf body preceded by RET (0xd65f03c0) or NOP (0xd503201f) or BL (0x94000010) PASSES!
  for (const boundary of [0xd65f03c0, 0xd503201f, 0x94000010, 0x14000004]) {
    const okRead = async (_sid: string, _op: string, a: Record<string, unknown>) => {
      if (a.size === 4) return { ok: true, b64: u32Words([boundary]).toString('base64') };
      return { ok: true, b64: pureLeafBody.toString('base64') };
    };
    const res = await checkLiveVmpHazard('s1', { addr: '0x761ab53e6c', kind: 'trace_session' }, okRead);
    assert.equal(res.ok, true, `boundary 0x${boundary.toString(16)} must allow leaf function`);
  }

  // allowMidFunction:true overrides mid-function hazards, but does NOT override VMP_LR_DISPATCH_HAZARD!
  const midOverride = await checkLiveVmpHazard(
    's1',
    { addr: '0x761ab53e6c', kind: 'trace_session', allowMidFunction: true },
    fallthroughRead,
  );
  assert.equal(midOverride.ok, true);
  assert.equal(midOverride.bypassed, true);

  const lrDispatch = u32Words([0xd503201f, 0xf94003c9, 0xd61f0120, 0xd503201f]); // ldr x9, [x30]; br x9
  const lrStillBlocked = await checkLiveVmpHazard(
    's1',
    { addr: '0x761ab53d38', kind: 'trace_session', allowMidFunction: true },
    async () => ({ ok: true, b64: lrDispatch.toString('base64') }),
  );
  assert.equal(lrStillBlocked.ok, false);
  assert.equal(lrStillBlocked.code, 'VMP_LR_DISPATCH_HAZARD');
});

test('Wave7C P0: stalled armed trace surfaces force-disarm hint, disarm(force=true) soft-unhooks abandoned worker, and C sources enforce wedge-recovery invariants', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave7c-disarm-'));
  try {
    const calls: Array<{ op: string; args: Record<string, unknown> }> = [];
    const cmd = async (op: string, args: Record<string, unknown>) => {
      calls.push({ op, args });
      if (op === 'native_hook' && args.action === 'status') return { ok: true, hooks: [] };
      if (op === 'native_hook' && args.action === 'hook') return { ok: true, hookId: 2, addr: args.addr };
      if (op === 'native_hook' && args.action === 'unhook') return { ok: true, unhooked: true };
      if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') {
        return { ok: true, armed: true, state: 'armed', traceId: 2, targetAddr: args.addr, mode: 'full', budget: 5000000, recordTimeMs: 8000, capacity: 262144 };
      }
      if (op === 'qbdi_trace' && args.trigger === 'poll_next_hit') {
        return { ok: true, ready: false, state: 'running', traceId: 2, targetAddr: '0x761ab53e6c', workerTid: 24999, workerAlive: true, elapsedMs: 14500, timeBudgetMs: 8000, stalled: true };
      }
      if (op === 'qbdi_trace' && args.trigger === 'disarm_next_hit') {
        assert.equal(args.force, 'true');
        return { ok: true, disarmed: true, forced: true, abandoned: true, workerAlive: true, state: 'idle', wasRunning: true, traceId: 2, workerTid: 24999, elapsedMs: 15000, timeBudgetMs: 8000 };
      }
      return { ok: true };
    };

    const armed = await armTrace('sess-mt', { confirm: true, addr: '0x761ab53e6c', recordTimeMs: 8000, budget: 5000000 }, cmd);
    assert.equal(armed.ok, true);
    assert.equal(armed.autoHookId, 2);

    const polled: any = await collectTrace(root, 'sess-mt', { waitMs: 0 }, cmd);
    assert.equal(polled.ready, false);
    assert.equal(polled.state, 'running');
    assert.equal(polled.stalled, true);
    assert.equal(polled.workerTid, 24999);
    assert.equal(polled.elapsedMs, 14500);
    assert.match(String(polled.hint), /force=true/);

    const disarmed: any = await disarmTrace('sess-mt', cmd, { force: true });
    assert.equal(disarmed.ok, true);
    assert.equal(disarmed.disarmed, true);
    assert.equal(disarmed.forced, true);
    assert.equal(disarmed.abandoned, true);
    assert.equal(disarmed.autoHookRemoved, true);
    // Must soft-unhook (hard:'false') when worker thread is still alive so trampoline bytes are not ripped out under it!
    const unhookCall = calls.find((c) => c.op === 'native_hook' && c.args.action === 'unhook');
    assert.ok(unhookCall);
    assert.equal(unhookCall!.args.hookId, 2);
    assert.equal(unhookCall!.args.hard, 'false');

    // Verify trace_session schema exposes force & allowMidFunction
    const traceTool = MCP_MAP.get('trace_session')!;
    assert.ok((traceTool.inputSchema as any).properties.force);
    assert.ok((traceTool.inputSchema as any).properties.allowMidFunction);

    // Verify agent C sources enforce cancel fence, stale recovery, and zero-UAF buffer detachment
    const qbdiC = readFileSync(new URL('../../agent/src/trace/qbdi_trace.c', import.meta.url), 'utf8');
    const pagedC = readFileSync(new URL('../../agent/src/trace/paged_store.c', import.meta.url), 'utf8');
    assert.match(qbdiC, /g_armed_live_gen/);
    assert.match(qbdiC, /g_armed_meta_lock/);
    assert.match(qbdiC, /ADH_QTRACE_STALE_GRACE_MS/);
    assert.match(qbdiC, /adh_qbdi_disarm_next_hit_paged_ex/);
    assert.match(qbdiC, /adh_trace_paged_abandon_if_id/);
    assert.match(qbdiC, /adh_trace_paged_end_abandoned/);
    // Blocking trigger=next_hit must NEVER have an unbounded spin waiting for state == 2!
    assert.doesNotMatch(qbdiC, /while\s*\(__atomic_load_n\(&g_armed_paged\.state,\s*__ATOMIC_ACQUIRE\)\s*==\s*2\)\s*\{/);
    assert.match(pagedC, /void adh_trace_paged_abandon_if_id/);
    assert.match(pagedC, /void adh_trace_paged_end_abandoned/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
