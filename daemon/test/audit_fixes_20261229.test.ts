import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describeTool, describeHttp } from '../src/operation_registry.ts';
import { errorHint } from '../src/error_codes.ts';
import { buildUnknownExecutionPlan, unknownExecutionHint } from '../src/recovery_guide.ts';
import { MCP_MAP } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';
import { analyzePackage } from '../src/app_analyze.ts';
import { responseForOperation } from '../src/operation_host.ts';
import { buildQuickTriage } from '../src/quick_triage.ts';

const DEV_A = 'ef50616d-4012-4091-b03e-22854020a793';
const DEV_B = '00000000-0000-4000-8000-000000000002';

test('operation_registry classifies native_backtrace and syscall_digest as read-only and allows deviceId on quick_triage & analyze_app', () => {
  // ADH-3: read-only tools must not require write _operation CAS
  const bt = describeTool('native_backtrace', { session: 's1', hookId: 2 });
  assert.equal(bt.mode, 'read');
  const sd = describeTool('syscall_digest', { session: 's1', hookIds: [1] });
  assert.equal(sd.mode, 'read');

  // ADH-2: quick_triage accepts deviceId / connectionId without throwing UNSUPPORTED_DEVICE_ROUTING
  const qt = describeTool('quick_triage', { package: 'com.google.android.gms', deviceId: DEV_A });
  assert.equal(qt.mode, 'read');
  assert.throws(
    () => describeTool('quick_triage', { package: 'com.demo.app', transport: 'lan' }),
    (e: any) => e?.code === 'UNSUPPORTED_DEVICE_ROUTING',
  );

  // ADH-1: analyze_app accepts deviceId / connectionId and scopes write lock to device:<deviceId> when valid UUID
  const aaScoped = describeTool('analyze_app', { package: 'com.xunmeng.pinduoduo', deviceId: DEV_A, forceRestart: true });
  assert.equal(aaScoped.mode, 'write');
  assert.equal(aaScoped.deviceId, DEV_A);
  assert.equal(aaScoped.global, false);

  const aaGlobal = describeTool('analyze_app', { package: 'com.xunmeng.pinduoduo', serial: 'a22fecdd' });
  assert.equal(aaGlobal.mode, 'write');
  assert.equal(aaGlobal.deviceId, undefined);
  assert.equal(aaGlobal.global, true);

  const httpAnalyze = describeHttp('/api/analyze-app', 'POST', { package: 'com.xunmeng.pinduoduo', deviceId: DEV_A });
  assert.equal(httpAnalyze.mode, 'write');
  assert.equal(httpAnalyze.deviceId, DEV_A);

  // Non-exempt tools still reject explicit device routing without a matching runtime session
  assert.throws(
    () => describeTool('runtime_diagnostics', { deviceId: DEV_A, session: 'nonexistent' }),
    (e: any) => e?.code === 'UNSUPPORTED_DEVICE_ROUTING',
  );
  assert.throws(
    () => describeHttp('/api/agents', 'GET', { deviceId: DEV_A }),
    (e: any) => e?.code === 'UNSUPPORTED_DEVICE_ROUTING',
  );
});

test('errorHint parses exact [held: ...] resources on CONTROL_HELD instead of hardcoding --resource host', () => {
  const hint1 = errorHint('CONTROL_HELD', `operator holds this device or APP; unrelated targets remain available [held: device:${DEV_A}]`);
  assert.ok(hint1);
  assert.match(hint1, new RegExp(`adh control release --resource device:${DEV_A} --operator`));
  assert.doesNotMatch(hint1, /--resource host/);

  const hint2 = errorHint('CONTROL_HELD', `a target is operator-held [held: device:${DEV_A}, target:s1:10:100:1; action: operator release]`);
  assert.ok(hint2);
  assert.match(hint2, new RegExp(`--resource device:${DEV_A}`));
  assert.match(hint2, /--resource target:s1:10:100:1/);

  const fallback = errorHint('CONTROL_HELD', 'operator holds control');
  assert.ok(fallback);
  assert.match(fallback, /--resource host --operator/);
});

test('recovery_guide includes releasing device:<deviceId> when device operations.resolve steps are present', () => {
  const plan = buildUnknownExecutionPlan({
    operationId: 'op-123',
    resource: 'target:s1:100:1000:55',
    deviceId: DEV_A,
    deviceUnresolved: true,
  });
  const releaseDevice = plan.nextSteps.find((s) => s.id === 'device_release_operator_hold');
  assert.ok(releaseDevice, 'expected explicit device_release_operator_hold step');
  assert.equal(releaseDevice.cli, `adh control release --resource device:${DEV_A} --operator --json`);
  assert.equal(releaseDevice.requiresOperator, true);

  // When target resource IS already device:<deviceId>, do not duplicate release step
  const planDev = buildUnknownExecutionPlan({
    operationId: 'op-456',
    resource: `device:${DEV_A}`,
    deviceId: DEV_A,
    deviceUnresolved: true,
  });
  assert.equal(planDev.nextSteps.filter((s) => s.id === 'device_release_operator_hold').length, 0);

  const hint = unknownExecutionHint('device has unresolved side effects');
  assert.match(hint, /adh control release --resource device:<deviceId> --operator/);
});

test('live_captures surfaces Agent runtime event journal gaps (dataHealth.gaps > 0) prominently in ring', async () => {
  const sid = 'audit-20261229-gapped-session';
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.taobao.taobao',
    process: 'com.taobao.taobao',
    pid: 12345,
    uid: 10200,
    starttimeTicks: '999',
    online: true,
    connectedAt: Date.now(),
    dataHealth: { state: 'gap', complete: false, gaps: 42, cursor: '500', retained: 128 },
  } as any);
  try {
    const tool = MCP_MAP.get('live_captures');
    assert.ok(tool);
    const res: any = await tool.handler({ session: sid, limit: 10 });
    assert.equal(res.ring.runtimeEventGaps, 42);
    assert.equal(res.ring.runtimeComplete, false);
    assert.equal(res.ring.gappedSessions.length, 1);
    assert.equal(res.ring.gappedSessions[0].session, sid);
    assert.match(String(res.ring.lossWarning), /128-record runtime event journal overflowed \(42 gap\(s\)\)/);
  } finally {
    sessions.delete(sid);
  }
});

test('analyze_app schema exposes deviceId/connectionId/serial and fails closed when selected device is offline', async () => {
  const tool = MCP_MAP.get('analyze_app');
  assert.ok(tool);
  assert.ok(tool.inputSchema.properties.deviceId);
  assert.ok(tool.inputSchema.properties.connectionId);
  assert.ok(tool.inputSchema.properties.serial);

  // Explicit offline deviceId/serial must throw DEVICE_OFFLINE immediately (never fall back)
  await assert.rejects(
    () => analyzePackage('com.xunmeng.pinduoduo', { deviceId: DEV_B, forceRestart: true }),
    (e: any) => e?.code === 'DEVICE_OFFLINE',
  );
  await assert.rejects(
    () => analyzePackage('com.xunmeng.pinduoduo', { serial: 'NONEXISTENT_SERIAL_999', forceRestart: true }),
    (e: any) => e?.code === 'DEVICE_OFFLINE',
  );
});

test('root_watch description documents exact afterSeq/limit bounds', () => {
  const tool = MCP_MAP.get('root_watch');
  assert.ok(tool);
  assert.match(tool.description, /afterSeq \(integer 0\.\.8192/);
  assert.match(tool.description, /limit \(integer 1\.\.32/);
});

test('responseForOperation never puts rejected retry op.id as original unknown and resolves device steps + errorHint', () => {
  const sid = 'audit-20261229-retry-session';
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.xunmeng.pinduoduo',
    process: 'com.xunmeng.pinduoduo',
    pid: 2222,
    uid: 10300,
    starttimeTicks: '777',
    online: true,
    connectedAt: Date.now(),
    route: {
      kind: 'device-runtime',
      connectionId: 'conn-1',
      daemonInstanceId: 'd-1',
      target: { deviceId: DEV_A, bootId: 'b-1', package: 'com.xunmeng.pinduoduo', process: 'com.xunmeng.pinduoduo', pid: 2222, uid: 10300, starttimeTicks: '777', agentInstanceId: 'a-1' },
    },
  } as any);
  try {
    const rejectedRetry: any = {
      id: 'rejected-retry-op-id',
      taskId: 't-1',
      state: 'failed',
      resource: `target:${sid}:2222:10300:777`,
      mayHaveExecuted: false,
      cancelRequested: false,
      inFlight: 0,
      effects: [],
      error: { code: 'UNKNOWN_EXECUTION', message: 'device has unresolved side effects; inspect and resolve first' },
    };
    const resp: any = responseForOperation(rejectedRetry);
    assert.equal(resp.ok, false);
    assert.equal(resp.code, 'UNKNOWN_EXECUTION');
    assert.ok(Array.isArray(resp.nextSteps));
    // Step 1 must NOT point at the rejected retry's own op.id
    assert.notEqual(resp.nextSteps[0].arguments?.id, 'rejected-retry-op-id');
    // Device unresolved steps must be included with resolved deviceId even though op.effects was empty
    const devInfoStep = resp.nextSteps.find((s: any) => s.id === 'device_info_live_revision');
    assert.ok(devInfoStep, 'expected device_info_live_revision step');
    assert.equal(devInfoStep.arguments.deviceId, DEV_A);
    assert.ok(resp.nextSteps.find((s: any) => s.id === 'device_release_operator_hold'));

    // Non-UNKNOWN failures (e.g. STALE_CONTROL old runtime handle) also get errorHint directly from responseForOperation
    const staleResp: any = responseForOperation({
      id: 'stale-op-1',
      taskId: 't-2',
      state: 'failed',
      resource: `target:${sid}:2222:10300:777`,
      error: { code: 'STALE_CONTROL', message: 'Host control changed; the old runtime handle cannot be silently reused' },
    });
    assert.equal(staleResp.code, 'STALE_CONTROL');
    assert.match(String(staleResp.hint), /capture_controls\(action="recover"/);
  } finally {
    sessions.delete(sid);
  }
});

test('quick_triage deduplicates identical Agent version mismatch warnings across sessions', () => {
  const s1 = 'audit-20261229-ver-s1';
  const s2 = 'audit-20261229-ver-s2';
  for (const [idx, sid] of [s1, s2].entries()) {
    sessions.set(sid, {
      sessionId: sid,
      package: 'com.taobao.taobao',
      process: idx === 0 ? 'com.taobao.taobao' : 'com.taobao.taobao:channel',
      pid: 3000 + idx,
      uid: 10383,
      online: true,
      agentVer: '3.4.1',
      connectedAt: Date.now(),
    } as any);
  }
  try {
    const tri: any = buildQuickTriage({ package: 'com.taobao.taobao' }, 100);
    assert.equal(tri.sessions.versionMismatches.length, 2);
    assert.equal(tri.host.warnings.length, 1);
    assert.match(tri.host.warnings[0], /Agent 3\.4\.1 != Host/);
  } finally {
    sessions.delete(s1);
    sessions.delete(s2);
  }
});

test('errorHint provides actionable guidance for AMBIGUOUS_DEVICE, uninitialized class, and hw_watch perf_event_open EACCES', () => {
  const amb = errorHint('AMBIGUOUS_DEVICE', '操作包含多个设备，请指定设备或会话');
  assert.ok(amb);
  assert.match(amb, /devices\(action="list"\)/);

  const uninit = errorHint('CLASS_NOT_FOUND', 'target class not initialized: com.alibaba.minilibc.android.DataReportJniBridge');
  assert.ok(uninit);
  assert.match(uninit, /not been initialized yet/);

  const perf = errorHint('AGENT_REJECTED', 'perf_event_open failed: Permission denied (errno 13) - perf_event_paranoid=2/3');
  assert.ok(perf);
  assert.match(perf, /root_watch\(action="prepare"\)/);
});

test('jni_hook exposes action:"list" as read-only and native jni_hooks.c uses safe JNIEnv table-slot swap without Dobby inline hook', () => {
  const tool = MCP_MAP.get('jni_hook');
  assert.ok(tool);
  assert.ok(tool.inputSchema.properties.action.enum.includes('list'));
  assert.equal(describeTool('jni_hook', { action: 'list', session: 's1' }).mode, 'read');
  assert.equal(describeTool('jni_hook', { action: 'install', session: 's1' }).mode, 'write');

  const root = join(import.meta.dirname, '..', '..');
  const cSrc = readFileSync(join(root, 'agent/src/runtime/jni_hooks.c'), 'utf8');
  assert.match(cSrc, /ADH_JNI_SPEC_REGISTER_NATIVES 215/);
  assert.match(cSrc, /_Static_assert\(offsetof\(struct JNINativeInterface, RegisterNatives\)/);
  assert.match(cSrc, /adh_swap_pointer_in_ro_page\(/);
  assert.match(cSrc, /adh_restore_pointer_if_owned\(/);
  assert.match(cSrc, /adh_jni_ours_enter\(\)/);
  assert.doesNotMatch(cSrc, /\badh_inline_hook\s*\(/);
});
