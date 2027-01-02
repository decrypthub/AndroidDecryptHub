import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validateJavaCallArgs } from '../src/java_call_args.ts';
import { classifyError, errorHint } from '../src/error_codes.ts';
import { describeTool } from '../src/operation_registry.ts';
import { MCP_MAP } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';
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
