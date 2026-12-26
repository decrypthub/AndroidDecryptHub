import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import {
  validateNativeHookUnhookArgs,
  validateNativeHookDangerGuard,
  nextJavaCallPollDelayMs,
} from '../src/native_hook_args.ts';
import { MCP_TOOLS } from '../src/mcp.ts';
import { Devices } from '../src/devices.ts';
import { AdbDeviceTransport, type AdbConnection } from '../src/transport/adb_device.ts';
import { DEVICE_PROTOCOL, DeviceRpcClient, deviceFrame, type RuntimeAgentTarget } from '../src/device_protocol.ts';
import { setDevicesForTests } from '../src/device_host.ts';
import { refreshRuntimeSessions, forgetRuntimeController, clearResolvedRuntimeController } from '../src/runtime_gateway.ts';
import { sessions } from '../src/session_store.ts';
import { executeManaged, getOperations, targetResource } from '../src/operation_host.ts';

const read = (rel: string) => readFileSync(new URL('../../' + rel, import.meta.url), 'utf8');

test('validateNativeHookUnhookArgs rejects missing, zero, negative, or non-integer hookId loudly', () => {
  for (const bad of [{}, { hookId: 0 }, { hookId: -3 }, { hookId: '' }, { hookId: null }, { hookId: true }, { hookId: 1.5 }, { hookId: 'abc' }]) {
    const res = validateNativeHookUnhookArgs(bad);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.code, 'INVALID_ARGUMENT');
      assert.match(res.error, /positive integer hookId/);
    }
  }
  const ok = validateNativeHookUnhookArgs({ hookId: 7 });
  assert.deepEqual(ok, { ok: true, hookId: 7 });
});

test('validateNativeHookDangerGuard blocks unscoped inline skipOriginal on critical timing/sync symbols', () => {
  for (const sym of ['clock_gettime', 'gettimeofday', 'nanosleep', 'clock_nanosleep', 'futex']) {
    const blocked = validateNativeHookDangerGuard({
      action: 'hook',
      mode: 'inline',
      symbol: sym,
      skipOriginal: true,
    });
    assert.equal(blocked.ok, false);
    if (!blocked.ok) {
      assert.equal(blocked.code, 'UNSCOPED_CRITICAL_SKIP');
      assert.match(blocked.error, new RegExp(sym));
    }
  }

  for (const allowed of [
    { action: 'hook', mode: 'inline', symbol: 'clock_gettime', skipOriginal: true, callerModule: 'libtarget.so' },
    { action: 'hook', mode: 'inline', symbol: 'clock_gettime', skipOriginal: true, tid: 1234 },
    { action: 'hook', mode: 'inline', symbol: 'clock_gettime', skipOriginal: true, excludeMainThread: true },
    { action: 'hook', mode: 'inline', symbol: 'clock_gettime', skipOriginal: true, filter: 'x0=1' },
    { action: 'hook', mode: 'inline', symbol: 'clock_gettime', skipOriginal: true, confirm: true },
    { action: 'hook', mode: 'got', symbol: 'clock_gettime', skipOriginal: true },
    { action: 'hook', mode: 'inline', symbol: 'clock_gettime', skipOriginal: false },
    { action: 'hook', mode: 'inline', symbol: 'openat', skipOriginal: true },
  ]) {
    assert.deepEqual(validateNativeHookDangerGuard(allowed), { ok: true });
  }
});

test('nextJavaCallPollDelayMs uses fast adaptive backoff 50 -> 100 -> 250ms', () => {
  assert.equal(nextJavaCallPollDelayMs(0), 50);
  assert.equal(nextJavaCallPollDelayMs(1), 100);
  assert.equal(nextJavaCallPollDelayMs(2), 250);
  assert.equal(nextJavaCallPollDelayMs(10), 250);
});

test('MCP native_hook handler rejects missing hookId on unhook and unscoped clock_gettime skipOriginal before agent RPC', async () => {
  const nativeHookTool = MCP_TOOLS.find((t) => t.name === 'native_hook');
  assert.ok(nativeHookTool);

  const missingUnhook: any = await nativeHookTool.handler({ action: 'unhook' });
  assert.equal(missingUnhook.ok, false);
  assert.equal(missingUnhook.code, 'INVALID_ARGUMENT');

  const unscopedClock: any = await nativeHookTool.handler({
    action: 'hook',
    mode: 'inline',
    module: 'libc.so',
    symbol: 'clock_gettime',
    skipOriginal: true,
  });
  assert.equal(unscopedClock.ok, false);
  assert.equal(unscopedClock.code, 'UNSCOPED_CRITICAL_SKIP');
});

test('MCP java_call and analyze_app schemas expose waitMs and triage options', () => {
  const javaCall = MCP_TOOLS.find((t) => t.name === 'java_call');
  assert.ok(javaCall);
  assert.ok((javaCall.inputSchema as any).properties.waitMs);

  const analyzeApp = MCP_TOOLS.find((t) => t.name === 'analyze_app');
  assert.ok(analyzeApp);
  assert.ok((analyzeApp.inputSchema as any).properties.triage);
});

test('MCP java_call(detach:true, waitMs) starts and polls server-side in one round-trip with host timestamps', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-javacall-waitms-'));
  let revision = 0, epoch = 0, pollCount = 0;
  const target: RuntimeAgentTarget = {
    deviceId: '00000000-0000-4000-8000-000000000041',
    bootId: '00000000-0000-4000-8000-000000000042',
    agentInstanceId: 'e'.repeat(32),
    package: 'com.adh.javacallfixture',
    process: 'com.adh.javacallfixture',
    pid: 404,
    uid: 10004,
    starttimeTicks: '950',
  };
  const methods = {
    'agent.routes': 'read',
    'device.state': 'read',
    'agent.request.read': 'read',
    'agent.request.controlledRead': 'read',
    'agent.controller.status': 'read',
    'agent.controller.claim': 'write',
    'agent.controller.renew': 'write',
    'agent.controller.release': 'write',
    'agent.request.write': 'write',
  };
  let stream: Duplex;
  stream = new Duplex({
    read() {},
    write(buffer, _encoding, done) {
      const f = JSON.parse(buffer.subarray(4).toString());
      done();
      const response = (value: any) => ({ target, response: { t: 'cmdResult', id: 'fixture', ok: true, ...value } });
      const emit = (result: any) => queueMicrotask(() => stream.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: true, result })));
      if (f.method === 'agent.routes') {
        emit({
          routes: [{
            target,
            readOps: ['ping'],
            controller: {
              protocol: 'adh.controller/1',
              maxLeaseMs: 120000,
              controlledOps: ['java_call', 'java_call_result'],
              controlledReadOps: ['java_call_result'],
            },
          }],
        });
      } else if (f.method === 'device.state') {
        emit({ stateRevision: revision });
      } else if (f.method === 'agent.controller.status') {
        emit(response({ controller: { state: epoch ? 'held' : 'idle', epoch: String(epoch), controllerVersion: String(epoch + 1) } }));
      } else if (f.method === 'agent.controller.claim') {
        epoch++;
        emit({ state: 'succeeded', stateRevision: ++revision, result: response({ controller: { handle: 'c'.repeat(64), epoch: String(epoch), controllerVersion: String(epoch + 1), renewalVersion: '0', expiresInMs: 120000 } }) });
      } else if (f.method === 'agent.request.write') {
        const op = f.params?.op;
        if (op === 'java_call') {
          emit({ state: 'succeeded', stateRevision: ++revision, result: response({ operation: { state: 'succeeded', response: { ok: true, detached: true, callId: 42, state: 'running' } } }) });
        } else {
          throw Error('unexpected write op ' + op);
        }
      } else if (f.method === 'agent.request.controlledRead') {
        pollCount++;
        if (pollCount === 1) {
          emit(response({ call: { callId: 42, state: 'running', elapsedMs: 5, queuedWallMs: 1000, targetEnterWallMs: 1001 } }));
        } else {
          emit(response({
            call: {
              callId: 42,
              state: 'done',
              elapsedMs: 18,
              queuedWallMs: 1000,
              targetEnterWallMs: 1001,
              targetExitWallMs: 1018,
              result: {
                className: 'com.example.Signer',
                method: 'sign',
                result: 'signed-ok',
                targetEnterWallMs: 1001,
                targetExitWallMs: 1018,
                invokeElapsedMs: 17,
              },
            },
          }));
        }
      } else {
        throw Error('unexpected fixture RPC ' + f.method);
      }
    },
  });
  const rpc = new DeviceRpcClient(stream);
  const base: AdbConnection = {
    id: 'javacall-waitms',
    transport: 'adb',
    serial: 'fixture-javacall-phone',
    port: 0,
    peer: {
      protocol: DEVICE_PROTOCOL,
      ...target,
      daemonInstanceId: '00000000-0000-4000-8000-000000000043',
      identityFingerprint: 'b'.repeat(64),
      info: {},
      capabilities: { methods },
    },
    rpc,
    close: async () => { rpc.close(); return { removed: true, confirmed: true }; },
  };
  const adapter = new AdbDeviceTransport(async () => { throw Error('no ADB'); });
  adapter.connect = async () => base;
  const devices = new Devices(join(dir, 'devices.json'), adapter);
  await devices.connect(base.serial);
  setDevicesForTests(devices);
  let sid = '';
  try {
    sid = (await refreshRuntimeSessions(target.package, base))[0].sessionId;
    const javaCall = MCP_TOOLS.find((t) => t.name === 'java_call');
    assert.ok(javaCall);
    const snap = getOperations().snapshot(targetResource(sid));
    const res: any = await executeManaged(
      { name: 'java_call', mode: 'write', session: sid },
      {
        session: sid,
        className: 'com.example.Signer',
        method: 'sign',
        detach: true,
        waitMs: 500,
        _operation: { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch },
      },
      { role: 'ai', id: 'ai-test', source: 'test' },
      () => javaCall.handler({
        session: sid,
        className: 'com.example.Signer',
        method: 'sign',
        detach: true,
        waitMs: 500,
      }),
    );
    assert.equal(res.ok, true);
    assert.equal(res.callId, 42);
    assert.equal(res.state, 'done');
    assert.equal(res.call?.result?.result, 'signed-ok');
    assert.equal(pollCount, 2);
    assert.equal(typeof res.waitedMs, 'number');
    assert.equal(typeof res.hostStartWallMs, 'number');
    assert.equal(typeof res.hostEndWallMs, 'number');
    assert.equal(typeof res.hostElapsedMs, 'number');
    assert.ok(res.hostEndWallMs >= res.hostStartWallMs);
  } finally {
    if (sid) { forgetRuntimeController(sid); sessions.delete(sid); }
    await devices.closeAll();
    devices.close();
    getOperations().close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('clearResolvedRuntimeController returns 0 safely when no controllers are quarantined', () => {
  assert.equal(clearResolvedRuntimeController('device:00000000-0000-4000-8000-000000000099'), 0);
});

test('C/C++ source contracts for post-v3.4.1 audit fixes', () => {
  const jcCpp = read('agent/src/runtime/java_call.cpp');
  assert.match(jcCpp, /targetEnterWallMs/);
  assert.match(jcCpp, /targetExitWallMs/);
  assert.match(jcCpp, /targetEnterMonoNs/);
  assert.match(jcCpp, /targetExitMonoNs/);
  assert.match(jcCpp, /invokeElapsedMs/);
  assert.match(jcCpp, /queuedWallMs/);
  assert.match(jcCpp, /adh_raw_clock_gettime/);

  const nhCpp = read('agent/src/hook/native_hooks.cpp');
  assert.match(nhCpp, /no native hook with id %d \(active ids:/);

  const gotC = read('agent/src/hook/got.c');
  assert.match(gotC, /!jmprel && !rela && !android_rela/);
  assert.match(gotC, /\\"packed\\":true/);
  assert.match(gotC, /packed_unsupported/);

  const qbdiC = read('agent/src/trace/qbdi_trace.c');
  assert.match(qbdiC, /QBDI thread VM initialization failed/);
  assert.match(qbdiC, /\\"clipped\\":true,\\"error\\":\\"%s\\"/);

  const nhRec = read('agent/src/hook/native_hooks_record.cpp');
  assert.match(nhRec, /QBDI trace summary JSON did not fit buffer/);

  const rgTs = read('daemon/src/runtime_gateway.ts');
  assert.match(rgTs, /resLower===`device:\$\{devLower\}`/);
});
