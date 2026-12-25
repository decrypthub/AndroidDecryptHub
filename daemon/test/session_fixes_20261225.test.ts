import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import { Devices } from '../src/devices.ts';
import { AdbDeviceTransport, type AdbConnection } from '../src/transport/adb_device.ts';
import { DEVICE_PROTOCOL, DeviceRpcClient, deviceFrame, type RuntimeAgentTarget } from '../src/device_protocol.ts';
import { setDevicesForTests } from '../src/device_host.ts';
import { refreshRuntimeSessions, forgetRuntimeController, recoverRuntimeController, runtimeControllerView } from '../src/runtime_gateway.ts';
import { sendCmd } from '../src/runtime_commands.ts';
import { sessions } from '../src/session_store.ts';
import { executeManaged, getOperations, manageOperations, targetResource } from '../src/operation_host.ts';
import { filterLiveCaptures } from '../src/capture_store.ts';
import { nativeObservationPayload, ensureNativeObservationSupport } from '../src/native_hook_args.ts';

test('operator operations.resolve clears unknown runtime controller quarantine so recoverRuntimeController succeeds', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-unknown-resolve-'));
  let revision = 0, epoch = 0, failWriteUncertain = true, recoverCalls = 0;
  const target: RuntimeAgentTarget = {
    deviceId: '00000000-0000-4000-8000-000000000021',
    bootId: '00000000-0000-4000-8000-000000000022',
    agentInstanceId: 'f'.repeat(32),
    package: 'com.adh.resolvefixture',
    process: 'com.adh.resolvefixture',
    pid: 303,
    uid: 10002,
    starttimeTicks: '900',
  };
  const methods = {
    'agent.routes': 'read',
    'device.state': 'read',
    'agent.request.read': 'read',
    'agent.controller.status': 'read',
    'agent.controller.claim': 'write',
    'agent.controller.renew': 'write',
    'agent.controller.recover': 'write',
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
      const emitErr = (code: string, message: string, uncertain = false) =>
        queueMicrotask(() => stream.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: false, error: { code, message, uncertain } })));
      if (f.method === 'agent.routes') emit({ routes: [{ target, readOps: ['ping'], controller: { protocol: 'adh.controller/1', maxLeaseMs: 120000, controlledOps: ['native_hook'] } }] });
      else if (f.method === 'device.state') emit({ stateRevision: revision });
      else if (f.method === 'agent.controller.status') emit(response({ controller: { state: epoch ? 'held' : 'idle', epoch: String(epoch), controllerVersion: String(epoch + 1), resourceVersion: '4' } }));
      else if (f.method === 'agent.controller.claim') {
        epoch++;
        emit({ state: 'succeeded', stateRevision: ++revision, result: response({ controller: { handle: 'a'.repeat(64), epoch: String(epoch), controllerVersion: String(epoch + 1), renewalVersion: '0', expiresInMs: 120000 } }) });
      } else if (f.method === 'agent.controller.recover') {
        recoverCalls++;
        epoch++;
        emit({ state: 'succeeded', stateRevision: ++revision, result: response({ controller: { handle: 'b'.repeat(64), epoch: String(epoch), controllerVersion: String(epoch + 1), renewalVersion: '0', expiresInMs: 120000 } }) });
      } else if (f.method === 'agent.request.write') {
        if (failWriteUncertain) {
          failWriteUncertain = false;
          emitErr('AGENT_TIMEOUT', 'simulated uncertain write timeout', true);
        } else {
          emit({ state: 'succeeded', stateRevision: ++revision, result: response({ operation: { state: 'succeeded', response: { ok: true, hookId: 9 } } }) });
        }
      } else {
        throw Error('unexpected fixture RPC ' + f.method);
      }
    },
  });
  const rpc = new DeviceRpcClient(stream);
  const base: AdbConnection = {
    id: 'resolve-control',
    transport: 'adb',
    serial: 'fixture-resolve-phone',
    port: 0,
    peer: {
      protocol: DEVICE_PROTOCOL,
      ...target,
      daemonInstanceId: '00000000-0000-4000-8000-000000000023',
      identityFingerprint: 'd'.repeat(64),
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
    const opPrincipal = { role: 'operator' as const, id: 'op-1', source: 'test' };
    const aiPrincipal = { role: 'ai' as const, id: 'ai-1', source: 'test' };
    const runWrite = async (name: string, fn: () => Promise<any>) => {
      const s = getOperations().snapshot(targetResource(sid));
      return executeManaged(
        { name, mode: 'write', session: sid },
        { session: sid, _operation: { expectedRevision: s.revision, controlEpoch: s.epoch, hostEpoch: s.hostEpoch } },
        aiPrincipal,
        fn,
      );
    };
    // Trigger an uncertain write -> sets controller.unknown = true
    const uncertain = await runWrite('native_hook', () => sendCmd(sid, 'native_hook', { action: 'hook' }, 15000));
    assert.equal(uncertain.ok, false);
    assert.equal(runtimeControllerView(sid).unknown, true);

    // Resolve via operator operations(action="resolve", acknowledge=true)
    const snapBefore: any = await manageOperations({ action: 'snapshot', session: sid }, opPrincipal);
    const resolved: any = await manageOperations({
      action: 'resolve',
      session: sid,
      acknowledge: true,
      _operation: { expectedRevision: snapBefore.revision, controlEpoch: snapBefore.epoch, hostEpoch: snapBefore.hostEpoch },
    }, opPrincipal);
    assert.equal(resolved.ok, true);
    assert.equal(resolved.clearedControllers, 1);
    assert.equal(runtimeControllerView(sid).unknown, false);

    // Recover & continue writing without restarting the target
    const rec = await runWrite('capture_controls', () => recoverRuntimeController(sid, 'retain'));
    assert.equal(rec.ok, true);
    assert.equal(recoverCalls, 1);
    const nextWrite = await runWrite('native_hook', () => sendCmd(sid, 'native_hook', { action: 'hook' }, 15000));
    assert.equal(nextWrite.ok, true);

    // Offline session control snapshot & cross-ID error hints
    sessions.get(sid)!.online = false;
    const offlineSnap: any = await manageOperations({ action: 'snapshot', session: sid }, opPrincipal);
    assert.equal(offlineSnap.ok, true);
    assert.equal(offlineSnap.resource, `target:${sid}:303:10002:900`);

    const opId = nextWrite._operation.id;
    const taskId = nextWrite._operation.taskId;
    assert.throws(() => getOperations().getOperation(taskId), /is a taskId/);
    assert.throws(() => getOperations().getTask(opId), /is an operationId/);
  } finally {
    if (sid) { forgetRuntimeController(sid); sessions.delete(sid); }
    await devices.closeAll();
    devices.close();
    getOperations().close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('filterLiveCaptures disambiguates Java vs Native hookId via kind and func', () => {
  const rows = [
    { id: 1, category: 'system', func: 'JAVA_HOOK', sessionId: 's1', package: 'com.demo', hookId: 1 },
    { id: 2, category: 'system', func: 'NATIVE_HOOK', sessionId: 's1', package: 'com.demo', hookId: 1 },
    { id: 3, category: 'system', func: 'NATIVE_HOOK_MEM', sessionId: 's1', package: 'com.demo', hookId: 1 },
    { id: 4, category: 'system', func: 'JNI_ENV', sessionId: 's1', package: 'com.demo', hookId: 1 },
  ];
  assert.deepEqual(filterLiveCaptures(rows, { hookId: 1, kind: 'java' }).map((r) => r.id), [1]);
  assert.deepEqual(filterLiveCaptures(rows, { hookId: 1, kind: 'native' }).map((r) => r.id), [2, 3]);
  assert.deepEqual(filterLiveCaptures(rows, { hookId: 1, kind: 'jni' }).map((r) => r.id), [4]);
  assert.deepEqual(filterLiveCaptures(rows, { hookId: 1, func: 'NATIVE_HOOK' }).map((r) => r.id), [2]);
});

test('nativeObservationPayload validates returnAddressRange and callerModule while keeping defaults unchanged', async () => {
  assert.deepEqual(nativeObservationPayload({}), { maxEvents: 0, sampleEvery: 1, tid: 0, returnAddress: '' });
  assert.deepEqual(
    nativeObservationPayload({ returnAddressRange: '0x7000001000-0x7000002000' }),
    { maxEvents: 0, sampleEvery: 1, tid: 0, returnAddress: '', returnAddressRange: '0x7000001000-0x7000002000' },
  );
  assert.deepEqual(
    nativeObservationPayload({ callerModule: 'libsgmainso.so' }),
    { maxEvents: 0, sampleEvery: 1, tid: 0, returnAddress: '', callerModule: 'libsgmainso.so' },
  );
  assert.throws(() => nativeObservationPayload({ returnAddressRange: '0x2000-0x1000' }), /lo < hi/);
  assert.throws(
    () => nativeObservationPayload({ returnAddressRange: '0x1000-0x2000', callerModule: 'libfoo.so' }),
    /not both/,
  );
  let probed = 0;
  const payload = await ensureNativeObservationSupport('s1', { callerModule: 'libsgmainso.so' }, async () => {
    probed++;
    return { ok: true, status: { observationControlsVersion: 1 } };
  });
  assert.equal(probed, 1);
  assert.equal(payload.callerModule, 'libsgmainso.so');
});

test('agent native source contains 64-slot budget, raw clock/pid syscalls, imported vtable fallback, and hw_watch hint', () => {
  const read = (rel: string) => readFileSync(new URL(`../../${rel}`, import.meta.url), 'utf8');
  assert.match(read('agent/src/hook/native_hooks.h'), /#define ADH_NATIVE_MAX_HOOKS 64/);
  assert.match(read('agent/src/hook/site_hooks.c'), /#define ADH_SITE_MAX_SLOTS 64/);
  assert.match(read('agent/src/hook/slot_hooks.c'), /#define ADH_SLOT_MAX_SLOTS_CTX 64/);
  assert.match(read('agent/src/hook/native_hooks_stubs.cpp'), /ADH_NATIVE_STUB\(63, 504\)/);
  assert.match(read('agent/src/bootstrap/util.c'), /syscall\(__NR_clock_gettime/);
  assert.match(read('agent/src/bootstrap/util.c'), /syscall\(__NR_getpid\)/);
  assert.match(read('agent/src/bootstrap/runtime_control.cpp'), /adh_raw_clock_gettime/);
  assert.match(read('agent/src/bootstrap/runtime_local.c'), /adh_raw_getpid/);
  assert.match(read('agent/src/hook/native_hooks.cpp'), /totalSymbolSlots/);
  assert.match(read('agent/src/hook/native_hooks.cpp'), /adh_got_slot_value\(module, symbol/);
  assert.match(read('agent/src/hook/got.c'), /got_glob_match/);
  assert.match(read('agent/src/hook/got.c'), /\\"moduleBase\\":\\"0x%llx\\"/);
  assert.match(read('agent/src/hook/hw_watch.cpp'), /root_watch\(action='prepare'\/'start'\)/);
});
