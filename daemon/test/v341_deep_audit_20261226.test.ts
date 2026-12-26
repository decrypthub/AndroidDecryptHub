import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import { Devices } from '../src/devices.ts';
import { AdbDeviceTransport, type AdbConnection } from '../src/transport/adb_device.ts';
import { DEVICE_PROTOCOL, DeviceRpcClient, deviceFrame, type RuntimeAgentTarget } from '../src/device_protocol.ts';
import { deviceAction, setDevicesForTests } from '../src/device_host.ts';
import { refreshRuntimeSessions, forgetRuntimeController } from '../src/runtime_gateway.ts';
import { sendCmd } from '../src/runtime_commands.ts';
import { sessions } from '../src/session_store.ts';
import { executeManaged, getOperations, manageOperations, targetResource } from '../src/operation_host.ts';
import { Operations, type Principal } from '../src/operations.ts';
import { trackedEffect } from '../src/execution_context.ts';
import { withDeviceScope } from '../src/agent_scope.ts';
import { errorHint } from '../src/error_codes.ts';
import { buildQuickTriage } from '../src/quick_triage.ts';
import { handleMcp, MCP_TOOLS } from '../src/mcp.ts';
import { normalizeRootWatch, projectRootSample } from '../src/root_watch_model.ts';

function invokeMcp(body: Record<string, unknown>, principal?: Principal): Promise<any> {
  return new Promise((resolve) => {
    let raw = '';
    const res: any = {
      writeHead() {},
      end(chunk?: string) {
        if (chunk) raw += chunk;
        resolve(raw ? JSON.parse(raw) : null);
      },
    };
    void handleMcp(JSON.stringify(body), res, principal ? { principal } : undefined);
  });
}

test('recordDeviceReconciliation and devices(action="reconcile") accept child deviceOperationId without crashing', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-reconcile-child-'));
  const deviceId = '00000000-0000-4000-8000-000000000081';
  const bootId = '00000000-0000-4000-8000-000000000082';
  const daemonInstanceId = '00000000-0000-4000-8000-000000000083';
  const engine = new Operations(dir);
  const ai: Principal = { role: 'ai', id: 'ai-rec', source: 'test' };
  try {
    const snap = engine.snapshot(`device:${deviceId}`);
    const op = await engine.execute(
      { name: 'native_hook', mode: 'write', deviceId },
      { deviceId },
      ai,
      { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch },
      async () =>
        withDeviceScope({ deviceId }, async () =>
          trackedEffect(async () => ({ ok: true }), undefined, {
            kind: 'device',
            action: 'agent.request.write',
            deviceId,
            deviceOperationId: 'child-op-d1',
            deviceTarget: { deviceId, bootId, daemonInstanceId },
          }),
        ),
    );
    assert.equal(engine.inferDeviceIdForOperations(['child-op-d1']), deviceId);
    const rec = engine.recordDeviceReconciliation('child-op-d1', deviceId, {
      operations: [{ operationId: 'child-op-d1', found: true, state: 'succeeded' }],
    });
    assert.equal(rec.id, op.id);
    assert.equal(rec.reconciliations.length, 1);
    assert.equal(rec.reconciliations[0].evidence.operations[0].operationId, 'child-op-d1');
  } finally {
    engine.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('errorHint distinguishes stale runtime handle, device unresolved side effects, auth, and deviceId errors', () => {
  const staleHandle = errorHint('STALE_CONTROL', 'Host control changed; the old runtime handle cannot be silently reused') ?? '';
  assert.match(staleHandle, /capture_controls\(action="recover"/);
  assert.match(staleHandle, /adh control recover/);

  const staleSnap = errorHint('STALE_CONTROL', 'state changed before dispatch') ?? '';
  assert.match(staleSnap, /operations\(action="snapshot"/);

  const devUnresolved = errorHint('UNKNOWN_EXECUTION', 'device has unresolved side effects [1 unresolved: op-1(agent.request.write)]') ?? '';
  assert.match(devUnresolved, /devices\(action="info"/);
  assert.match(devUnresolved, /operations\.resolve/);

  assert.match(errorHint('AUTH_FAILED') ?? '', /ADH_OPERATOR_TOKEN/);
  assert.match(errorHint('DEVICE_REQUIRED') ?? '', /deviceId/);
});

test('quick_triage counts only online connections, recommends live connection, and refreshes package routes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-triage-live-'));
  const target: RuntimeAgentTarget = {
    deviceId: '00000000-0000-4000-8000-000000000091',
    bootId: '00000000-0000-4000-8000-000000000092',
    agentInstanceId: 'c'.repeat(32),
    package: 'com.adh.triagefixture',
    process: 'com.adh.triagefixture',
    pid: 777,
    uid: 10099,
    starttimeTicks: '555',
  };
  let routePolls = 0;
  let stream: Duplex;
  stream = new Duplex({
    read() {},
    write(buffer, _enc, done) {
      const f = JSON.parse(buffer.subarray(4).toString());
      done();
      if (f.method === 'agent.routes') {
        routePolls++;
        queueMicrotask(() =>
          stream.push(
            deviceFrame({
              protocol: DEVICE_PROTOCOL,
              id: f.id,
              ok: true,
              result: {
                routes: [{ target, readOps: ['ping'], controller: { protocol: 'adh.controller/1', controlledOps: [] } }],
              },
            }),
          ),
        );
      } else {
        throw Error('unexpected RPC ' + f.method);
      }
    },
  });
  const deadStream = new Duplex({ read() {}, write(_b, _e, d) { d(); } });
  deadStream.destroy();
  const deadRpc = new DeviceRpcClient(deadStream);
  const liveRpc = new DeviceRpcClient(stream);
  const peer = {
    protocol: DEVICE_PROTOCOL,
    deviceId: target.deviceId,
    bootId: target.bootId,
    daemonInstanceId: '00000000-0000-4000-8000-000000000093',
    identityFingerprint: 'e'.repeat(64),
    info: { abi: 'arm64-v8a', android: '15', sdk: 35 },
    capabilities: { methods: { 'agent.routes': 'read', 'device.state': 'read' } },
  };
  const deadConn: AdbConnection = { id: 'conn-dead', transport: 'adb', serial: 'fixture-dead', port: 0, peer, rpc: deadRpc, close: async () => ({ removed: true, confirmed: true }) };
  const liveConn: AdbConnection = { id: 'conn-live', transport: 'adb', serial: 'fixture-live', port: 0, peer, rpc: liveRpc, close: async () => ({ removed: true, confirmed: true }) };
  let nextConn = 0;
  const adapter = new AdbDeviceTransport(async () => { throw Error('no ADB'); });
  adapter.connect = async () => (nextConn++ === 0 ? deadConn : liveConn);
  const devices = new Devices(join(dir, 'devices.json'), adapter);
  await devices.connect('fixture-dead');
  await devices.connect('fixture-live');
  setDevicesForTests(devices);
  try {
    // Before refresh: online device count is 1 (not 2!), and recommended process_list uses conn-live.
    const before = buildQuickTriage({ package: target.package }, MCP_TOOLS.length);
    assert.equal(before.devices.connectedCount, 1);
    assert.equal(before.devices.totalConnections, 2);
    const procStep = before.recommendedNextSteps.find((s) => s.tool === 'process_list');
    assert.equal(procStep?.arguments.connectionId, 'conn-live');

    // Calling MCP quick_triage(package=...) refreshes agent.routes read-only and discovers the live session.
    const res = await invokeMcp({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'quick_triage', arguments: { package: target.package } },
    });
    const payload = JSON.parse(res.result.content[0].text);
    assert.equal(routePolls, 1);
    assert.equal(payload.sessions.online, 1);
    assert.equal(payload.sessions.selected?.package, target.package);
  } finally {
    for (const [sid, s] of [...sessions.entries()]) {
      if (s.package === target.package) {
        forgetRuntimeController(sid);
        sessions.delete(sid);
      }
    }
    await devices.closeAll();
    devices.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('operations(action="release") reports stale online controllers, java_hook batch aborts on fatal control/device error, and memory_read chunks >64KiB reads', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-wave2-runtime-'));
  let revision = 0, epoch = 0, writeCalls = 0, bulkReadCalls = 0;
  let failWriteCode: string | null = null;
  const target: RuntimeAgentTarget = {
    deviceId: '00000000-0000-4000-8000-0000000000a1',
    bootId: '00000000-0000-4000-8000-0000000000a2',
    agentInstanceId: 'd'.repeat(32),
    package: 'com.adh.wave2fixture',
    process: 'com.adh.wave2fixture',
    pid: 888,
    uid: 10088,
    starttimeTicks: '666',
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
    'agent.bulk.read': 'read',
    'operations.reconcile': 'read',
  };
  let dataStream: Duplex;
  const makeStream = (isData: boolean) => {
    const s = new Duplex({
      read() {},
      write(buffer, _enc, done) {
        const f = JSON.parse(buffer.subarray(4).toString());
        done();
        const response = (value: any) => ({ target, response: { t: 'cmdResult', id: 'fixture', ok: true, ...value } });
        const emit = (result: any) => queueMicrotask(() => s.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: true, result })));
        const emitErr = (code: string, message: string, uncertain = false) =>
          queueMicrotask(() => s.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: false, error: { code, message, uncertain } })));
        if (f.method === 'agent.routes') {
          emit({
            routes: [{
              target,
              readOps: ['ping', 'read'],
              controller: { protocol: 'adh.controller/1', maxLeaseMs: 120000, controlledOps: ['java_hook'] },
              bulk: { protocol: 'adh.bulk/1', sources: ['memory'] },
            }],
          });
        } else if (f.method === 'device.state') {
          emit({ stateRevision: revision });
        } else if (f.method === 'agent.controller.status') {
          emit(response({ controller: { state: epoch ? 'held' : 'idle', epoch: String(epoch), controllerVersion: String(epoch + 1), resourceVersion: '1' } }));
        } else if (f.method === 'agent.controller.claim') {
          epoch++;
          emit({ state: 'succeeded', stateRevision: ++revision, result: response({ controller: { handle: 'a'.repeat(64), epoch: String(epoch), controllerVersion: String(epoch + 1), renewalVersion: '0', expiresInMs: 120000 } }) });
        } else if (f.method === 'agent.request.write') {
          writeCalls++;
          if (failWriteCode) {
            emitErr(failWriteCode, `simulated ${failWriteCode} failure`, failWriteCode === 'UNKNOWN_EXECUTION');
            return;
          }
          emit({ state: 'succeeded', stateRevision: ++revision, result: response({ operation: { state: 'succeeded', response: { ok: true, hookId: writeCalls } } }) });
        } else if (f.method === 'agent.bulk.read' && isData) {
          bulkReadCalls++;
          const size = Number(f.params.size);
          assert.ok(size <= 65536, `chunk size must stay <=65536, got ${size}`);
          const addrNum = BigInt(f.params.addr);
          if (addrNum >= 0x70020000n) {
            emitErr('MEMORY_UNREADABLE', `MEMORY_UNREADABLE: addr=${f.params.addr} size=${size}`);
            return;
          }
          const buf = Buffer.alloc(size, bulkReadCalls);
          emit(response({ source: 'memory', addr: addrNum.toString(16), read: size, size, requested: size, complete: true, b64: buf.toString('base64') }));
        } else if (f.method === 'operations.reconcile') {
          const ops = (f.params.operationIds as string[]).map((id) => ({ operationId: id, found: true, state: 'succeeded' }));
          emit({ operations: ops, notFoundDoesNotProveUnsent: true, replayed: false });
        } else {
          throw Error('unexpected RPC ' + f.method);
        }
      },
    });
    return s;
  };
  const ctrlStream = makeStream(false);
  dataStream = makeStream(true);
  const peer = {
    protocol: DEVICE_PROTOCOL,
    deviceId: target.deviceId,
    bootId: target.bootId,
    daemonInstanceId: '00000000-0000-4000-8000-0000000000a3',
    identityFingerprint: 'f'.repeat(64),
    info: {},
    capabilities: { methods },
  };
  const ctrlRpc = new DeviceRpcClient(ctrlStream);
  const dataRpc = new DeviceRpcClient(dataStream);
  const ctrlConn: AdbConnection = { id: 'w2-ctrl', transport: 'adb', serial: 'w2-phone', port: 0, peer, rpc: ctrlRpc, close: async () => { ctrlRpc.close(); return { removed: true, confirmed: true }; } };
  const dataConn: AdbConnection = { id: 'w2-data', transport: 'adb', serial: 'w2-phone', port: 0, peer, rpc: dataRpc, close: async () => { dataRpc.close(); return { removed: true, confirmed: true }; } };
  let connectCount = 0;
  const adapter = new AdbDeviceTransport(async () => { throw Error('no ADB'); });
  adapter.connect = async () => (connectCount++ === 0 ? ctrlConn : dataConn);
  const devices = new Devices(join(dir, 'devices.json'), adapter);
  await devices.connect('w2-phone');
  setDevicesForTests(devices);
  let sid = '';
  try {
    sid = (await refreshRuntimeSessions(target.package, ctrlConn))[0].sessionId;
    const ai: Principal = { role: 'ai', id: 'ai-w2', source: 'test' };
    const opPrincipal: Principal = { role: 'operator', id: 'op-w2', source: 'test' };

    // 1. Multi-chunk memory_read >64 KiB (100 KiB across two 64KiB/36KiB bulk reads)
    const big = await sendCmd(sid, 'read', { addr: '0x70000000', size: 100000 }, 15000);
    assert.equal(big.ok, true);
    assert.equal(big.size, 100000);
    assert.equal(big.complete, true);
    assert.equal(big.chunks, 2);
    assert.equal(Buffer.from(big.b64, 'base64').length, 100000);
    assert.equal(bulkReadCalls, 2);

    // 1b. Multi-chunk memory_read stops cleanly with short prefix when 3rd chunk hits unmapped guard page
    const partial = await sendCmd(sid, 'read', { addr: '0x70010000', size: 131072 }, 15000);
    assert.equal(partial.ok, true);
    assert.equal(partial.size, 65536);
    assert.equal(partial.short, true);
    assert.equal(partial.complete, false);

    // 2. Acquire controller as AI, then operator takeover + release host -> release reports staleControllers!
    const snap1 = getOperations().snapshot(targetResource(sid));
    const firstHook = await executeManaged(
      { name: 'java_hook', mode: 'write', session: sid },
      { session: sid, _operation: { expectedRevision: snap1.revision, controlEpoch: snap1.epoch, hostEpoch: snap1.hostEpoch } },
      ai,
      () => sendCmd(sid, 'java_hook', { action: 'hook', className: 'com.example.A', method: 'foo' }, 15000),
    );
    assert.equal(firstHook.ok, true);

    // Verify devices(action="reconcile") works when passed the recorded child deviceOperationId directly!
    const recordedOp = getOperations().getOperation(firstHook._operation.id);
    const childId = recordedOp.effects.find((e: any) => typeof e.deviceOperationId === 'string')?.deviceOperationId;
    assert.ok(childId, 'expected recorded child deviceOperationId');
    const reconciled: any = await deviceAction({ action: 'reconcile', operationIds: [childId] });
    assert.equal(reconciled.ok, true);
    assert.equal(reconciled.reconciled.length, 1);
    assert.equal(reconciled.reconciled[0].operationId, firstHook._operation.id);

    const hostSnapTake: any = await manageOperations({ action: 'snapshot', resource: 'host' }, opPrincipal);
    await manageOperations({
      action: 'takeover',
      resource: 'host',
      _operation: { expectedRevision: hostSnapTake.revision, controlEpoch: hostSnapTake.epoch, hostEpoch: hostSnapTake.hostEpoch },
    }, opPrincipal);
    const hostSnapRel: any = await manageOperations({ action: 'snapshot', resource: 'host' }, opPrincipal);
    const rel: any = await manageOperations({
      action: 'release',
      resource: 'host',
      _operation: { expectedRevision: hostSnapRel.revision, controlEpoch: hostSnapRel.epoch, hostEpoch: hostSnapRel.hostEpoch },
    }, opPrincipal);
    assert.equal(rel.ok, true);
    assert.equal(rel.staleControllers?.length, 1);
    assert.equal(rel.staleControllers[0].session, sid);
    assert.match(rel.hint, /capture_controls\(action="recover"/);

    // 3. java_hook(action="batch") short-circuits immediately on STALE_CONTROL instead of hammering 5 targets!
    const beforeBatchWrites = writeCalls;
    const snapBatch = getOperations().snapshot(targetResource(sid));
    const batchRes = await invokeMcp({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'java_hook',
        arguments: {
          session: sid,
          action: 'batch',
          targets: [
            { className: 'com.example.One', method: 'a' },
            { className: 'com.example.Two', method: 'b' },
            { className: 'com.example.Three', method: 'c' },
            { className: 'com.example.Four', method: 'd' },
            { className: 'com.example.Five', method: 'e' },
          ],
          _operation: { expectedRevision: snapBatch.revision, controlEpoch: snapBatch.epoch, hostEpoch: snapBatch.hostEpoch },
        },
      },
    }, ai);
    const batchPayload = JSON.parse(batchRes.result.content[0].text);
    assert.equal(batchPayload.ok, false);
    assert.equal(batchPayload.code, 'STALE_CONTROL');
    assert.equal(batchPayload.abortedRemaining, 4);
    assert.equal(batchPayload.results.length, 1);
    assert.equal(writeCalls, beforeBatchWrites);
    assert.match(batchPayload.hint ?? '', /capture_controls\(action="recover"/);
  } finally {
    if (sid) { forgetRuntimeController(sid); sessions.delete(sid); }
    await devices.closeAll();
    devices.close();
    getOperations().close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('root_watch regFilter and raised mem bounds (6 windows, <=1024B, total <=4096B)', () => {
  const spec = normalizeRootWatch({
    perCpu: true,
    excludeMainThread: true,
    stopOnHit: true,
    mode: 'x',
    addr: '0x70001000',
    regFilter: { reg: 'X21', values: ['0x7a001000', '0x7A002000'] },
    mem: ['x0:1024', 'x1:512', 'x2:512', 'x3:512', 'x4:512', 'x5:512'],
  });
  assert.equal(spec.regFilter, 'filter=x21=0x7a001000,0x7a002000');
  assert.equal(spec.mem.length, 6);

  for (const bad of [
    { regFilter: { reg: 'x99', values: ['0x1'] } },
    { regFilter: { reg: 'x0', values: [] } },
    { regFilter: { reg: 'x0', values: ['not-hex'] } },
    { regFilter: { reg: 'x0', values: Array.from({ length: 17 }, (_, i) => `0x${i + 1}`) } },
    { mem: ['x0:1025'] },
    { mem: ['x0:1024', 'x1:1024', 'x2:1024', 'x3:1024', 'x4:1'] },
    { mem: ['x0:16', 'x1:16', 'x2:16', 'x3:16', 'x4:16', 'x5:16', 'x6:16'] },
  ]) {
    assert.throws(() => normalizeRootWatch({ tid: 42, mode: 'x', addr: '0x70001000', ...bad }), `expected failure for ${JSON.stringify(bad)}`);
  }

  // projectRootSample supports up to 1024B stack-covered memory windows
  const stackBuf = Buffer.alloc(1024, 0x5a);
  const projected = projectRootSample(
    {
      seq: 1,
      regs: ['0x1000'],
      stack: { addr: '0x1000', got: 1024, requested: 1024, hex: stackBuf.toString('hex') },
      mem: [{ spec: 'x0:512', addr: '0x1000', hex: '00'.repeat(512) }],
    },
    {},
  );
  assert.equal(projected.mem[0].snapshotConsistent, true);
  assert.equal(projected.mem[0].source, 'kernel-stack-sample');
  assert.equal(projected.mem[0].hex.length, 1024);
});

test('root_watch backend="ebpf_uprobe" and newThreadsOnly validate 16 uprobes, retprobe, maxEvents<=8192, and preserve in-kernel snapshot consistency', () => {
  const extraBps = Array.from({ length: 15 }, (_, i) => ({
    addr: `0x${(0x70002000 + i * 4).toString(16)}`,
    mode: i % 2 === 0 ? 'x' : 'ret',
  }));
  const spec = normalizeRootWatch({
    backend: 'ebpf_uprobe',
    addr: '0x70001000',
    mode: 'x',
    newThreadsOnly: true,
    excludeMainThread: true,
    maxEvents: 8192,
    regFilter: { reg: 'x21', values: ['0x7a001000'] },
    breakpoints: extraBps,
    mem: ['@x0:256', 'x1+0x10:512'],
  });
  assert.equal(spec.backend, 'ebpf_uprobe');
  assert.equal(spec.tid, 0);
  assert.equal(spec.width, 4);
  assert.equal(spec.stackBytes, 0);
  assert.equal(spec.newThreadsOnly, true);
  assert.equal(spec.breakpoints.length, 15);
  assert.equal(spec.breakpoints[1], 'bp=0x70002004:4:ret');

  // Perf perCpu also supports newThreadsOnly
  const perfNew = normalizeRootWatch({
    perCpu: true,
    newThreadsOnly: true,
    mode: 'x',
    addr: '0x70001000',
  });
  assert.equal(perfNew.newThreadsOnly, true);

  for (const bad of [
    { backend: 'unknown', addr: '0x70001000', mode: 'x' },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'w' },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', width: 8 },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', allThreads: true },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', perCpu: true },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', stopOnHit: true },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', dynamicWatch: { reg: 'x0' } },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', tid: 42, newThreadsOnly: true },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', breakpoints: [...extraBps, { addr: '0x70003000', mode: 'x' }] },
    { backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', breakpoints: [{ addr: '0x70002000', mode: 'w' }] },
    { tid: 42, mode: 'x', addr: '0x70001000', newThreadsOnly: true },
  ]) {
    assert.throws(() => normalizeRootWatch(bad), `expected rejection for ${JSON.stringify(bad)}`);
  }

  // Heap memory captured synchronously in kernel by ebpf_uprobe must stay snapshotConsistent:true
  const projected = projectRootSample(
    {
      seq: 1,
      bp: 0,
      backend: 'ebpf_uprobe',
      regs: ['0x7f99990000'],
      stack: { addr: '0x7fe0000000', got: 0, requested: 0, hex: '' },
      mem: [{ spec: '@x0:8', addr: '0x7f99991234', source: 'ebpf-uprobe-in-kernel', snapshotConsistent: true, hex: 'efbefecacefaedfe' }],
    },
    {},
  );
  assert.equal(projected.mem[0].source, 'ebpf-uprobe-in-kernel');
  assert.equal(projected.mem[0].snapshotConsistent, true);
  assert.equal(projected.mem[0].hex, 'efbefecacefaedfe');
});
