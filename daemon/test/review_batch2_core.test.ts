import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { verifyHello, DEVICE_PROTOCOL } from '../src/device_protocol.ts';
import { describeTool, describeHttp } from '../src/operation_registry.ts';
import { withDeviceScope, independentDeviceScope, deviceRequestScope } from '../src/agent_scope.ts';
import { handleMcp } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';
import { scopedCallback, resolveSpec } from '../src/operation_host.ts';
import { Operations, type Principal } from '../src/operations.ts';
import { packageFromPath } from '../src/http/package_path.ts';
import { isNetTarget } from '../src/device_actions.ts';
import { adbExec } from '../src/adb_wire.ts';

const ai: Principal = { role: 'ai', id: 'review-batch2-ai', source: 'test' };
const DEVICE_A = '11111111-1111-1111-1111-111111111111';
const DEVICE_B = '22222222-2222-2222-2222-222222222222';
const delay = (ms: number) => new Promise(r => setTimeout(r, ms));

function session(sid: string, pkg: string, serial = 'deviceA', extra: Record<string, unknown> = {}) {
  const proc = { pid: 4242, uid: 10424, starttimeTicks: '77', name: pkg };
  return {
    sessionId: sid, package: pkg, process: pkg, pid: proc.pid, uid: proc.uid, starttimeTicks: proc.starttimeTicks,
    online: true, connectedAt: Date.now(), lastSeen: Date.now(),
    deviceBinding: {
      kind: 'usb-route' as const, package: pkg, serial, transportId: '1', leaseId: 'l', bootId: 'b',
      deviceAgentPort: 1, hostAgentPort: 2, verifiedAt: Date.now(), assurance: 'explicit-usb-route' as const, process: proc,
    },
    ...extra,
  };
}

function mcpCall(body: Record<string, unknown>, opts?: { package?: string; _pinScope?: boolean }) {
  return new Promise<any>((resolve) => {
    let raw = '';
    const res: any = {
      writeHead() {},
      end(chunk?: string) { if (chunk) raw += chunk; resolve(raw ? JSON.parse(raw) : null); },
    };
    void handleMcp(JSON.stringify(body), res, opts);
  });
}

test('H4: LAN device.hello rejects a missing or non-UUID deviceId', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const der = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const fingerprint = createHash('sha256').update(der).digest('hex');
  const id = 'req-1', nonce = 'nonce-1';
  const bootId = '33333333-3333-3333-3333-333333333333';
  const daemonInstanceId = '44444444-4444-4444-4444-444444444444';
  const hello = (peer: Record<string, unknown>) => {
    const payload = Buffer.from(JSON.stringify({ protocol: DEVICE_PROTOCOL, requestId: id, clientNonce: nonce, identityFingerprint: fingerprint, bootId, daemonInstanceId, capabilities: { methods: {} }, ...peer }));
    return { publicKey: der.toString('base64'), payload: payload.toString('base64'), signature: sign('sha256', payload, privateKey).toString('base64') };
  };
  const valid = hello({ deviceId: DEVICE_A });
  assert.equal(verifyHello(valid, { schemaVersion: 1, deviceId: DEVICE_A, identityFingerprint: fingerprint, token: '' }, id, nonce).deviceId, DEVICE_A);
  assert.throws(() => verifyHello(hello({}), { schemaVersion: 1, deviceId: undefined, identityFingerprint: fingerprint, token: '' }, id, nonce), (e: any) => e.code === 'IDENTITY_UNVERIFIED');
  assert.throws(() => verifyHello(hello({ deviceId: 'not-a-uuid' }), { schemaVersion: 1, deviceId: 'not-a-uuid', identityFingerprint: fingerprint, token: '' }, id, nonce), (e: any) => e.code === 'IDENTITY_UNVERIFIED');
});

test('H5: deviceId/connectionId/nested package can not contradict the pinned tool scope', () => {
  withDeviceScope({ deviceId: DEVICE_A, package: 'com.a' }, () => {
    assert.doesNotThrow(() => describeTool('devices', { action: 'call', method: 'process.control', deviceId: DEVICE_A, params: { package: 'com.a' } }));
    for (const [name, args] of [
      ['devices', { action: 'call', method: 'process.control', deviceId: DEVICE_B, params: { package: 'com.a' } }],
      ['devices', { action: 'call', method: 'process.control', deviceId: DEVICE_A, params: { package: 'com.b' } }],
      ['devices', { action: 'connect', transport: 'lan' }],
      ['devices', { action: 'disconnect', deviceId: DEVICE_B }],
      ['hook_plans', { action: 'early-stage', deviceId: DEVICE_B }],
      ['hook_plans', { action: 'apply', package: 'com.b' }],
    ] as const) {
      assert.throws(() => describeTool(name, args as any), (e: any) => e.code === 'TARGET_SCOPE_CONFLICT', `${name} ${JSON.stringify(args)}`);
    }
  });
});

test('M1: runtime-effect HTTP routes are device-runtime writes, not unguarded reads', () => {
  const sid = 'review-rt-session-M1';
  sessions.set(sid, session(sid, 'com.a', 'deviceA', { route: { kind: 'device-runtime', target: { deviceId: DEVICE_A, package: 'com.a' } } }) as any);
  try {
    assert.equal(describeHttp('/api/native/got_enum', 'POST', { session: sid }).mode, 'write');
    assert.equal(describeHttp('/api/art/dexfiles', 'GET', { session: sid }).mode, 'write');
    assert.equal(describeHttp('/api/memory/scan_magic', 'GET', { session: sid }).mode, 'write');
    assert.equal(describeHttp('/api/file/probe', 'GET', { session: sid }).mode, 'write');
  } finally { sessions.delete(sid); }
  assert.equal(describeHttp('/api/native/got_enum', 'POST', {}).mode, 'read');
});

test('M2: MCP error merge keeps the classified error code for plain Errors', async () => {
  sessions.clear();
  const res = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_maps', arguments: {} } });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.code, 'NO_SESSION');
});

test('M3: queued operation callbacks run under their own scope even when pumped from another request', async () => {
  const sid = 'review-m3-session';
  sessions.set(sid, session(sid, 'com.a', 'deviceA') as any);
  try {
    let seen: any;
    await withDeviceScope({ serial: 'deviceA' }, async () => {
      const cb = scopedCallback({ name: 'probe', mode: 'read', session: sid }, async () => deviceRequestScope());
      seen = await independentDeviceScope({ serial: 'deviceB' }, () => cb());
    });
    assert.equal(seen.serial, 'deviceA');
  } finally { sessions.delete(sid); }
});

test('M4: pinned MCP package rejects a foreign session and does not pick another package', async () => {
  sessions.clear();
  sessions.set('review-b', session('review-b', 'com.b', 'deviceB') as any);
  try {
    const bad = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'memory_maps', arguments: { session: 'review-b' } } }, { package: 'com.a' });
    assert.equal(JSON.parse(bad.result.content[0].text).code, 'TARGET_SCOPE_CONFLICT');
    const none = await mcpCall({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'memory_maps', arguments: {} } }, { package: 'com.a' });
    assert.equal(JSON.parse(none.result.content[0].text).code, 'NO_SESSION');
  } finally { sessions.clear(); }
});

test('M4: explicit-session write fallback respects the pinned package scope', () => {
  sessions.clear();
  sessions.set('review-a', session('review-a', 'com.a', 'deviceA') as any);
  sessions.set('review-b', session('review-b', 'com.b', 'deviceB') as any);
  try {
    const args: any = {};
    withDeviceScope({ package: 'com.a' }, () => {
      const spec = resolveSpec({ name: 'probe', mode: 'write' }, args);
      assert.equal(spec.session, 'review-a');
    });
  } finally { sessions.clear(); }
});

test('M5: runtime_diagnostics binds the session scope and rejects a different serial', async () => {
  sessions.clear();
  const sid = 'review-diag-session';
  sessions.set(sid, session(sid, 'com.a', 'phoneA') as any);
  try {
    const mismatch = await mcpCall({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'runtime_diagnostics', arguments: { session: sid, serial: 'phoneB' } } });
    assert.equal(JSON.parse(mismatch.result.content[0].text).code, 'TARGET_SCOPE_CONFLICT');
    const scoped = await withDeviceScope({ package: 'com.other' }, () =>
      mcpCall({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'runtime_diagnostics', arguments: { session: sid, serial: 'phoneA' } } }));
    assert.equal(JSON.parse(scoped.result.content[0].text).code, 'TARGET_SCOPE_CONFLICT');
  } finally { sessions.clear(); }
});

test('L1: cancelOperation resolves a child deviceOperationId to its parent operation', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-review-b2-'));
  const engine = new Operations(root);
  try {
    const s = engine.snapshot('target:one');
    const meta = { expectedRevision: s.revision, controlEpoch: s.epoch, hostEpoch: s.hostEpoch };
    const op = engine.submit({ name: 'probe', mode: 'write', session: 'one' }, { value: 1 }, ai, meta, async () => ({ ok: true }));
    (engine.store as any).update((data: any) => {
      data.operations[op.id].effects = [{ deviceOperationId: `${op.id}-d1`, state: 'dispatched' }];
    });
    const cancelled = engine.cancelOperation(`${op.id}-d1`, ai);
    assert.equal(cancelled.id, op.id);
    assert.equal(cancelled.state, 'cancelled');
    await delay(5);
  } finally { engine.close(); rmSync(root, { recursive: true, force: true }); }
});

test('L2: network target and adb frame lengths are bounded before socket I/O', async () => {
  assert.equal(isNetTarget('192.168.1.5:5555'), true);
  assert.equal(isNetTarget('a'.repeat(64) + '.example:5555'), false);
  assert.equal(isNetTarget('a'.repeat(300) + ':5555'), false);
  await assert.rejects(() => adbExec(['connect', 'a'.repeat(70000) + ':5555']), /无效的网络设备地址/);
});

test('M18: packageFromPath returns null for malformed percent-encoding', () => {
  assert.equal(packageFromPath('/%'), null);
  assert.equal(packageFromPath('/%E0%A4%A'), null);
  assert.equal(packageFromPath('/com.example.app/mcp'), 'com.example.app');
});
