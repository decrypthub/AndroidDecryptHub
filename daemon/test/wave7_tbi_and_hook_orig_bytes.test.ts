import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Duplex } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { MCP_MAP } from '../src/mcp.ts';
import { readOopMemory } from '../src/runtime_diagnostics.ts';
import { DEVICE_PROTOCOL, DeviceRpcClient, deviceFrame } from '../src/device_protocol.ts';
import { Devices } from '../src/devices.ts';
import { setDevicesForTests } from '../src/device_host.ts';
import { AdbDeviceTransport, type AdbConnection } from '../src/transport/adb_device.ts';
import { refreshRuntimeSessions } from '../src/runtime_gateway.ts';
import { sessions } from '../src/session_store.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');

test('Wave-7D: memory_read and readOopMemory strip Android ARM64 TBI/MTE top tag byte cleanly', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'adh-wave7d-tbi-'));
  const target = {
    deviceId: '00000000-0000-4000-8000-00000000007d',
    bootId: '00000000-0000-4000-8000-00000000007e',
    agentInstanceId: 'e'.repeat(32),
    package: 'com.example.wave7dtbi',
    process: 'com.example.wave7dtbi',
    pid: 7777,
    uid: 10777,
    starttimeTicks: '77777',
  };
  const methods = {
    'agent.routes': 'read',
    'agent.bulk.read': 'read',
    'runtime.oopMemoryRead': 'read',
  };
  const seenBulkAddrs: string[] = [];
  const seenOopAddrs: string[] = [];

  const makeStream = (isData: boolean) => {
    const s = new Duplex({
      read() {},
      write(buffer, _enc, done) {
        const f = JSON.parse(buffer.subarray(4).toString());
        done();
        const emit = (result: any) => queueMicrotask(() => s.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: true, result })));
        if (f.method === 'agent.routes') {
          emit({
            routes: [{
              target,
              readOps: ['ping', 'read'],
              controller: { protocol: 'adh.controller/1', maxLeaseMs: 120000, controlledOps: [] },
              bulk: { protocol: 'adh.bulk/1', sources: ['memory'] },
            }],
          });
        } else if (f.method === 'agent.bulk.read' && isData) {
          seenBulkAddrs.push(String(f.params.addr));
          const payload = Buffer.from('DEADBEEF', 'utf8');
          emit({
            target,
            response: {
              t: 'cmdResult',
              id: 'wave7d',
              ok: true,
              source: 'memory',
              addr: String(f.params.addr).replace(/^0x/i, ''),
              read: payload.length,
              size: payload.length,
              requested: Number(f.params.size),
              complete: true,
              b64: payload.toString('base64'),
            },
          });
        } else if (f.method === 'runtime.oopMemoryRead') {
          seenOopAddrs.push(String(f.params.addr));
          emit({
            ok: true,
            addr: f.params.addr,
            requested: f.params.size,
            got: 8,
            short: false,
            base64: Buffer.from('MODE0TBI', 'utf8').toString('base64'),
            agentContacted: false,
          });
        } else {
          throw new Error(`unexpected RPC ${f.method}`);
        }
      },
    });
    return s;
  };

  const ctrlStream = makeStream(false);
  const dataStream = makeStream(true);
  const peer = {
    protocol: DEVICE_PROTOCOL,
    deviceId: target.deviceId,
    bootId: target.bootId,
    daemonInstanceId: '00000000-0000-4000-8000-00000000007f',
    identityFingerprint: '7'.repeat(64),
    info: {},
    capabilities: { methods },
  };
  const ctrlRpc = new DeviceRpcClient(ctrlStream);
  const dataRpc = new DeviceRpcClient(dataStream);
  const ctrlConn: AdbConnection = {
    id: 'w7d-ctrl',
    transport: 'adb',
    serial: 'w7d-phone',
    port: 0,
    peer,
    rpc: ctrlRpc,
    close: async () => { ctrlRpc.close(); return { removed: true, confirmed: true }; },
  };
  const dataConn: AdbConnection = {
    id: 'w7d-data',
    transport: 'adb',
    serial: 'w7d-phone',
    port: 0,
    peer,
    rpc: dataRpc,
    close: async () => { dataRpc.close(); return { removed: true, confirmed: true }; },
  };
  let connectCount = 0;
  const adapter = new AdbDeviceTransport(async () => { throw new Error('no ADB'); });
  adapter.connect = async () => (connectCount++ === 0 ? ctrlConn : dataConn);
  const devices = new Devices(path.join(dir, 'devices.json'), adapter);
  await devices.connect('w7d-phone');
  setDevicesForTests(devices);

  let sid = '';
  try {
    sid = (await refreshRuntimeSessions(target.package, ctrlConn))[0].sessionId;
    const tool = MCP_MAP.get('memory_read');
    assert.ok(tool);

    // 1. Android 15 Scudo/MTE tagged pointer 0xb4... is stripped to 0x75dab613e0 by default
    const res1: any = await tool.handler({ session: sid, addr: '0xb4000075dab613e0', size: 8 });
    assert.equal(seenBulkAddrs[0], '0x75dab613e0');
    assert.equal(res1.tbiStripped, true);
    assert.equal(res1.rawAddr, '0xb4000075dab613e0');
    assert.equal(res1.addr, '0x75dab613e0');
    assert.equal(res1.hex, Buffer.from('DEADBEEF', 'utf8').toString('hex'));

    // 2. Uppercase 0X prefix is normalized to lowercase 0x for device regex compatibility
    const res2: any = await tool.handler({ session: sid, addr: '0X75dab613e0', size: 8 });
    assert.equal(seenBulkAddrs[1], '0x75dab613e0');
    assert.equal(res2.tbiStripped, undefined);

    // 3. Explicit stripTbi:false forwards the raw tagged pointer unchanged
    const res3: any = await tool.handler({ session: sid, addr: '0xb4000075dab613e0', size: 8, stripTbi: false });
    assert.equal(seenBulkAddrs[2], '0xb4000075dab613e0');
    assert.equal(res3.tbiStripped, undefined);

    // 4. Mode-0 readOopMemory also strips TBI top byte before invoking runtime.oopMemoryRead
    const oopRes: any = await readOopMemory(
      { sessionId: sid, pid: target.pid, uid: target.uid, package: target.package, process: target.process, starttimeTicks: target.starttimeTicks },
      { serial: 'w7d-phone', addr: '0xb4000075dab613e0', size: 8 },
    );
    assert.equal(seenOopAddrs[0], '0x75dab613e0');
    assert.equal(oopRes.hex, Buffer.from('MODE0TBI', 'utf8').toString('hex'));
  } finally {
    if (sid) sessions.delete(sid);
    setDevicesForTests(null);
    ctrlRpc.close();
    dataRpc.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave-7D: agent native_hooks.cpp exposes origBytesHex for inline hooks and mem.c untags canonical addr', () => {
  const nativeHooksSrc = readFileSync(path.join(repoRoot, 'agent', 'src', 'hook', 'native_hooks.cpp'), 'utf8');
  const origMatches = nativeHooksSrc.match(/\\"origBytesHex\\":\\"%s\\"/g) ?? [];
  assert.equal(origMatches.length, 2, 'expected origBytesHex in both active hooks[] and soft-unhooked inactive[] status JSON');
  assert.match(nativeHooksSrc, /ctx\.mode == 1 && ctx\.patched && ctx\.prologue_len > 0/);
  assert.match(nativeHooksSrc, /ctx\.mode == 1 && ctx\.prologue_len > 0/);

  const memSrc = readFileSync(path.join(repoRoot, 'agent', 'src', 'bootstrap', 'mem.c'), 'utf8');
  assert.match(memSrc, /void adh_cmd_bulk_memory[\s\S]*?addr=adh_untag\(addr\);/);
  assert.match(memSrc, /void cmd_read[\s\S]*?addr = adh_untag\(addr\);/);
});
