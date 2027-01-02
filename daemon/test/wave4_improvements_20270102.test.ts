import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs, { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { Duplex } from 'node:stream';
import http from 'node:http';

import { inspectArm64PatchWindow } from '../src/vmp_patch_guard.ts';
import {
  recordTrace,
  armTrace,
  disarmTrace,
  queryTrace,
  traceStats,
  analyzeVmpTrace,
} from '../src/trace_store.ts';
import { captureControlAction } from '../src/capture_controls.ts';
import { assembleHttpExchanges, type TlsChunk } from '../src/http_exchange.ts';
import {
  oracleRecord,
  oracleReplay,
  oracleDiff,
  dropOracle,
  listOracles,
} from '../src/oracle.ts';
import {
  normalizeRootWatch,
  projectRootSample,
} from '../src/root_watch_model.ts';
import {
  resolveRootWatchAddresses,
  startDeviceRootWatch,
  stopDeviceRootWatch,
} from '../src/root_watch_device.ts';
import { downloadRuntimeFile } from '../src/artifact_service.ts';
import { readDeviceFile } from '../src/fs_browse.ts';
import { handleMcp } from '../src/mcp.ts';
import { handleHttp } from '../src/http/router.ts';
import { sessions } from '../src/session_store.ts';
import { dumps } from '../src/artifact_store.ts';
import { Devices } from '../src/devices.ts';
import { AdbDeviceTransport, type AdbConnection } from '../src/transport/adb_device.ts';
import { DEVICE_PROTOCOL, DeviceRpcClient, deviceFrame, type RuntimeAgentTarget } from '../src/device_protocol.ts';
import { setDevicesForTests } from '../src/device_host.ts';
import { refreshRuntimeSessions, forgetRuntimeController } from '../src/runtime_gateway.ts';
import { executeManaged, getOperations, targetResource } from '../src/operation_host.ts';
import { describeTool } from '../src/operation_registry.ts';
import { invalidateMapsCache } from '../src/maps_query.ts';

function invokeMcp(body: Record<string, unknown>): Promise<any> {
  return new Promise((resolve) => {
    let raw = '';
    const res: any = {
      writeHead() {},
      end(chunk?: string) {
        if (chunk) raw += chunk;
        resolve(raw ? JSON.parse(raw) : null);
      },
    };
    void handleMcp(JSON.stringify(body), res);
  });
}

function wordsToBuf(words: number[]): Buffer {
  const b = Buffer.alloc(words.length * 4);
  for (let i = 0; i < words.length; i++) b.writeUInt32LE(words[i] >>> 0, i * 4);
  return b;
}

function h2Frame(type: number, flags: number, stream: number, payload: Buffer): Buffer {
  const h = Buffer.alloc(9 + payload.length);
  h.writeUIntBE(payload.length, 0, 3);
  h[3] = type;
  h[4] = flags;
  h.writeUInt32BE(stream & 0x7fffffff, 5);
  payload.copy(h, 9);
  return h;
}

// ---- Group 1: java_call byte[] hex contract, oracle byte[] diff, Mode-0 runtime_diagnostics pickSid ----

test('Wave4 #1: java_call.cpp serializes byte[] to resultHex + $bytesHex, oracle diff is deterministic on byte[], and runtime_diagnostics oop_read/oop_maps resolves single active session via pickSid', async () => {
  const rootDir = join(import.meta.dirname, '..', '..');
  const jcSrc = readFileSync(join(rootDir, 'agent', 'src', 'runtime', 'java_call.cpp'), 'utf8');
  assert.match(jcSrc, /FindClass\("\[B"\)/);
  assert.match(jcSrc, /IsInstanceOf\(result,\s*byte_arr_class\)/);
  assert.match(jcSrc, /\$bytesHex:/);
  assert.match(jcSrc, /\\"resultHex\\"/);
  assert.match(jcSrc, /\\"resultBytes\\"/);

  // Deterministic oracle diff on byte[] returns ($bytesHex:<hex> + resultHex)
  let lastInput = '';
  const fake = {
    sendCmd: async (_s: string, op: string, args: Record<string, unknown>) => {
      if (op === 'java_call') {
        const parsed = JSON.parse(String(args.args));
        lastInput = String(parsed[0]);
        return { ok: true, callId: 91 };
      }
      const hex = lastInput === 'a' ? 'deadbeef' : 'cafebabe';
      return {
        ok: true,
        call: {
          state: 'done',
          result: { returnType: '[B', result: `$bytesHex:${hex}`, resultHex: hex, resultBytes: 4 },
        },
      };
    },
  };
  const rec = await oracleRecord('s1', {
    className: 'com.demo.Signer',
    method: 'signBytes',
    params: 'java.lang.String,int',
    args: ['a', 1],
  }, fake);
  assert.equal(rec.ok, true, rec.error);
  assert.equal(rec.baseline, '$bytesHex:deadbeef');
  try {
    const diff = await oracleDiff('s1', {
      id: Number(rec.id),
      variants: [
        { label: 'same_bytes', patches: [{ path: 'args[1]', value: 2 }] },
        { label: 'diff_bytes', patches: [{ path: 'args[0]', value: 'b' }] },
      ],
    }, fake);
    assert.equal(diff.ok, true, diff.error);
    assert.equal(diff.diff?.rows[0].same, true);
    assert.equal(diff.diff?.rows[1].same, false);
    assert.deepEqual(diff.diff?.sensitive, ['args[0]']);
    assert.deepEqual(diff.diff?.insensitive, ['args[1]']);
  } finally {
    dropOracle(Number(rec.id));
  }

  // runtime_diagnostics(action="oop_maps"|"oop_read") without session uses pickSid when 1 session is active
  const prev = [...sessions.entries()];
  sessions.clear();
  sessions.set('only-session', {
    sessionId: 'only-session',
    package: 'com.demo.oop',
    process: 'com.demo.oop',
    pid: 1234,
    uid: 10200,
    starttimeTicks: '999',
    online: true,
    // Deliberately non-device-runtime so readOopMaps fails with DEVICE_CAPABILITY_REQUIRED (proving session WAS resolved!)
    route: undefined,
  } as any);
  try {
    const resMaps = await invokeMcp({
      jsonrpc: '2.0',
      id: 101,
      method: 'tools/call',
      params: { name: 'runtime_diagnostics', arguments: { action: 'oop_maps' } },
    });
    const bodyMaps = JSON.parse(resMaps.result.content[0].text);
    assert.notEqual(bodyMaps.error, 'unknown session', 'omitting session with 1 active session must resolve via pickSid');

    const resRead = await invokeMcp({
      jsonrpc: '2.0',
      id: 102,
      method: 'tools/call',
      params: { name: 'runtime_diagnostics', arguments: { action: 'oop_read', addr: '0x1000', size: 16 } },
    });
    const bodyRead = JSON.parse(resRead.result.content[0].text);
    assert.notEqual(bodyRead.error, 'unknown session', 'oop_read omitting session with 1 active session must resolve via pickSid');

    // With 2 active sessions, omitting session stays ambiguous (does not silently pick one)
    sessions.set('second-session', {
      sessionId: 'second-session',
      package: 'com.demo.other',
      process: 'com.demo.other',
      pid: 2345,
      uid: 10201,
      starttimeTicks: '1000',
      online: true,
    } as any);
    const resAmb = await invokeMcp({
      jsonrpc: '2.0',
      id: 103,
      method: 'tools/call',
      params: { name: 'runtime_diagnostics', arguments: { action: 'oop_maps' } },
    });
    const bodyAmb = JSON.parse(resAmb.result.content[0].text);
    assert.match(String(bodyAmb.error), /多个在线应用|ambiguous|unknown session/);
  } finally {
    sessions.clear();
    for (const [k, v] of prev) sessions.set(k, v);
  }
});

// ---- Group 2: vmp_patch_guard unsigned-immediate LDR/STR mask fix ----

test('Wave4 #2: vmp_patch_guard detects unsigned-immediate LDR/STR using callee-saved registers without false positives', () => {
  // ldr x0, [x19, #0x8] = 0xF9400660 (bit 24 == 1 unsigned immediate!)
  const unsignedImmLdr = wordsToBuf([
    0xf9400660, // ldr x0, [x19, #0x8]
    0x91000400, // add x0, x0, #1
    0xf9000660, // str x0, [x19, #0x8]
    0xd65f03c0, // ret
  ]);
  const vLdr = inspectArm64PatchWindow(unsignedImmLdr, 'trace_session');
  assert.equal(vLdr.ok, false);
  assert.equal(vLdr.code, 'VMP_PATCH_HAZARD');
  assert.equal(vLdr.hazardKind, 'mid-function-callee-saved-use');
  assert.equal(vLdr.offsetBytes, 0);

  // str x0, [x20, #0x10] = 0xF9000A80 (unsigned-imm store using callee-saved base x20)
  const unsignedImmStrBase = wordsToBuf([
    0xf9000a80, // str x0, [x20, #0x10]
    0xd65f03c0, // ret
    0xd503201f, // nop
    0xd503201f, // nop
  ]);
  const vStrBase = inspectArm64PatchWindow(unsignedImmStrBase, 'trace_session');
  assert.equal(vStrBase.ok, false);
  assert.equal(vStrBase.code, 'VMP_PATCH_HAZARD');

  // str x19, [x0, #0x8] = 0xF9000413 (unsigned-imm store reading callee-saved value x19)
  const unsignedImmStrVal = wordsToBuf([
    0xf9000413, // str x19, [x0, #0x8]
    0xd65f03c0, // ret
    0xd503201f, // nop
    0xd503201f, // nop
  ]);
  const vStrVal = inspectArm64PatchWindow(unsignedImmStrVal, 'trace_session');
  assert.equal(vStrVal.ok, false);
  assert.equal(vStrVal.code, 'VMP_PATCH_HAZARD');

  // Safe: str x19, [sp, #0x8] = 0xF90007F3 saves x19 before ldr x0, [x19, #0x8] -> allowed!
  const safeCalleeSave = wordsToBuf([
    0xf90007f3, // str x19, [sp, #0x8]
    0xf9400660, // ldr x0, [x19, #0x8]
    0xd65f03c0, // ret
    0xd503201f, // nop
  ]);
  assert.equal(inspectArm64PatchWindow(safeCalleeSave, 'trace_session').ok, true);

  // Safe leaf using caller-saved x0/x1 only: ldr x0, [x1, #0x8] = 0xF9400420
  const safeLeaf = wordsToBuf([
    0xf9400420, // ldr x0, [x1, #0x8]
    0xf9000420, // str x0, [x1, #0x8]
    0xd65f03c0, // ret
    0xd503201f, // nop
  ]);
  assert.equal(inspectArm64PatchWindow(safeLeaf, 'trace_session').ok, true);
});

// ---- Group 3: trace_store & vmp_trace_analyzer heatmap weights, pagination, symLib+symbol autoHook, traceStats meta order ----

test('Wave4 #3: heatmap r.hits weights, unsorted-firstSeq pagination, symLib+symbol armTrace autoHook, and traceStats count precedence', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave4-trace-'));
  try {
    // 4 heatmap rows with UNSORTED firstSeq values (bucket order) and heavy hits
    const edges = [
      { from: 0x4000n, to: 0x5000n, hits: 50_000n, firstSeq: 500n, lastSeq: 90_000n },
      { from: 0x4000n, to: 0x5100n, hits: 12_000n, firstSeq: 100n, lastSeq: 80_000n },
      { from: 0x4000n, to: 0x5200n, hits: 3_000n, firstSeq: 50n, lastSeq: 70_000n },
      { from: 0x5000n, to: 0x4000n, hits: 50_000n, firstSeq: 900n, lastSeq: 90_001n },
    ];
    const buf = Buffer.alloc(edges.length * 40);
    edges.forEach((e, i) => {
      const b = i * 40;
      buf.writeBigUInt64LE(e.from, b);
      buf.writeBigUInt64LE(e.to, b + 8);
      buf.writeBigUInt64LE(e.hits, b + 16);
      buf.writeBigUInt64LE(e.firstSeq, b + 24);
      buf.writeBigUInt64LE(e.lastSeq, b + 32);
    });

    const cmd = async (op: string, args: Record<string, unknown>) => {
      if (op === 'qbdi_trace') {
        return { ok: true, traceId: 51, mode: 'heatmap', binaryRead: true, count: edges.length, seen: 200_000, complete: true };
      }
      if (op === 'qbdi_read' && args.release === 'true') return { ok: true, released: true };
      return {
        ok: true, traceId: 51, mode: 'heatmap', format: 'bin', recordBytes: 40,
        offset: 0, nextOffset: edges.length, total: edges.length, count: edges.length,
        dataB64: buf.toString('base64'),
      };
    };

    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x4000', mode: 'heatmap' }, cmd);

    // 3a. analyzeVmpTrace weights heatmap r.hits (3 unique targets with 65,000 hits -> likelyVmpDispatcher!)
    const vmp = await analyzeVmpTrace(root, rec.id);
    assert.equal(vmp.likelyVmpDispatchers.length, 1);
    assert.equal(vmp.likelyVmpDispatchers[0].pc, '0x4000');
    assert.equal(vmp.likelyVmpDispatchers[0].hits, 65_000);
    assert.deepEqual(vmp.likelyVmpDispatchers[0].topTargets, [
      { target: '0x5000', hits: 50_000 },
      { target: '0x5100', hits: 12_000 },
      { target: '0x5200', hits: 3_000 },
    ]);
    assert.equal(vmp.foldedHandlers.totalDispatches, 65_000);

    // 3b. traceStats weights r.hits AND puts ...meta BEFORE computed count
    const metaPath = join(root, 'traces', `${rec.id}.json`);
    const staleMeta = JSON.parse(readFileSync(metaPath, 'utf8'));
    staleMeta.count = 99999; // stale count in meta must NOT overwrite computed count (4)!
    writeFileSync(metaPath, JSON.stringify(staleMeta, null, 2));

    const stats = await traceStats(root, rec.id);
    assert.equal(stats.count, 4, 'computed count must win over stale meta.count');
    assert.equal(stats.edgeRows, 4);
    assert.equal(stats.totalEdgeHits, 115_000);
    assert.deepEqual(stats.hotEdgeSources[0], { value: '0x4000', count: 65_000 });
    assert.deepEqual(stats.hotPcs.slice(0, 2), [
      { value: '0x5000', count: 50_000 },
      { value: '0x4000', count: 50_000 },
    ]);

    // 3c. queryTrace paginates heatmap by monotonic edgeIndex without skipping lower-firstSeq rows or looping
    const p1 = await queryTrace(root, rec.id, { afterSeq: -1, limit: 2 });
    assert.equal(p1.rows.length, 2);
    assert.deepEqual(p1.rows.map((r) => r.edgeIndex), [0, 1]);
    assert.equal(p1.nextAfterSeq, 1);
    assert.equal(p1.more, true);

    const p2 = await queryTrace(root, rec.id, { afterSeq: p1.nextAfterSeq, limit: 2 });
    assert.equal(p2.rows.length, 2);
    assert.deepEqual(p2.rows.map((r) => r.edgeIndex), [2, 3]);
    assert.deepEqual(p2.rows.map((r) => r.firstSeq), [50, 900]);
    assert.equal(p2.nextAfterSeq, 3);
    assert.equal(p2.more, false);

    // 3d. armTrace with symLib+symbol resolves and installs autoHook (both via resolver and agent fallback)
    const calls1: Array<{ op: string; args: Record<string, unknown> }> = [];
    const armCmd1 = async (op: string, args: Record<string, unknown>) => {
      calls1.push({ op, args });
      if (op === 'native_hook' && args.action === 'status') return { ok: true, status: { hooks: [] } };
      if (op === 'native_hook' && args.action === 'hook') return { ok: true, hookId: 12, addr: args.addr ?? '0x70001234' };
      if (op === 'native_hook' && args.action === 'unhook') return { ok: true };
      if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') return { ok: true, armed: true, traceId: 80 };
      if (op === 'qbdi_trace' && args.trigger === 'disarm_next_hit') return { ok: true, disarmed: true };
      throw new Error(`unexpected ${op}`);
    };
    const armed1 = await armTrace(
      's-sym-1',
      { confirm: true, symLib: 'libsign.so', symbol: 'do_sign' },
      armCmd1,
      async (m, s) => (m === 'libsign.so' && s === 'do_sign' ? '0x70001234' : null),
    );
    assert.equal(armed1.autoHookId, 12);
    assert.equal(armed1.autoHookInstalled, true);
    const hkCall1 = calls1.find((c) => c.op === 'native_hook' && c.args.action === 'hook');
    assert.equal(hkCall1?.args.addr, '0x70001234');
    await disarmTrace('s-sym-1', armCmd1);

    // Fallback when Host resolver returns null -> auto-hooks via module+symbol and captures resolved addr
    const calls2: Array<{ op: string; args: Record<string, unknown> }> = [];
    const armCmd2 = async (op: string, args: Record<string, unknown>) => {
      calls2.push({ op, args });
      if (op === 'native_hook' && args.action === 'status') return { ok: true, status: { hooks: [] } };
      if (op === 'native_hook' && args.action === 'hook') return { ok: true, hookId: 13, addr: '0x70009990' };
      if (op === 'native_hook' && args.action === 'unhook') return { ok: true };
      if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') return { ok: true, armed: true, traceId: 81 };
      if (op === 'qbdi_trace' && args.trigger === 'disarm_next_hit') return { ok: true, disarmed: true };
      throw new Error(`unexpected ${op}`);
    };
    const armed2 = await armTrace(
      's-sym-2',
      { confirm: true, symLib: 'libsign.so', symbol: 'dlsym_only' },
      armCmd2,
      async () => null,
    );
    assert.equal(armed2.autoHookId, 13);
    const hkCall2 = calls2.find((c) => c.op === 'native_hook' && c.args.action === 'hook');
    assert.equal(hkCall2?.args.module, 'libsign.so');
    assert.equal(hkCall2?.args.symbol, 'dlsym_only');
    const qbdiCall2 = calls2.find((c) => c.op === 'qbdi_trace' && c.args.trigger === 'arm_next_hit');
    assert.equal(qbdiCall2?.args.addr, '0x70009990');
    await disarmTrace('s-sym-2', armCmd2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---- Group 4: capture_controls(action="board", session=...) resolves session target ----

test('Wave4 #4: capture_controls(action="board", session=...) infers package/deviceId/serial from session instead of TARGET_REQUIRED', async () => {
  const prev = [...sessions.entries()];
  sessions.clear();
  sessions.set('s-board', {
    sessionId: 's-board',
    package: 'com.demo.board',
    process: 'com.demo.board',
    pid: 42,
    uid: 10042,
    starttimeTicks: '10',
    online: true,
    deviceBinding: { serial: 'fixture-board-serial', package: 'com.demo.board' },
    route: {
      kind: 'device-runtime',
      connectionId: 'conn-board',
      daemonInstanceId: 'd-board',
      target: {
        deviceId: '00000000-0000-4000-8000-0000000000ab',
        bootId: '00000000-0000-4000-8000-0000000000cd',
        package: 'com.demo.board',
        process: 'com.demo.board',
        pid: 42,
        uid: 10042,
        starttimeTicks: '10',
        agentInstanceId: 'a'.repeat(32),
      },
    },
  } as any);
  try {
    // Missing expectedRevision should now reach STALE_CAPTURE_CONFIG (NOT TARGET_REQUIRED!)
    await assert.rejects(
      () => captureControlAction({
        action: 'board',
        session: 's-board',
        config: { kind: 'crypto', enabled: true },
      }),
      (e: any) => e?.code === 'STALE_CAPTURE_CONFIG',
    );
  } finally {
    sessions.clear();
    for (const [k, v] of prev) sessions.set(k, v);
  }
});

// ---- Group 5: http_exchange.ts 100 Continue, HTTP/2 scoped captureIds, SSL* pointer reuse ----

test('Wave4 #5: http_exchange handles 100 Continue without desync, scopes HTTP/2 captureIds per stream, and splits reused SSL* connections', () => {
  let idSeq = 1;
  const mk = (func: 'SSL_write' | 'SSL_read', data: string | Buffer, extra: Partial<TlsChunk> = {}): TlsChunk => {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'latin1');
    const id = extra.id ?? idSeq++;
    return {
      id,
      sessionId: 's',
      func,
      hex: buf.toString('hex'),
      inl: extra.inl ?? buf.length,
      tsNs: extra.tsNs ?? id * 1000,
      ts: extra.ts ?? id,
      conn: extra.conn ?? '0x55',
    };
  };

  // 5a. HTTP/1.1 100 Continue + 103 Early Hints must NOT desync subsequent responses; 101 Switching Protocols still pairs!
  const out100 = assembleHttpExchanges([
    mk('SSL_write', 'POST /upload HTTP/1.1\r\nHost: api.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello', { id: 1 }),
    mk('SSL_read', 'HTTP/1.1 100 Continue\r\n\r\n', { id: 2 }),
    mk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK', { id: 3 }),
    mk('SSL_write', 'GET /second HTTP/1.1\r\nHost: api.test\r\n\r\n', { id: 4 }),
    mk('SSL_read', 'HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 4\r\n\r\nDONE', { id: 5 }),
  ]);
  assert.equal(out100.exchanges.length, 2);
  assert.equal(out100.exchanges[0].label, 'POST https://api.test/upload');
  assert.equal(out100.exchanges[0].status, '200');
  assert.equal(out100.exchanges[0].response?.bodyText, 'OK');
  assert.deepEqual(out100.exchanges[0].response?.interimStatuses, [100]);
  assert.deepEqual(out100.exchanges[0].captureIds, [1, 2, 3]);
  assert.equal(out100.exchanges[1].label, 'GET https://api.test/second');
  assert.equal(out100.exchanges[1].status, '201');
  assert.equal(out100.exchanges[1].response?.bodyText, 'DONE');
  assert.deepEqual(out100.exchanges[1].response?.interimStatuses, [103]);
  assert.deepEqual(out100.exchanges[1].captureIds, [4, 5]);

  const out101 = assembleHttpExchanges([
    mk('SSL_write', 'GET /ws HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\n\r\n', { id: 10, conn: '0x56' }),
    mk('SSL_read', 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n', { id: 11, conn: '0x56' }),
  ]);
  assert.equal(out101.exchanges.length, 1);
  assert.equal(out101.exchanges[0].status, '101');

  // 5b. HTTP/2 captureIds are scoped per stream (O(N) not O(N^2)), and preface-only chunks go to consumedIds
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
  const settings = h2Frame(4, 0, 0, Buffer.alloc(0));
  const reqHdr = (path: string) => Buffer.concat([
    Buffer.from('8287', 'hex'), // :method GET, :scheme https
    Buffer.from([0x44, path.length]), Buffer.from(path),
  ]);
  const h2Out = assembleHttpExchanges([
    mk('SSL_write', Buffer.concat([preface, settings]), { id: 100, conn: '0x77' }),
    mk('SSL_read', settings, { id: 101, conn: '0x77' }),
    mk('SSL_write', h2Frame(1, 0x5, 1, reqHdr('/s1')), { id: 102, conn: '0x77' }),
    mk('SSL_read', h2Frame(1, 0x5, 1, Buffer.from([0x88])), { id: 103, conn: '0x77' }),
    mk('SSL_write', h2Frame(1, 0x5, 3, reqHdr('/s3')), { id: 104, conn: '0x77' }),
    mk('SSL_read', h2Frame(1, 0x5, 3, Buffer.from([0x88])), { id: 105, conn: '0x77' }),
    mk('SSL_write', h2Frame(1, 0x5, 5, reqHdr('/s5')), { id: 106, conn: '0x77' }),
    mk('SSL_read', h2Frame(1, 0x5, 5, Buffer.from([0x88])), { id: 107, conn: '0x77' }),
  ]);
  assert.equal(h2Out.exchanges.length, 3);
  assert.deepEqual(h2Out.exchanges[0].captureIds, [102, 103]);
  assert.deepEqual(h2Out.exchanges[1].captureIds, [104, 105]);
  assert.deepEqual(h2Out.exchanges[2].captureIds, [106, 107]);
  assert.deepEqual(h2Out.consumedIds.sort((a, b) => a - b), [100, 101]);

  // 5c. SSL* pointer reuse: H2 -> H2 (second preface), plus H1(with hole) -> H2, plus H2 -> H1!
  const reuseH2 = assembleHttpExchanges([
    // Connection epoch 0 (H2, stream 1)
    mk('SSL_write', Buffer.concat([preface, settings, h2Frame(1, 0x5, 1, reqHdr('/conn1'))]), { id: 200, conn: '0xaa' }),
    mk('SSL_read', Buffer.concat([settings, h2Frame(1, 0x5, 1, Buffer.from([0x88]))]), { id: 201, conn: '0xaa' }),
    // Connection epoch 1 reuses EXACT same SSL* 0xaa with new H2 preface & stream 1!
    mk('SSL_write', Buffer.concat([preface, settings, h2Frame(1, 0x5, 1, reqHdr('/conn2'))]), { id: 202, conn: '0xaa' }),
    mk('SSL_read', Buffer.concat([settings, h2Frame(1, 0x5, 1, Buffer.from([0x88]))]), { id: 203, conn: '0xaa' }),
    // Connection epoch 2 reuses 0xaa for HTTP/1.1!
    mk('SSL_write', 'GET /conn3 HTTP/1.1\r\nHost: reuse.test\r\n\r\n', { id: 204, conn: '0xaa' }),
    mk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi', { id: 205, conn: '0xaa' }),
  ]);
  assert.equal(reuseH2.http2, 2);
  assert.equal(reuseH2.exchanges.length, 3);
  assert.deepEqual(reuseH2.exchanges.map((e) => e.label), [
    'GET /conn1',
    'GET /conn2',
    'GET https://reuse.test/conn3',
  ]);
  assert.equal(new Set(reuseH2.exchanges.map((e) => e.id)).size, 3, 'reused SSL* epochs must produce unique exchange IDs');

  // Reused SSL* after a truncated capture hole in epoch 0 still parses epoch 1's new H2 connection
  const afterHole = assembleHttpExchanges([
    mk('SSL_write', 'GET /ok HTTP/1.1\r\nHost: h\r\n\r\n', { id: 300, conn: '0xbb' }),
    mk('SSL_write', 'POST /cut', { id: 301, conn: '0xbb', inl: 128 }), // hole!
    mk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', { id: 302, conn: '0xbb' }),
    mk('SSL_write', Buffer.concat([preface, settings, h2Frame(1, 0x5, 1, reqHdr('/fresh-h2'))]), { id: 303, conn: '0xbb' }),
    mk('SSL_read', Buffer.concat([settings, h2Frame(1, 0x5, 1, Buffer.from([0x88]))]), { id: 304, conn: '0xbb' }),
  ]);
  assert.equal(afterHole.http2, 1);
  assert.equal(afterHole.exchanges.length, 2);
  assert.equal(afterHole.exchanges[0].label, 'GET https://h/ok');
  assert.equal(afterHole.exchanges[1].label, 'GET /fresh-h2');
});

// ---- Group 6: oracle fast-fail on java_call_result errors, validateJavaCallArgs, offline list/drop ----

test('Wave4 #6: oracle fails fast on java_call_result errors, validates args in record/replay, and allows list/drop offline', async () => {
  // 6a. Fail fast immediately (1 poll, 0 sleeps) when java_call_result returns { ok: false, error }
  let polls = 0;
  let sleeps = 0;
  const errDeps = {
    sendCmd: async (_s: string, op: string) => {
      if (op === 'java_call') return { ok: true, callId: 77 };
      polls++;
      return { ok: false, error: 'unknown callId 77' };
    },
    sleep: async () => { sleeps++; },
  };
  const fastFail = await oracleRecord('s1', {
    className: 'com.demo.A', method: 'f', params: '', args: [], timeoutMs: 20_000,
  }, errDeps);
  assert.equal(fastFail.ok, false);
  assert.match(String(fastFail.error), /unknown callId 77/);
  assert.equal(polls, 1, 'must fail on first error poll without spinning');
  assert.equal(sleeps, 0, 'must not sleep after immediate java_call_result error');

  // 6b. validateJavaCallArgs runs in oracleRecord & oracleReplay with zero agent RPC on invalid args
  let rpcCount = 0;
  const spyDeps = {
    sendCmd: async (_s: string, op: string) => {
      rpcCount++;
      if (op === 'java_call') return { ok: true, callId: 1 };
      return { ok: true, call: { state: 'done', result: { result: 'ok' } } };
    },
  };
  const badRecord = await oracleRecord('s1', {
    className: 'com.demo.A', method: 'f', params: 'int,boolean', args: ['not-an-int', 1],
  }, spyDeps);
  assert.equal(badRecord.ok, false);
  assert.equal(badRecord.code, 'INVALID_ARGUMENT');
  assert.equal(rpcCount, 0, 'bad args must be rejected before agent RPC');

  const goodRecord = await oracleRecord('s1', {
    className: 'com.demo.A', method: 'f', params: 'int,boolean', args: [42, true],
  }, spyDeps);
  assert.equal(goodRecord.ok, true, goodRecord.error);
  const rpcBeforeBadReplay = rpcCount;
  try {
    const badReplay = await oracleReplay('s1', {
      id: Number(goodRecord.id),
      patches: [{ path: 'args[0]', value: 'oops-string-for-int' }],
    }, spyDeps);
    assert.equal(badReplay.ok, false);
    assert.equal(badReplay.code, 'INVALID_ARGUMENT');
    assert.equal(rpcCount, rpcBeforeBadReplay, 'bad patched args in oracleReplay must not invoke agent');

    // 6c. oracle list & drop work through handleMcp even when ZERO sessions are online!
    const prev = [...sessions.entries()];
    sessions.clear();
    try {
      const listRes = await invokeMcp({
        jsonrpc: '2.0',
        id: 601,
        method: 'tools/call',
        params: { name: 'oracle', arguments: { action: 'list' } },
      });
      const listBody = JSON.parse(listRes.result.content[0].text);
      assert.equal(listBody.ok, true);
      assert.ok(listBody.oracles.some((o: any) => o.id === goodRecord.id));

      const dropRes = await invokeMcp({
        jsonrpc: '2.0',
        id: 602,
        method: 'tools/call',
        params: { name: 'oracle', arguments: { action: 'drop', id: goodRecord.id } },
      });
      const dropBody = JSON.parse(dropRes.result.content[0].text);
      assert.equal(dropBody.ok, true);
      assert.equal(listOracles().some((o) => o.id === goodRecord.id), false);
    } finally {
      sessions.clear();
      for (const [k, v] of prev) sessions.set(k, v);
    }
  } finally {
    dropOracle(Number(goodRecord.id));
  }
});

// ---- Group 7: root_watch signed @-offset mem-hop, null stack, breakpoints[0] mode='x', >256 event stop drain ----

test('Wave4 #7a: root_watch_model supports signed @-offset mem hops, guards null stack, and breakpoints[0] promotion defaults mode to x', async () => {
  // Signed negative hop: @@x0+0x10@-0x8:4
  // Stack at 0x1000..0x1030:
  //   *(0x1000 + 0x10) = 0x1020
  //   0x1020 - 0x8 = 0x1018 -> *(0x1018) = 0x1028
  //   bytes at 0x1028..0x102c = 0xde 0xad 0xbe 0xef
  const stackBuf = Buffer.alloc(48);
  stackBuf.writeBigUInt64LE(0x1020n, 0x10);
  stackBuf.writeBigUInt64LE(0x1028n, 0x18);
  Buffer.from('deadbeef', 'hex').copy(stackBuf, 0x28);

  const projSigned = projectRootSample(
    {
      seq: 1,
      ip: '0x4000',
      regs: ['0x1000'],
      stack: { addr: '0x1000', requested: 48, got: 48, hex: stackBuf.toString('hex') },
      mem: [{ spec: '@@x0+0x10@-0x8:4', addr: '0x9000', hex: '00000000' }],
    },
    {},
  );
  assert.equal(projSigned.mem[0].source, 'kernel-stack-sample');
  assert.equal(projSigned.mem[0].snapshotConsistent, true);
  assert.equal(projSigned.mem[0].addr, '0x1028');
  assert.equal(projSigned.mem[0].hex, 'deadbeef');

  // Null / absent stack must NOT throw TypeError
  const projNullStack = projectRootSample(
    {
      seq: 2,
      ip: '0x4004',
      regs: ['0x1000'],
      stack: null,
      mem: [{ spec: '@@x0+0x10@-0x8:4', addr: '0x9000', hex: 'cafebabe', source: 'ebpf-uprobe-in-kernel', snapshotConsistent: true }],
    },
    { registers: true },
  );
  assert.equal(projNullStack.stack, null);
  assert.equal(projNullStack.mem[0].hex, 'cafebabe');

  // breakpoints[0] promotion with omitted mode defaults to 'x' (NOT perf default 'w'!)
  const promoted = await resolveRootWatchAddresses('s1', {
    backend: 'perf',
    tid: 42,
    breakpoints: [{ addr: '0x70001004' }, { addr: '0x70001008' }],
  });
  assert.equal(promoted.addr, '0x70001004');
  assert.equal(promoted.mode, 'x');
  const norm = normalizeRootWatch(promoted);
  assert.equal(norm.mode, 'x');
  assert.equal(norm.width, 4);
  assert.deepEqual(norm.breakpoints, ['bp=0x70001008:4:x']);
});

test('Wave4 #7b: stopDeviceRootWatch drains >256 events completely instead of stopping at 32 pages', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave4-rw-drain-'));
  const target: RuntimeAgentTarget = {
    deviceId: '00000000-0000-4000-8000-000000000077',
    bootId: '00000000-0000-4000-8000-000000000078',
    agentInstanceId: 'e'.repeat(32),
    package: 'com.adh.rwdrain',
    process: 'com.adh.rwdrain',
    pid: 77,
    uid: 10077,
    starttimeTicks: '777',
  };
  const totalEvents = 400; // 50 pages of 8 events (> 32-page live tick cap = 256!)
  const runId = '77777777-7777-4777-8777-777777777777';
  const methods = {
    'agent.routes': 'read', 'device.state': 'read', 'agent.controller.status': 'read',
    'agent.controller.claim': 'write', 'agent.controller.renew': 'write',
    'rootWatch.start': 'write', 'rootWatch.stop': 'write',
    'rootWatch.authorize': 'read', 'rootWatch.read': 'read',
  };
  let revision = 0, connections = 0, stopped = false;

  function makeConn(plane: 'control' | 'data'): AdbConnection {
    let stream: Duplex;
    stream = new Duplex({
      read() {},
      write(buffer, _enc, done) {
        const f = JSON.parse(buffer.subarray(4).toString());
        done();
        const emit = (result: any) => queueMicrotask(() => stream.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: true, result })));
        const rt = (value: any) => ({ target, response: { t: 'cmdResult', id: 'rw-drain', ok: true, ...value } });
        const wr = (value: any) => emit({ state: 'succeeded', stateRevision: ++revision, result: value });
        if (plane === 'data') {
          const after = Number(f.params.afterSeq);
          const lim = Number(f.params.limit);
          // Only release full backlog once stopped (simulates fast burst before stop)
          const avail = stopped ? totalEvents : 0;
          const events = [];
          for (let s = after + 1; s <= Math.min(avail, after + lim); s++) {
            events.push({ seq: s, ip: '0x4000', tid: 77, regs: ['0x1'], stack: null });
          }
          const nextSeq = events.length ? events[events.length - 1].seq : after;
          emit({ id: runId, events, nextSeq, hasMore: nextSeq < avail, running: !stopped, complete: stopped && nextSeq === totalEvents });
          return;
        }
        if (f.method === 'agent.routes') emit({ routes: [{ target, readOps: [], controller: { protocol: 'adh.controller/1', controlledOps: [] } }] });
        else if (f.method === 'device.state') emit({ stateRevision: revision });
        else if (f.method === 'agent.controller.status') emit(rt({ controller: { controllerVersion: '0', resourceVersion: '0' } }));
        else if (f.method === 'agent.controller.claim') wr(rt({ controller: { handle: 'a'.repeat(64), epoch: '1', controllerVersion: '1', renewalVersion: '0', expiresInMs: 60000 } }));
        else if (f.method === 'rootWatch.start') wr({ id: runId, target, running: true, complete: false });
        else if (f.method === 'rootWatch.authorize') emit({ dataTicket: 'b'.repeat(64), expiresInMs: 30000, maxBytes: 16777216 });
        else if (f.method === 'rootWatch.stop') { stopped = true; wr({ id: runId, running: false }); }
        else throw new Error(`unexpected ${f.method}`);
      },
    });
    const rpc = new DeviceRpcClient(stream);
    return {
      id: `rw-drain-${plane}`,
      transport: 'adb',
      serial: 'rw-drain-phone',
      port: 0,
      peer: {
        protocol: DEVICE_PROTOCOL,
        ...target,
        daemonInstanceId: '00000000-0000-4000-8000-000000000079',
        identityFingerprint: 'f'.repeat(64),
        info: {},
        capabilities: { methods },
      },
      rpc,
      close: async () => { rpc.close(); return { removed: true, confirmed: true }; },
    };
  }

  const base = makeConn('control');
  const adapter = new AdbDeviceTransport(async () => { throw new Error('no adb'); });
  adapter.connect = async () => (++connections === 1 ? base : makeConn('data'));
  const devices = new Devices(join(root, 'devices.json'), adapter);
  await devices.connect(base.serial);
  setDevicesForTests(devices);
  let sid = '';
  try {
    const [session] = await refreshRuntimeSessions(target.package, base);
    sid = session.sessionId;
    const exec = (args: Record<string, any>, fn: () => Promise<any>) => {
      const spec = describeTool('root_watch', args);
      const resource = getOperations().resource(spec);
      const snap = getOperations().snapshot(resource);
      return executeManaged(
        spec,
        { ...args, _operation: { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch } },
        { role: 'ai', id: 'wave4-rw', source: 'test' },
        fn,
      );
    };
    const startArgs = { action: 'start', session: sid, backend: 'ebpf_uprobe', addr: '0x4000', mode: 'x', durationMs: 5000, maxEvents: 1024 };
    const started = await exec(startArgs, () => startDeviceRootWatch(session, startArgs, root));
    const stopRes = await exec({ action: 'stop', id: started.id }, () => stopDeviceRootWatch(started.id));
    assert.equal(stopRes.running, false);
    assert.equal(stopRes.hasMore, false);
    assert.equal(stopRes.complete, true);
    assert.equal(stopRes.committedSeq, totalEvents);
    assert.ok(typeof stopRes.sha256 === 'string' && stopRes.sha256.length === 64);
    const lines = readFileSync(started.output, 'utf8').trim().split('\n');
    assert.equal(lines.length, totalEvents);
  } finally {
    forgetRuntimeController(sid);
    sessions.delete(sid);
    await devices.closeAll();
    devices.close();
    rmSync(root, { recursive: true, force: true });
  }
});

// ---- Group 8: artifact_service preserves bulk_prepare error, fs_browse previewBytes:0 & artifact size, /api/module/dump multi-page maps ----

test('Wave4 #8: bulk_prepare error preservation, fs_read previewBytes:0 + artifact size integrity, and POST /api/module/dump multi-page maps', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave4-g8-'));
  const target: RuntimeAgentTarget = {
    deviceId: '00000000-0000-4000-8000-000000000088',
    bootId: '00000000-0000-4000-8000-000000000089',
    agentInstanceId: 'c'.repeat(32),
    package: 'com.adh.wave4g8',
    process: 'com.adh.wave4g8',
    pid: 88,
    uid: 10088,
    starttimeTicks: '888',
  };
  const bigFile = Buffer.alloc(100_000, 0x41); // 100 KB > 64 KB preview cap
  const bigSha = createHash('sha256').update(bigFile).digest('hex');
  const transferId = '9'.repeat(64);
  // Minimal valid 64-bit ELF in memory on page 2 of maps for /api/module/dump!
  const fakeElf = Buffer.alloc(4096);
  fakeElf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0); // ELF64 LE
  fakeElf.writeUInt16LE(3, 16); // ET_DYN
  fakeElf.writeUInt16LE(183, 18); // EM_AARCH64
  fakeElf.writeUInt32LE(1, 20);
  fakeElf.writeBigUInt64LE(64n, 32); // e_phoff
  fakeElf.writeUInt16LE(56, 54); // e_phentsize
  fakeElf.writeUInt16LE(1, 56); // e_phnum
  // PT_LOAD at offset 64: p_type=1, p_flags=5, p_offset=0, p_vaddr=0, p_paddr=0, p_filesz=4096, p_memsz=4096, p_align=4096
  fakeElf.writeUInt32LE(1, 64);
  fakeElf.writeUInt32LE(5, 68);
  fakeElf.writeBigUInt64LE(0n, 72);
  fakeElf.writeBigUInt64LE(0n, 80);
  fakeElf.writeBigUInt64LE(0n, 88);
  fakeElf.writeBigUInt64LE(4096n, 96);
  fakeElf.writeBigUInt64LE(4096n, 104);
  fakeElf.writeBigUInt64LE(4096n, 112);
  const elfSha = createHash('sha256').update(fakeElf).digest('hex');

  const methods = {
    'agent.routes': 'read', 'device.state': 'read', 'agent.request.read': 'read',
    'agent.controller.status': 'read', 'agent.controller.claim': 'write',
    'agent.controller.renew': 'write', 'agent.request.write': 'write',
    'agent.bulk.authorize': 'read', 'agent.bulk.read': 'read',
  };
  const controller = { protocol: 'adh.controller/1', controlledOps: ['bulk_prepare', 'bulk_release'] };
  let revision = 0, connections = 0, mapsCalls = 0;

  function makeConn(data: boolean): AdbConnection {
    let stream: Duplex;
    stream = new Duplex({
      read() {},
      write(buffer, _enc, done) {
        const f = JSON.parse(buffer.subarray(4).toString());
        done();
        const reply = (result: any) => queueMicrotask(() => stream.push(deviceFrame({ protocol: DEVICE_PROTOCOL, id: f.id, ok: true, result })));
        const rt = (value: any) => ({ target, response: { t: 'cmdResult', id: 'g8-rt', ok: true, ...value } });
        if (!data) {
          if (f.method === 'agent.routes') reply({ routes: [{ target, readOps: ['maps', 'read', 'read_file'], controller, bulk: { protocol: 'adh.bulk/1', sources: ['memory', 'file'] }, limits: { maxRequestBytes: 65536 } }] });
          else if (f.method === 'device.state') reply({ stateRevision: revision });
          else if (f.method === 'agent.controller.status') reply(rt({ controller: { controllerVersion: '0', resourceVersion: '0', state: 'unowned' } }));
          else if (f.method === 'agent.controller.claim') reply({ state: 'succeeded', stateRevision: ++revision, result: rt({ controller: { handle: 'a'.repeat(64), epoch: '1', controllerVersion: '1', renewalVersion: '0', expiresInMs: 60000 } }) });
          else if (f.method === 'agent.bulk.authorize') reply({ target, dataTicket: 'd'.repeat(64), expiresInMs: 30000, maxBytes: 16777216 });
          else if (f.method === 'agent.request.read') {
            if (f.params.op === 'maps') {
              mapsCalls++;
              const off = Number(f.params.args?.offset ?? 0);
              if (off === 0) {
                reply(rt({
                  op: 'maps',
                  regions: [{ start: '10000000', end: '10001000', perms: 'r-xp', offset: '0', path: '/system/lib64/libpage1.so' }],
                  hasMore: true,
                  nextOffset: 1,
                }));
              } else {
                reply(rt({
                  op: 'maps',
                  regions: [{ start: '20000000', end: '20001000', perms: 'r-xp', offset: '0', path: '/data/app/libpage2_target.so' }],
                  hasMore: false,
                }));
              }
            } else {
              reply(rt({ op: f.params.op }));
            }
          } else if (f.method === 'agent.request.write') {
            if (f.params.op === 'bulk_prepare') {
              const p = f.params.args?.path;
              if (p === '/forbidden.bin') {
                reply({ state: 'succeeded', stateRevision: ++revision, result: rt({ operation: { state: 'succeeded', response: { ok: false, error: 'open errno 13 (Permission denied)' } } }) });
              } else {
                reply({ state: 'succeeded', stateRevision: ++revision, result: rt({ operation: { state: 'succeeded', response: { ok: true, source: 'file', transferId, size: String(bigFile.length) } } }) });
              }
            } else if (f.params.op === 'bulk_release') {
              reply({ state: 'succeeded', stateRevision: ++revision, result: rt({ operation: { state: 'succeeded', response: { ok: true, released: true } } }) });
            } else {
              throw new Error(`unexpected write ${f.params.op}`);
            }
          } else throw new Error(`unexpected ${f.method}`);
        } else {
          const p = f.params;
          if (p.source === 'file') {
            const off = Number(p.offset);
            const slice = bigFile.subarray(off, off + p.size);
            reply(rt({ op: 'bulk_read', source: 'file', transferId, offset: p.offset, nextOffset: String(off + slice.length), totalBytes: String(bigFile.length), read: slice.length, b64: slice.toString('base64'), complete: true }));
          } else if (p.source === 'memory') {
            const off = Number(BigInt('0x' + p.addr) - 0x20000000n);
            const slice = fakeElf.subarray(off, off + p.size);
            reply(rt({ op: 'bulk_read', source: 'memory', b64: slice.toString('base64'), read: slice.length, complete: slice.length === p.size }));
          } else throw new Error(`unexpected bulk source ${p.source}`);
        }
      },
    });
    const rpc = new DeviceRpcClient(stream);
    return {
      id: data ? 'g8-data' : 'g8-control',
      transport: 'adb',
      serial: 'g8-phone',
      port: 0,
      peer: {
        protocol: DEVICE_PROTOCOL,
        ...target,
        daemonInstanceId: '00000000-0000-4000-8000-000000000090',
        identityFingerprint: 'f'.repeat(64),
        info: {},
        capabilities: { methods },
      },
      rpc,
      close: async () => { rpc.close(); return { removed: true, confirmed: true }; },
    };
  }

  // 8b-preview: previewBytes: 0 must produce empty textPreview (not 2048!)
  const previewZero = await readDeviceFile('any-legacy', '/hello.txt', { previewBytes: 0 }, {
    send: async () => ({ ok: true, path: '/hello.txt', size: 11, fsize: 11, truncated: false, b64: Buffer.from('hello world').toString('base64') }),
  });
  assert.equal(previewZero.textPreview, '');

  const base = makeConn(false);
  const adapter = new AdbDeviceTransport(async () => { throw new Error('no adb'); });
  adapter.connect = async () => (++connections === 1 ? base : makeConn('data' as any));
  const devices = new Devices(join(root, 'devices.json'), adapter);
  await devices.connect(base.serial);
  setDevicesForTests(devices);
  let sid = '';
  try {
    const [session] = await refreshRuntimeSessions(target.package, base);
    sid = session.sessionId;
    invalidateMapsCache(sid);
    const exec = async <T>(name: string, fn: () => Promise<T>) => {
      const s = getOperations().snapshot(targetResource(sid));
      return executeManaged(
        { name, mode: 'write', session: sid },
        { session: sid, _operation: { expectedRevision: s.revision, controlEpoch: s.epoch, hostEpoch: s.hostEpoch } },
        { role: 'ai', id: 'g8-ai', source: 'test' },
        fn,
      );
    };

    // 8a. bulk_prepare error is preserved instead of opaque 'invalid prepared file identity'
    const prepErr = await exec('fs_read', () => downloadRuntimeFile(sid, '/forbidden.bin'));
    assert.equal(prepErr.ok, false);
    assert.match(String(prepErr.error), /Permission denied/);

    // 8b. readRuntimeFileArtifact honors previewBytes:0 AND keeps full artifact size/bytes (100,000, not 65,536!)
    const artRes = await exec('fs_read', () => readDeviceFile(sid, '/big.bin', { mode: 'artifact', previewBytes: 0 }));
    assert.equal(artRes.ok, true);
    assert.equal(artRes.textPreview, '');
    assert.equal(artRes.size, 100_000);
    assert.equal(artRes.bytes, 100_000);
    assert.equal(artRes.previewBytes, 65_536);

    // 8c. POST /api/module/dump finds module on page 2 of maps via fetchAllMaps(sid)!
    const server = http.createServer((req, res) => {
      handleHttp(req, res).catch((e) => { res.writeHead(500); res.end(JSON.stringify({ error: String(e) })); });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    try {
      const port = (server.address() as import('node:net').AddressInfo).port;
      const resp = await fetch(`http://127.0.0.1:${port}/api/module/dump`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ session: sid, name: 'libpage2_target.so' }),
      });
      const body = await resp.json() as any;
      assert.equal(resp.status, 200, JSON.stringify(body));
      assert.equal(body.module, 'libpage2_target.so');
      assert.equal(body.sha256, elfSha);
      assert.ok(mapsCalls >= 2, `expected multi-page maps fetch (>=2 calls), got ${mapsCalls}`);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
    }
  } finally {
    forgetRuntimeController(sid);
    sessions.delete(sid);
    dumps.delete(bigSha);
    dumps.delete(elfSha);
    invalidateMapsCache(sid);
    await devices.closeAll();
    devices.close();
    rmSync(root, { recursive: true, force: true });
  }
});

after(() => {
  getOperations().close();
});
