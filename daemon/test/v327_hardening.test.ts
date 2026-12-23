import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Operations } from '../src/operations.ts';
import { handleMcp } from '../src/mcp.ts';
import { executionContext } from '../src/execution_context.ts';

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

test('root_watch missing id returns INVALID_ARGUMENT instead of OPERATION_FAILED', async () => {
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'root_watch', arguments: { action: 'status' } },
  });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.code, 'INVALID_ARGUMENT');
  assert.match(payload.error, /requires id/);
});

test('devices reconcile without deviceId rejects with INVALID_ARGUMENT (never TypeError toLowerCase)', async () => {
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'devices', arguments: { action: 'reconcile', operationIds: ['nonexistent-op-id'] } },
  });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.code, 'INVALID_ARGUMENT');
  assert.doesNotMatch(String(payload.error), /toLowerCase/);
});

test('Operations.deviceSubOperations guards missing deviceId and getOperation resolves recorded child deviceOperationId', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adh-v327-ops-'));
  const ops = new Operations(dir, (s) => `target:${s}`);
  try {
    const devId = 'a007fefd-07e9-432f-975e-12d59458abf2';
    const snap = ops.snapshot('host');
    const op = await ops.execute(
      { name: 'devices', mode: 'write', deviceId: devId },
      { action: 'call', deviceId: devId },
      { role: 'ai', id: 'test', source: 'mcp' },
      { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch },
      async () => {
        const ctx = executionContext.getStore();
        const eid = ctx?.dispatched({
          kind: 'device',
          action: 'agent.request.write',
          deviceId: devId,
          deviceOperationId: 'child-op-123-d1',
          deviceTarget: { deviceId: devId, bootId: '00000000-0000-4000-8000-000000000001', daemonInstanceId: '00000000-0000-4000-8000-000000000002' },
        });
        ctx?.acknowledged(false, eid, false);
        return { ok: true };
      },
    );
    // Missing deviceId must throw INVALID_ARGUMENT, never TypeError
    assert.throws(
      () => ops.deviceSubOperations(op.id, undefined as unknown as string),
      (err: any) => err?.code === 'INVALID_ARGUMENT',
    );
    // inferDeviceIdForOperations returns the unique recorded deviceId
    assert.equal(ops.inferDeviceIdForOperations([op.id]), devId);
    // getOperation resolves exact recorded child deviceOperationId
    const byChild = ops.getOperation('child-op-123-d1');
    assert.equal(byChild.id, op.id);
    assert.equal(byChild.matchedByDeviceOperationId, 'child-op-123-d1');
    // Unrecorded child id still fails cleanly with OPERATION_NOT_FOUND
    assert.throws(
      () => ops.getOperation(`${op.id}-d99`),
      (err: any) => err?.code === 'OPERATION_NOT_FOUND',
    );
  } finally {
    ops.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
