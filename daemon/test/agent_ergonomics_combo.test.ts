import test from 'node:test';
import assert from 'node:assert/strict';
import { readMemoryChain } from '../src/memory.ts';
import { describeTool } from '../src/operation_registry.ts';
import { handleMcp } from '../src/mcp.ts';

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

test('readMemoryChain resolves module+offset, strips ARM64 TBI tags, decodes window, and stops cleanly on NULL', async () => {
  const ptr1 = Buffer.alloc(8);
  ptr1.writeBigUInt64LE(0xb400007200002000n, 0); // TBI tag 0xb4 -> 0x7200002000
  const ptr2 = Buffer.alloc(8);
  ptr2.writeBigUInt64LE(0x7200003000n, 0);
  const payload = Buffer.from('ADH_CHAIN_OK\x00\x01\x02\x03', 'binary');
  const nullPtr = Buffer.alloc(8);
  nullPtr.writeBigUInt64LE(0n, 0);

  const mem = new Map<string, Buffer>([
    ['0x7100001010', ptr1],
    ['0x7200002020', ptr2],
    ['0x7200003000', payload],
    ['0x7300000000', nullPtr],
  ]);

  const fakeCmd = async (op: string, args: Record<string, unknown> = {}) => {
    if (op === 'maps') {
      return {
        ok: true,
        regions: [
          { start: '7100000000', end: '7100100000', perms: 'r-xp', path: '/data/app/libdemo.so' },
        ],
      };
    }
    if (op === 'read') {
      const key = String(args.addr).toLowerCase();
      const buf = mem.get(key);
      if (!buf) return { ok: false, error: 'unmapped' };
      return { ok: true, b64: buf.subarray(0, Number(args.size)).toString('base64'), via: 'direct' };
    }
    throw new Error(`unexpected op ${op}`);
  };

  const ok = await readMemoryChain(
    'sess-1',
    { addr: 'libdemo.so+0x1000', offsets: ['0x10', 0x20], size: 16 },
    fakeCmd,
  );
  assert.equal(ok.ok, true);
  assert.equal(ok.moduleResolution.module, 'libdemo.so');
  assert.equal(ok.hops.length, 2);
  assert.equal(ok.hops[0].tbiStripped, true);
  assert.equal(ok.hops[0].resolvedPtr, '0x7200002000');
  assert.equal(ok.finalAddress, '0x7200003000');
  assert.equal(ok.decoded.cString, 'ADH_CHAIN_OK');
  assert.equal(ok.bytesRead, 16);

  const stopped = await readMemoryChain(
    'sess-1',
    { addr: '0x7300000000', offsets: [0], size: 16 },
    fakeCmd,
  );
  assert.equal(stopped.ok, false);
  assert.equal(stopped.code, 'NULL_POINTER');
  assert.equal(stopped.stoppedAtHop, 0);
  assert.equal(stopped.hops.length, 1);
});

test('batch_ops classifies read-only batches as read and mutating batches as write', async () => {
  const readSpec = describeTool('batch_ops', {
    steps: [
      { tool: 'process_list', arguments: {} },
      { tool: 'dumps_list', arguments: {} },
    ],
  });
  assert.equal(readSpec.mode, 'read');

  const writeSpec = describeTool('batch_ops', {
    session: 'sess-1',
    steps: [
      { tool: 'process_list', arguments: {} },
      { tool: 'memory_write', arguments: { addr: '0x1000', hex: '41' } },
    ],
  });
  assert.equal(writeSpec.mode, 'write');

  // Execute a pure read batch through handleMcp without needing _operation CAS tokens.
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 10,
    method: 'tools/call',
    params: {
      name: 'batch_ops',
      arguments: {
        steps: [
          { tool: 'dumps_list', arguments: {} },
          { tool: 'crypto_identify', arguments: {} },
        ],
      },
    },
  });
  assert.notEqual(res.result.isError, true);
  const body = JSON.parse(res.result.content[0].text);
  assert.equal(body.ok, true);
  assert.equal(body.succeeded, 2);
  assert.equal(body.failed, 0);
});

test('handleMcp suggests similarTools on unknown tool names', async () => {
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'memory_chain', arguments: {} },
  });
  assert.equal(res.error.code, -32602);
  assert.match(res.error.message, /similar:/);
  assert.ok(Array.isArray(res.error.data?.similarTools));
  assert.ok(res.error.data.similarTools.includes('memory_read_chain'));
});

test('script_eval enforces write confirmation, code size limits, and P1 write classification', async () => {
  const { sessions } = await import('../src/session_store.ts');
  const spec = describeTool('script_eval', { session: 'sess-script-test', code: '1 + 1' });
  assert.equal(spec.mode, 'write');

  sessions.set('sess-script-test', {
    sessionId: 'sess-script-test', package: 'com.example.fixture', process: 'com.example.fixture',
    pid: 99, uid: 10001, starttimeTicks: '999', online: true,
  } as any);
  try {
    // Calling without _operation fails closed with CONTROL_REQUIRED (P1 gate preserved).
    const unguarded = await invokeMcp({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: { name: 'script_eval', arguments: { session: 'sess-script-test', code: '1 + 1' } },
    });
    assert.equal(unguarded.result.isError, true);
    const unguardedBody = JSON.parse(unguarded.result.content[0].text);
    assert.equal(unguardedBody.code, 'CONTROL_REQUIRED');
  } finally {
    sessions.delete('sess-script-test');
  }

  // Verify MCP_MAP handler enforces allowWrite+confirm and empty code guards directly.
  const { MCP_MAP } = await import('../src/mcp.ts');
  const tool = MCP_MAP.get('script_eval')!;
  await assert.rejects(() => tool.handler({ session: 'sess-script-test', code: '   ' }), /non-empty code/);
  await assert.rejects(
    () => tool.handler({ session: 'sess-script-test', code: 'adh.mem.writeHex("0x1000","41")', allowWrite: true }),
    /confirm:true/,
  );
  await assert.rejects(
    () => tool.handler({ session: 'sess-script-test', code: 'x'.repeat(70000) }),
    /64 KiB/,
  );
});

