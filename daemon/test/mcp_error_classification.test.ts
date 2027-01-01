import test from 'node:test';
import assert from 'node:assert/strict';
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

test('MCP read-tool errors keep the classified failure code and hint instead of OPERATION_FAILED', async () => {
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'memory_disasm', arguments: { addr: '0x1000', size: 4 } },
  });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.code, 'NO_SESSION');
  assert.equal(payload.error, 'no session');
  assert.match(payload.hint, /quick_triage/);
});

test('explicit business error codes still take precedence over message classification', async () => {
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'root_watch', arguments: { action: 'status' } },
  });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.code, 'INVALID_ARGUMENT');
  assert.match(payload.error, /requires id/);
});

test('batch_ops inner step failures keep the classified failure code', async () => {
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'batch_ops',
      arguments: { steps: [{ tool: 'memory_disasm', arguments: { addr: '0x1000', size: 4 } }] },
    },
  });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.failed, 1);
  assert.equal(payload.results[0].tool, 'memory_disasm');
  assert.equal(payload.results[0].ok, false);
  assert.equal(payload.results[0].code, 'NO_SESSION');
  assert.equal(payload.results[0].error, 'no session');
});
