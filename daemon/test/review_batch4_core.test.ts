import test from 'node:test';
import assert from 'node:assert/strict';
import { handleMcp } from '../src/mcp.ts';
import { captures } from '../src/capture_store.ts';
import { withDeviceScope } from '../src/agent_scope.ts';

function mcpCall(body: Record<string, unknown>) {
  return new Promise<any>((resolve) => {
    let raw = '';
    const res: any = {
      writeHead() {},
      end(chunk?: string) { if (chunk) raw += chunk; resolve(raw ? JSON.parse(raw) : null); },
    };
    void handleMcp(JSON.stringify(body), res);
  });
}

function netCapture(id: number, serial: string, pkg: string, request: string) {
  const buf = Buffer.from(request, 'latin1');
  return {
    id, sessionId: `sess-${serial}`, source: 'native', func: 'SSL_write', algo: 'TLS', op: 'write', category: 'net',
    inl: buf.length, tid: 1, tsNs: id, ts: id, hex: buf.toString('hex'), preview: '', package: pkg, conn: '0x1',
    deviceBinding: { serial, package: pkg },
  } as any;
}

test('L4: MCP capture read tools honor device/package scope filters', async () => {
  const a = netCapture(990101, 'deviceA', 'com.a', 'GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n');
  const b = netCapture(990102, 'deviceB', 'com.b', 'GET /b HTTP/1.1\r\nHost: b.example\r\n\r\n');
  captures.push(a, b);
  try {
    // capture_detail: out-of-scope capture id is not found, in-scope works.
    const denied = await withDeviceScope({ serial: 'deviceA' }, () =>
      mcpCall({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'capture_detail', arguments: { id: b.id } } }));
    assert.equal(denied.result.isError, true);
    const allowed = await withDeviceScope({ serial: 'deviceA' }, () =>
      mcpCall({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'capture_detail', arguments: { id: a.id } } }));
    const detail = JSON.parse(allowed.result.content[0].text);
    assert.equal(detail.id, a.id);

    // http_exchanges: only the in-scope device's request appears.
    const exchanges = await withDeviceScope({ serial: 'deviceA' }, () =>
      mcpCall({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'http_exchanges', arguments: { summary: true } } }));
    const exText = exchanges.result.content[0].text;
    assert.match(exText, /a\.example/);
    assert.doesNotMatch(exText, /b\.example/);

    // live_captures: device+package scoped; B is excluded.
    const live = await withDeviceScope({ serial: 'deviceA', package: 'com.a' }, () =>
      mcpCall({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'live_captures', arguments: {} } }));
    const liveText = live.result.content[0].text;
    assert.match(liveText, new RegExp(String(a.id)));
    assert.doesNotMatch(liveText, new RegExp(String(b.id)));
  } finally {
    for (const c of [a, b]) { const i = captures.indexOf(c); if (i >= 0) captures.splice(i, 1); }
  }
});
