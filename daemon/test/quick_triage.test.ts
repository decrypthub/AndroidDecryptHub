import test from 'node:test';
import assert from 'node:assert/strict';
import { buildQuickTriage } from '../src/quick_triage.ts';
import { errorHint, errorPayload } from '../src/error_codes.ts';
import { handleMcp, MCP_TOOLS } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';
import { captures } from '../src/capture_store.ts';
import { dumps } from '../src/artifact_store.ts';
import { describeTool } from '../src/operation_registry.ts';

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

test('quick_triage is classified as pure read and returns discover/connect guidance when idle', async () => {
  assert.equal(describeTool('quick_triage', {}).mode, 'read');
  const res = await invokeMcp({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'quick_triage', arguments: {} },
  });
  const payload = JSON.parse(res.result.content[0].text);
  assert.equal(payload.ok, true);
  assert.equal(payload.readOnly, true);
  assert.equal(payload.host.mcpTools, MCP_TOOLS.length);
  assert.ok(payload.recommendedNextSteps.some((s: any) => s.tool === 'devices' && s.arguments.transport === 'adb'));
  assert.ok(payload.recommendedNextSteps.some((s: any) => s.tool === 'devices' && s.arguments.transport === 'lan'));
});

test('quick_triage focuses on an explicit online session and surfaces artifacts', () => {
  const sid = 'r_test_triage_session_0001';
  const prevSession = sessions.get(sid);
  const sha = 'a'.repeat(64);
  const prevDump = dumps.get(sha);
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.example.triage',
    process: 'com.example.triage',
    pid: 4321,
    online: true,
    agentVer: '3.1.0',
    entry: 'device-runtime',
    connectedAt: Date.now(),
    lastSeen: Date.now(),
  } as any);
  dumps.set(sha, {
    sha256: sha,
    size: 4096,
    source: 'classes.dex',
    addr: '0x70000000',
    tag: 'dex',
    sessionId: sid,
    package: 'com.example.triage',
    capturedAt: Date.now(),
    path: '/tmp/classes.dex',
    kind: 'dex',
  });
  try {
    const out = buildQuickTriage({ session: sid }, MCP_TOOLS.length);
    assert.equal(out.sessions.selected?.sessionId, sid);
    assert.equal(out.artifacts.total, 1);
    assert.equal(out.sessions.versionMismatches?.length, 1);
    assert.equal(out.sessions.versionMismatches?.[0]?.agentVer, '3.1.0');
    assert.ok(out.host.warnings?.some((w) => w.includes('3.1.0')));
    assert.ok(out.recommendedNextSteps.some((s) => s.tool === 'maps_query' && s.arguments.session === sid));
    assert.ok(out.recommendedNextSteps.some((s) => s.tool === 'capture_controls' && s.arguments.action === 'observe'));
  } finally {
    if (prevSession) sessions.set(sid, prevSession);
    else sessions.delete(sid);
    if (prevDump) dumps.set(sha, prevDump);
    else dumps.delete(sha);
  }
});

test('quick_triage buckets captures by their category field', () => {
  const sid = 'r_test_triage_cat_0001';
  const prevSession = sessions.get(sid);
  const cap: any = { id: 900001, sessionId: sid, source: 'native', func: 'EVP_EncryptUpdate', algo: 'AES', op: 'encrypt',
    category: 'crypto', inl: 1, tid: 1, tsNs: 1, ts: 1, hex: '41', preview: 'A', package: 'com.example.triage' };
  sessions.set(sid, { sessionId: sid, package: 'com.example.triage', process: 'com.example.triage', pid: 4322, online: true,
    agentVer: '3.6.0', entry: 'device-runtime', connectedAt: Date.now(), lastSeen: Date.now() } as any);
  captures.push(cap);
  try {
    const out = buildQuickTriage({ session: sid }, MCP_TOOLS.length);
    assert.equal(out.captures.byCategory.crypto, 1);
    assert.equal(out.captures.byCategory.other, undefined);
  } finally {
    const i = captures.indexOf(cap); if (i >= 0) captures.splice(i, 1);
    if (prevSession) sessions.set(sid, prevSession); else sessions.delete(sid);
  }
});

test('errorHint gives actionable recovery hints for common AI pitfalls', () => {
  assert.match(errorHint('CONTROL_REQUIRED') ?? '', /operations\(action="snapshot"/);
  assert.match(errorHint('UNSUPPORTED_TRANSPORT') ?? '', /transport="adb"/);
  assert.match(errorHint('NO_SESSION') ?? '', /quick_triage/);
  assert.match(errorPayload(new Error('no online agent')).hint ?? '', /quick_triage/);
});
