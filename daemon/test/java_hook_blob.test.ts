import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { projectCaptureRecords } from '../src/capture_service.ts';
import { captures } from '../src/capture_store.ts';
import { sessions } from '../src/session_store.ts';
import { dumps } from '../src/artifact_store.ts';
import {
  clearJavaHookBlobs,
  extractBlobIds,
  ingestJavaHookBlobChunk,
  readArtifactOrBlobSlice,
  resolveJavaHookBlob,
} from '../src/java_hook_blobs.ts';
import { emptyCaptureConfig, mergeCaptureConfigPatch } from '../src/capture_controls.ts';
import { MCP_TOOLS } from '../src/mcp.ts';

function tool(name: string) {
  const found = MCP_TOOLS.find((t) => t.name === name);
  assert.ok(found, `missing MCP tool: ${name}`);
  return found!;
}

test('JAVA_HOOK_BLOB reassembles multi-chunk byte[] into a persisted artifact without polluting captures', async () => {
  clearJavaHookBlobs();
  captures.splice(0);
  const sid = 'sess_blob_1';
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.spotify.music',
    process: 'com.spotify.music',
    pid: 4242,
    uid: 10200,
    starttimeTicks: '999',
    online: true,
    connectedAt: Date.now(),
    lastSeen: Date.now(),
  } as any);

  // Build a 16 KiB payload (larger than the 2048B preview cap and split across 2 chunks)
  const payload = Buffer.alloc(16384);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 31 + 7) & 0xff;
  const expectedSha = createHash('sha256').update(payload).digest('hex');
  const chunk0 = payload.subarray(0, 12288);
  const chunk1 = payload.subarray(12288);
  const blobId = 'jb_7_1';

  // Emit chunks in reverse order + JAVA_HOOK event referencing the blob
  const hookEvent = JSON.stringify({
    hookId: 7,
    target: 'com.spotify.transport.Transport.callStream',
    arg: `0=/spclient/v1/stream, 1=${payload.subarray(0, 16).toString('hex')}...(16384B, blob=${blobId})`,
    ret: 'true',
    error: '',
  });
  projectCaptureRecords(sid, {
    jcaptures: [],
    captures: [
      { func: 'JAVA_HOOK_BLOB', path: `${blobId}|1|2|16384|16384|7`, hex: chunk1.toString('hex'), inl: chunk1.length, tid: 11, tsNs: 100 },
      { func: 'JAVA_HOOK_BLOB', path: `${blobId}|0|2|16384|16384|7`, hex: chunk0.toString('hex'), inl: chunk0.length, tid: 11, tsNs: 101 },
      { func: 'JAVA_HOOK', path: '', hex: Buffer.from(hookEvent, 'utf8').toString('hex'), inl: Buffer.byteLength(hookEvent), tid: 11, tsNs: 102 },
    ],
  }, Date.now());

  // Only the JAVA_HOOK record is visible in captures[] — blob chunks are reassembled out-of-band.
  assert.equal(captures.length, 1);
  assert.equal(captures[0].func, 'JAVA_HOOK');
  assert.deepEqual(extractBlobIds(hookEvent), [blobId]);

  const resolved = await resolveJavaHookBlob(blobId);
  assert.ok(resolved);
  assert.equal(resolved!.complete, true);
  assert.equal(resolved!.truncated, false);
  assert.equal(resolved!.totalBytes, 16384);
  assert.equal(resolved!.size, 16384);
  assert.equal(resolved!.sha256, expectedSha);
  assert.ok(dumps.has(expectedSha), 'assembled blob must be persisted in dumps store');

  // capture_detail attaches blob metadata by default, and supports bounded slice inline
  const detail = await tool('capture_detail').handler({ id: captures[0].id });
  assert.equal(detail.blobs.length, 1);
  assert.equal(detail.blobs[0].blobId, blobId);
  assert.equal(detail.blobs[0].sha256, expectedSha);
  assert.equal(detail.blobs[0].complete, true);
  assert.equal(detail.blobs[0].slice, undefined);

  const detailWithSlice = await tool('capture_detail').handler({
    id: captures[0].id,
    includeBlobs: true,
    blobOffset: 2048,
    blobLimit: 64,
    blobFormat: 'hex',
  });
  assert.equal(detailWithSlice.blobs[0].slice.offset, 2048);
  assert.equal(detailWithSlice.blobs[0].slice.length, 64);
  assert.equal(detailWithSlice.blobs[0].slice.more, true);
  assert.equal(detailWithSlice.blobs[0].slice.data, payload.subarray(2048, 2112).toString('hex'));

  // artifact_read works by blobId AND by sha256, even after memory cache clear
  const byBlob = await tool('artifact_read').handler({ blobId, offset: 0, limit: 16384, format: 'base64' });
  assert.equal(byBlob.ok, true);
  assert.equal(byBlob.more, false);
  assert.equal(Buffer.from(byBlob.data, 'base64').equals(payload), true);

  clearJavaHookBlobs();
  const afterEvict = await readArtifactOrBlobSlice({ blobId }, { offset: 12280, limit: 32, format: 'hex' });
  assert.equal(afterEvict.sha256, expectedSha);
  assert.equal(afterEvict.data, payload.subarray(12280, 12312).toString('hex'));

  const bySha = await tool('artifact_read').handler({ sha: expectedSha, offset: 0, limit: 32, format: 'hex' });
  assert.equal(bySha.data, payload.subarray(0, 32).toString('hex'));
});

test('JAVA_HOOK_BLOB stays honest on missing chunks and truncated oversized buffers', async () => {
  clearJavaHookBlobs();
  const partial = ingestJavaHookBlobChunk('s1', 'com.test', 'jb_2_1|0|3|30000|30000|2', 'aa'.repeat(100));
  assert.ok(partial);
  assert.equal(partial!.complete, false);
  assert.deepEqual(partial!.missingChunks, [1, 2]);

  const truncated = ingestJavaHookBlobChunk('s1', 'com.test', 'jb_2_2|0|1|500000|262144|2', 'bb'.repeat(128));
  assert.ok(truncated);
  assert.equal(truncated!.truncated, true);
  assert.equal(truncated!.complete, false);
  const resolved = await resolveJavaHookBlob('jb_2_2');
  assert.equal(resolved!.truncated, true);
  assert.equal(resolved!.complete, false);
});

test('JAVA_HOOK hookId is lifted at ingest and live_captures filters both new and legacy JAVA_HOOK records by hookId', async () => {
  clearJavaHookBlobs();
  captures.splice(0);
  const sid = 'sess_hookid_filter';
  sessions.set(sid, {
    sessionId: sid,
    package: 'ai.x.grok',
    process: 'ai.x.grok',
    pid: 29161,
    uid: 10373,
    starttimeTicks: '25701993',
    online: true,
    connectedAt: Date.now(),
    lastSeen: Date.now(),
  } as any);

  const ev2 = JSON.stringify({ hookId: 2, target: 'rt0.e.send(java.lang.String)', arg: 'hello', ret: 'true', error: '' });
  const ev4 = JSON.stringify({ hookId: 4, target: 'ej.g.onMessage(java.lang.String)', arg: 'world', ret: 'null', error: '' });
  projectCaptureRecords(sid, {
    jcaptures: [],
    captures: [
      { func: 'JAVA_HOOK', path: '', hex: Buffer.from(ev2, 'utf8').toString('hex'), inl: ev2.length, tid: 1, tsNs: 10 },
      { func: 'JAVA_HOOK', path: '', hex: Buffer.from(ev4, 'utf8').toString('hex'), inl: ev4.length, tid: 1, tsNs: 11 },
    ],
  }, Date.now());

  // Also simulate a legacy persisted JAVA_HOOK record without pre-lifted hookId property.
  captures.push({
    id: 999999,
    sessionId: sid,
    package: 'ai.x.grok',
    source: 'native',
    category: 'system',
    func: 'JAVA_HOOK',
    algo: 'Java Hook',
    op: '方法调用',
    inl: ev4.length,
    tid: 1,
    tsNs: 12,
    ts: Date.now(),
    hex: Buffer.from(ev4, 'utf8').toString('hex'),
    preview: ev4.slice(0, 60),
  } as any);

  const filtered = await tool('live_captures').handler({ session: sid, hookId: 4, limit: 200 });
  assert.equal(filtered.total, 2);
  assert.equal(filtered.captures.length, 2);
  assert.equal(filtered.captures.every((c: any) => c.hookId === 4), true);
  assert.equal(filtered.runtimeOnline, true);
  assert.equal(typeof filtered.legacyTimerOn, 'boolean');
  assert.ok(filtered.hookStateNote);
});

test('long UTF-8 String JSON frame (3344B) is retrievable untruncated via capture_detail and artifact_read', async () => {
  clearJavaHookBlobs();
  captures.splice(0);
  const sid = 'sess_str_blob';
  sessions.set(sid, {
    sessionId: sid,
    package: 'ai.x.grok',
    process: 'ai.x.grok',
    pid: 29161,
    uid: 10373,
    starttimeTicks: '25701993',
    online: true,
    connectedAt: Date.now(),
    lastSeen: Date.now(),
  } as any);

  const fullFrame = JSON.stringify({
    session_id: '78fc2481-fc47-49e5-83e0-96f1609dede5',
    event: {
      type: 'response.create',
      castle_request_token: 'T'.repeat(3000),
      item: { x_grok: { input_chunks: [{ text: 'hello grok full message' }] } },
    },
  });
  const utf8 = Buffer.from(fullFrame, 'utf8');
  assert.ok(utf8.length > 3000);
  const blobId = 'jb_2_99';
  const hookJson = JSON.stringify({
    hookId: 2,
    target: 'rt0.e.send(java.lang.String)',
    arg: `${fullFrame.slice(0, 512)}...(${fullFrame.length} chars, ${utf8.length}B, blob=${blobId})`,
    ret: 'true',
    error: '',
  });
  projectCaptureRecords(sid, {
    jcaptures: [],
    captures: [
      { func: 'JAVA_HOOK_BLOB', path: `${blobId}|0|1|${utf8.length}|${utf8.length}|2`, hex: utf8.toString('hex'), inl: utf8.length, tid: 5, tsNs: 200 },
      { func: 'JAVA_HOOK', path: '', hex: Buffer.from(hookJson, 'utf8').toString('hex'), inl: Buffer.byteLength(hookJson), tid: 5, tsNs: 201 },
    ],
  }, Date.now());

  const detail = await tool('capture_detail').handler({ id: captures[0].id, includeBlobs: true, blobFormat: 'utf8' });
  assert.equal(detail.blobs.length, 1);
  assert.equal(detail.blobs[0].complete, true);
  assert.equal(detail.blobs[0].artifactPathScope, 'host-local');
  assert.equal(detail.blobs[0].readVia.tool, 'artifact_read');
  assert.equal(detail.blobs[0].readVia.arguments.blobId, blobId);
  assert.equal(detail.blobs[0].slice.data, fullFrame);
  assert.ok(detail.blobs[0].slice.data.includes('hello grok full message'));

  const lc = await tool('live_captures').handler({ session: sid, hookId: 2, includeText: true, limit: 10 });
  assert.equal(lc.total, 1);
  assert.equal(lc.captures[0].argTruncated, true);
  assert.deepEqual(lc.captures[0].blobIds, [blobId]);
});

test('mergeCaptureConfigPatch merges partial features/modules without dropping untouched keys and rejects unknown keys', () => {
  const base = emptyCaptureConfig();
  base.modules.crypto = 'libssl.so';
  const merged = mergeCaptureConfigPatch(base, {
    features: { tls: { enabled: true, methods: ['native.SSL_read', 'native.SSL_write'] } },
  });
  assert.equal(merged.features.tls.enabled, true);
  assert.deepEqual(merged.features.tls.methods, ['native.SSL_read', 'native.SSL_write']);
  assert.equal(merged.modules.crypto, 'libssl.so');
  assert.throws(() => mergeCaptureConfigPatch(base, { unknownKey: 1 }), /配置包含未知字段/);
});

test('artifact_read uses a ranged file read instead of loading a huge artifact into memory', async () => {
  const { mkdtempSync, openSync, writeSync, closeSync, truncateSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'adh-ranged-read-'));
  const path = join(dir, 'huge.bin');
  const size = 2 ** 40; // 1 TiB sparse file: readFile would fail/OOM, a ranged read is tiny
  const sha = 'a'.repeat(64);
  const marker = Buffer.from('ADH-RANGED-SLICE');
  const fd = openSync(path, 'w');
  try {
    truncateSync(path, size);
    writeSync(fd, marker, 0, marker.length, 4096);
  } finally {
    closeSync(fd);
  }
  dumps.set(sha, {
    sha256: sha, size, requestedSize: size, complete: true, source: 'test', addr: '',
    tag: '', sessionId: '', package: '', capturedAt: Date.now(), path, kind: 'bin',
  });
  try {
    const slice = await readArtifactOrBlobSlice({ sha }, { offset: 4096, limit: marker.length, format: 'utf8' });
    assert.equal(slice.size, size);
    assert.equal(slice.totalBytes, size);
    assert.equal(slice.offset, 4096);
    assert.equal(slice.length, marker.length);
    assert.equal(slice.nextOffset, 4096 + marker.length);
    assert.equal(slice.more, true);
    assert.equal(slice.data, marker.toString('utf8'));

    const pastEnd = await readArtifactOrBlobSlice({ sha }, { offset: size + 100, limit: 16, format: 'hex' });
    assert.equal(pastEnd.offset, size);
    assert.equal(pastEnd.length, 0);
    assert.equal(pastEnd.data, '');
    assert.equal(pastEnd.nextOffset, size);
    assert.equal(pastEnd.more, false);
  } finally {
    dumps.delete(sha);
    rmSync(dir, { recursive: true, force: true });
  }
});
