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
