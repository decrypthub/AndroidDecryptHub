import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { validateJavaCallArgs } from '../src/java_call_args.ts';
import {
  clearJavaHookBlobs,
  ingestJavaHookBlobChunk,
  readArtifactOrBlobSlice,
  resolveJavaHookBlob,
} from '../src/java_hook_blobs.ts';
import { normalizeRootWatch } from '../src/root_watch_model.ts';
import { Operations } from '../src/operations.ts';
import { responseForOperation } from '../src/operation_host.ts';
import { postResolveNextSteps, sessionFromTargetResource } from '../src/recovery_guide.ts';

test('java_call_args rejects $bytesHex for non-byte primitive and 2D arrays and reports primitive array error', () => {
  const r1 = validateJavaCallArgs({ params: 'int[]', args: [{ $bytesHex: '0102' }] });
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.match(r1.error, /non-byte array/);

  const r2 = validateJavaCallArgs({ params: 'java.lang.Object[][]', args: [{ $bytesHex: '0102' }] });
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.match(r2.error, /non-byte array/);

  const r3 = validateJavaCallArgs({ params: 'int[]', args: [[1, 2]] });
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.match(r3.error, /primitive array parameter is not marshalled/);

  const okBytes = validateJavaCallArgs({ params: 'byte[]', args: [{ $bytesHex: 'deadbeef' }] });
  assert.equal(okBytes.ok, true);
});

test('java_hook_blobs isolates same blobId across different sessions instead of silently serving stale bytes', async () => {
  clearJavaHookBlobs();
  const hexA = Buffer.from('session-A-secret').toString('hex');
  const hexB = Buffer.from('session-B-fresh!').toString('hex');
  ingestJavaHookBlobChunk('sess-A', 'com.demo.app', `jb_1_1|0|1|${hexA.length / 2}|${hexA.length / 2}|1`, hexA);
  ingestJavaHookBlobChunk('sess-B', 'com.demo.app', `jb_1_1|0|1|${hexB.length / 2}|${hexB.length / 2}|1`, hexB);

  const metaA = await resolveJavaHookBlob('jb_1_1', 'sess-A');
  const metaB = await resolveJavaHookBlob('jb_1_1', 'sess-B');
  const metaLatest = await resolveJavaHookBlob('jb_1_1');
  assert.equal(metaA?.sessionId, 'sess-A');
  assert.equal(metaB?.sessionId, 'sess-B');
  assert.equal(metaLatest?.sessionId, 'sess-B');

  const sliceA = await readArtifactOrBlobSlice({ blobId: 'jb_1_1', sessionId: 'sess-A' }, { format: 'utf8' });
  const sliceB = await readArtifactOrBlobSlice({ blobId: 'jb_1_1', sessionId: 'sess-B' }, { format: 'utf8' });
  const sliceLatest = await readArtifactOrBlobSlice({ blobId: 'jb_1_1' }, { format: 'utf8' });
  assert.equal(sliceA.data, 'session-A-secret');
  assert.equal(sliceB.data, 'session-B-fresh!');
  assert.equal(sliceLatest.data, 'session-B-fresh!');
  clearJavaHookBlobs();
});

test('root_watch_model normalizes mem spec casing to match case-sensitive DeviceRootWatch validator', () => {
  const spec = normalizeRootWatch({
    backend: 'ebpf_uprobe',
    mode: 'x',
    addr: '0x12340000',
    mem: ['X0+0X10:64', '@SP:0X20'],
  });
  assert.deepEqual(spec.mem, ['x0+0x10:64', '@sp:0x20']);
});

test('operations preserves nextSteps/STALE_DEVICE_STATE metadata on execute failure and cleans completions map', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-audit-ops-'));
  const engine = new Operations(dir, (sid) => `target:${sid}:100:1000:55`);
  try {
    const snap = engine.snapshot('target:s1:100:1000:55');
    const op = await engine.execute(
      { name: 'capture_controls', mode: 'write', session: 's1' },
      { action: 'recover', session: 's1' },
      { role: 'ai', id: 'ai-1', source: 'test' },
      { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch },
      async () => {
        const err: any = new Error('controller has unconfirmed effects');
        err.code = 'UNKNOWN_EXECUTION';
        err.currentStateRevision = 9;
        err.bootId = 'boot-1';
        err.daemonInstanceId = 'daemon-1';
        err.nextSteps = [{ step: 1, title: 'inspect' }];
        throw err;
      },
    );
    assert.equal(op.state, 'failed');
    const resp: any = responseForOperation(op);
    assert.equal(resp.ok, false);
    assert.equal(resp.code, 'UNKNOWN_EXECUTION');
    assert.equal(resp.currentStateRevision, 9);
    assert.equal(resp.bootId, 'boot-1');
    assert.equal(resp.daemonInstanceId, 'daemon-1');
    assert.deepEqual(resp.nextSteps, [{ step: 1, title: 'inspect' }]);
    assert.equal((engine as any).completions.size, 0);

    const steps = postResolveNextSteps('target:s1:100:1000:55', 'operator', sessionFromTargetResource('target:s1:100:1000:55'));
    assert.equal(steps.length, 2);
    assert.equal(steps[1].id, 'recover_runtime_after_release');
  } finally {
    engine.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ADH native C/C++ and Zygisk source contracts for 2026-12-27 audit fixes', () => {
  const root = join(import.meta.dirname, '..', '..');
  const qbdi = readFileSync(join(root, 'agent/src/trace/qbdi_trace.c'), 'utf8');
  assert.match(qbdi, /if \(\(size_t\)n >= cap\) goto compact;/);
  assert.match(qbdi, /if \(!ma \|\| !n\) \{\s*if \(ma\) free\(ma\);/);
  assert.match(qbdi, /ctx\.runaway \? ctx\.runaway_pc : ctx\.last_pc/);

  const jcall = readFileSync(join(root, 'agent/src/runtime/java_call.cpp'), 'utf8');
  assert.match(jcall, /acall_prune_locked\(id\)/);
  assert.match(jcall, /<toString-threw>/);
  assert.match(jcall, /code < 0x10000/);

  const got = readFileSync(join(root, 'agent/src/hook/got.c'), 'utf8');
  assert.match(got, /adh_mem_read_direct\(&value, sizeof\(value\), slot_addr\)/);

  const mem = readFileSync(join(root, 'agent/src/bootstrap/mem.c'), 'utf8');
  assert.match(mem, /static __thread unsigned long long self_lo = 0, self_hi = 0;/);

  const rw = readFileSync(join(root, 'tools/native/root_watch.c'), 'utf8');
  assert.match(rw, /!ferror\(stdout\) && \(disabled \|\| drained < 512\)/);

  const pfs = readFileSync(join(root, 'injector/zygisk/module/post-fs-data.sh'), 'utf8');
  assert.match(pfs, /device_daemon\.supervisor/);
});
