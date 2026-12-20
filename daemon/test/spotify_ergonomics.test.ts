import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Operations} from '../src/operations.ts';
import {describeTool} from '../src/operation_registry.ts';
import {moduleSymbols} from '../src/module_symbols.ts';
import {sessions} from '../src/session_store.ts';
import type {AgentSession} from '../src/host_types.ts';

test('P1-4: readonlyProbe runtime probes reuse the same expectedRevision without STALE_CONTROL, while real writes bump revision', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-readonly-probe-'));
  const sid = 'r_probe_fixture_0001';
  const session: AgentSession = {
    sessionId: sid, pid: 1001, uid: 10001, starttimeTicks: '777',
    package: 'com.spotify.music', process: 'com.spotify.music',
    abi: 'arm64-v8a', android: '15', sdk: 35, entry: 'device-runtime',
    agentVer: '3.2.2', connectedAt: Date.now(), lastSeen: Date.now(),
    online: true, mapsCount: 0, regionsSample: [],
    route: {
      kind: 'device-runtime',
      target: {
        deviceId: '00000000-0000-4000-8000-000000000099',
        bootId: '00000000-0000-4000-8000-000000000098',
        agentInstanceId: 'a'.repeat(32),
        package: 'com.spotify.music',
        process: 'com.spotify.music',
        pid: 1001, uid: 10001, starttimeTicks: '777',
      },
      connectionId: 'conn-1',
      daemonInstanceId: '00000000-0000-4000-8000-000000000097',
    },
  };
  sessions.set(sid, session);
  const engine = new Operations(dir, () => `target:${sid}`);
  try {
    const ai = { role: 'ai' as const, id: 'agent-1', source: 'test' };
    const snap = engine.snapshot(`target:${sid}`);
    const baseMeta = { expectedRevision: snap.revision, controlEpoch: snap.epoch, hostEpoch: snap.hostEpoch };

    for (const tool of ['memory_search', 'got_enum', 'java_enum', 'art_dexfiles']) {
      const spec = describeTool(tool, { session: sid });
      assert.equal(spec.mode, 'write', `${tool} stays fenced on device-runtime`);
      assert.equal(spec.readonlyProbe, true, `${tool} is marked readonlyProbe`);
      const op = await engine.execute(spec, { session: sid }, ai, { ...baseMeta, idempotencyKey: `k-${tool}` }, async () => ({ ok: true, tool }));
      assert.equal(op.state, 'succeeded', `${tool} succeeded with reused snapshot`);
      assert.equal(engine.snapshot(`target:${sid}`).revision, snap.revision, `${tool} did not bump revision`);
    }

    // Real write DOES bump revision and invalidates the old snapshot
    const hookSpec = describeTool('java_hook', { session: sid, action: 'hook' });
    assert.equal(hookSpec.readonlyProbe, undefined);
    const writeOp = await engine.execute(hookSpec, { session: sid, action: 'hook' }, ai, { ...baseMeta, idempotencyKey: 'k-hook-1' }, async () => ({ ok: true, hookId: 1 }));
    assert.equal(writeOp.state, 'succeeded');
    assert.equal(engine.snapshot(`target:${sid}`).revision, snap.revision + 1);

    // Subsequent probe with the stale revision is properly rejected with STALE_CONTROL
    const staleSpec = describeTool('memory_search', { session: sid });
    assert.throws(
      () => engine.submit(staleSpec, { session: sid }, ai, { ...baseMeta, idempotencyKey: 'k-stale' }, async () => ({ ok: true })),
      (err: any) => err.code === 'STALE_CONTROL',
    );
  } finally {
    engine.close();
    sessions.delete(sid);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('P2-6: native_symbols sets strippedLikely and suggests native_analyze/native_xref/memory_search when contains matches 0', async () => {
  const deps = {
    loadModuleTable: async () => ({
      modules: [{ name: 'liborbit-jni-spotify.so', path: '/data/app/lib/arm64/liborbit-jni-spotify.so', base: '7000000000', end: '7001000000', perms: 'r-xp' }],
      totalRegions: 1,
    }),
    reconstructSo: async () => Buffer.alloc(64),
    parseDynSymbols: () => [
      { name: 'JNI_OnLoad', addr: 0x1000n, size: 0x40n, kind: 'func' as const },
      { name: '_Znwm', addr: 0x2000n, size: 0x20n, kind: 'func' as const },
    ],
  } as any;

  const filtered = await moduleSymbols('s1', { module: 'liborbit-jni-spotify.so', contains: 'SSL_' }, deps);
  assert.equal(filtered.total, 0);
  assert.equal(filtered.strippedLikely, true);
  assert.ok(filtered.notes.some((n) => /stripped or hidden/i.test(n) && /native_analyze/i.test(n)));

  const empty = await moduleSymbols('s1', { module: 'liborbit-jni-spotify.so' }, { ...deps, parseDynSymbols: () => [] });
  assert.equal(empty.strippedLikely, true);
  assert.ok(empty.notes.some((n) => /stripped/i.test(n) && /native_analyze/i.test(n)));
});
