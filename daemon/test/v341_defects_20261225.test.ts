import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { normalizeRootWatch, projectRootSample } from '../src/root_watch_model.ts';
import {
  nativeObservationPayload,
  ensureNativeObservationSupport,
  decodeMemWindowsFromCapture,
  resolveAddressInMaps,
  annotateNativeHookCapture,
} from '../src/native_hook_args.ts';

const read = (rel: string) => readFileSync(new URL('../../' + rel, import.meta.url), 'utf8');

test('root_watch 2.1 validates perCpu, excludeMainThread, stopOnHit and deref dynamicWatch', () => {
  const spec = normalizeRootWatch({
    perCpu: true,
    excludeMainThread: true,
    stopOnHit: true,
    addr: '0x7891d3da90',
    mode: 'x',
    dynamicWatch: { reg: 'x0', offset: 0x18, deref: true, postOffset: 8, width: 8, mode: 'w' },
    mem: ['@x0+0x18:16'],
    durationMs: 5000,
    maxEvents: 64,
  });
  assert.equal(spec.tid, 0);
  assert.equal(spec.perCpu, true);
  assert.equal(spec.excludeMainThread, true);
  assert.equal(spec.stopOnHit, true);
  assert.equal(spec.dynamicWatch, 'dyn=@x0+24@8:8:w');

  // Default single-thread shape remains unchanged (new optional flags omitted when false).
  const plain = normalizeRootWatch({ tid: 99, addr: '0x1000' });
  assert.equal('perCpu' in plain, false);
  assert.equal('excludeMainThread' in plain, false);
  assert.equal('stopOnHit' in plain, false);

  // Conflicting combinations fail loudly.
  for (const bad of [
    { perCpu: true, allThreads: true, addr: '0x1000', mode: 'x' },
    { perCpu: true, tid: 42, addr: '0x1000', mode: 'x' },
    { perCpu: true, mode: 'profile' },
    { stopOnHit: true, allThreads: true, mode: 'profile' },
    { tid: 42, addr: '0x1000', mode: 'x', dynamicWatch: { reg: 'x0', postOffset: 8 } },
  ]) {
    assert.throws(() => normalizeRootWatch(bad));
  }
});

test('projectRootSample preserves SIGSTOP-paused snapshotConsistent memory windows', () => {
  const record = {
    seq: 1,
    ip: '0x7891d3da90',
    regs: ['0x70001000'],
    stack: { addr: '0x7ff0000000', got: 16, requested: 16, hex: '00'.repeat(16) },
    mem: [{ spec: '@x0:8', addr: '0x70002000', source: 'process-memory-sigstop-paused', snapshotConsistent: true, hex: '1122334455667788' }],
  };
  const projected = projectRootSample(record, {});
  assert.equal(projected.mem[0].source, 'process-memory-sigstop-paused');
  assert.equal(projected.mem[0].snapshotConsistent, true);
  assert.equal(projected.mem[0].hex, '1122334455667788');
});

test('native_hook excludeMainThread validates cleanly and gates on observationControlsVersion', async () => {
  const payload = nativeObservationPayload({ excludeMainThread: true });
  assert.equal(payload.excludeMainThread, 'true');
  assert.equal(payload.tid, 0);

  // Default payload omits excludeMainThread.
  assert.equal('excludeMainThread' in nativeObservationPayload({}), false);

  // Cannot combine excludeMainThread with explicit nonzero tid.
  assert.throws(() => nativeObservationPayload({ excludeMainThread: true, tid: 123 }), /excludeMainThread/);

  // Non-default excludeMainThread checks observationControlsVersion >= 1.
  let probed = 0;
  const ok = await ensureNativeObservationSupport('s1', { excludeMainThread: true }, async () => {
    probed++;
    return { ok: true, status: { observationControlsVersion: 1 } };
  });
  assert.equal(probed, 1);
  assert.equal(ok.excludeMainThread, 'true');

  await assert.rejects(
    () => ensureNativeObservationSupport('s1', { excludeMainThread: true }, async () => ({ ok: true, status: {} })),
    /observation controls version 1/,
  );
});

test('capture_detail helpers decode NATIVE_HOOK_MEM windows and symbolize NATIVE_HOOK addresses', () => {
  const memJson = JSON.stringify({
    hookId: 3,
    seq: 7,
    phase: 'after',
    mem: [
      { reg: 'x0', offset: 0, addr: '0x70001000', requested: 8, got: 8, hex: '4142434400ff3132' },
      { reg: 'x1', offset: 16, error: 'unreadable' },
    ],
  });
  const wins = decodeMemWindowsFromCapture(memJson);
  assert.equal(wins.length, 2);
  assert.equal(wins[0].text, 'ABCD..12');
  assert.equal(wins[0].hex, '4142434400ff3132');
  assert.equal(wins[1].error, 'unreadable');

  const regions = [
    { start: '0x7891c00000', end: '0x7891d00000', offset: '0x0', path: '/data/app/lib/arm64/libsgmainso.so' },
    { start: '0x7891d00000', end: '0x7891e00000', offset: '0x100000', path: '/data/app/lib/arm64/libsgmainso.so' },
    { start: '0x7400000000', end: '0x7400010000', offset: '0x0', path: '' },
  ];
  assert.equal(resolveAddressInMaps('0x7891d3da90', regions), 'libsgmainso.so+0x13da90');
  assert.equal(resolveAddressInMaps('0x7400000120', regions), '[anon]+0x120');
  assert.equal(resolveAddressInMaps('0x1234', regions), null);

  const sym = annotateNativeHookCapture(
    { addr: '0x7891d3da90', x30: '0x7891d22b90', bt: ['0x7891d22b90', '0x7400000120'] },
    regions,
  );
  assert.equal(sym.addrSymbol, 'libsgmainso.so+0x13da90');
  assert.equal(sym.lrSymbol, 'libsgmainso.so+0x122b90');
  assert.deepEqual(sym.backtraceSymbols, ['libsgmainso.so+0x122b90', '[anon]+0x120']);
});

test('v3.4.1 C/C++/TS/Kotlin source contracts for per-CPU, GOT multi-slot, hard reinstall, and control handoff', () => {
  const rwC = read('tools/native/root_watch.c');
  assert.match(rwC, /scope=per-cpu/);
  assert.match(rwC, /exclude_main=1/);
  assert.match(rwC, /stop_on_hit=1/);
  assert.match(rwC, /atexit\(resume_target\)/);
  assert.match(rwC, /--self-test-percpu/);

  const gotC = read('agent/src/hook/got.c');
  assert.match(gotC, /adh_got_symbol_slots/);
  assert.match(gotC, /type == 257u && r_addend == 0/);
  assert.match(gotC, /DT_ANDROID_RELA|0x60000011ULL/);

  const nhCpp = read('agent/src/hook/native_hooks.cpp');
  assert.match(nhCpp, /is_hard_reinstall/);
  assert.match(nhCpp, /got_slots_patched/);
  assert.match(nhCpp, /exclude_main_thread/);

  const opHost = read('daemon/src/operation_host.ts');
  assert.match(opHost, /a\.action==='resolve'/);
  assert.match(opHost, /clearResolvedRuntimeController/);
  assert.match(opHost, /a\.action==='release'/);
  assert.match(opHost, /inspectReleasedRuntimeControllers/);

  const devTs = read('daemon/src/devices.ts');
  assert.match(devTs, /lastStateRevision/);

  const analyzeTs = read('daemon/src/app_analyze.ts');
  assert.match(analyzeTs, /no running process for/);

  const devOpsKt = read('device/daemon/src/main/java/com/adh/daemon/device/DeviceOperations.kt');
  assert.match(devOpsKt, /current stateRevision=\$\{revision\(\)\}/);
});
