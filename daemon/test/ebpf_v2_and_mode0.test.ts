import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeRootWatch } from '../src/root_watch_model.ts';
import { DEVICE_READ_METHODS, DEVICE_WRITE_METHODS } from '../src/device_protocol.ts';
import { describeTool } from '../src/operation_registry.ts';

test('root_watch V2 normalizes gate, postFilter, range regFilter, signed hop mem up to 32KB/64KB, and fallbackPerf, and rejects bin outputFormat', () => {
  const spec = normalizeRootWatch({
    backend: 'ebpf_uprobe',
    addr: '0x70001000',
    mode: 'x',
    gate: { armAddr: '0x70000800', ttlMs: 250 },
    regFilter: { reg: 'x21', min: '0x6c80000000', max: '0x6c80200000' },
    postFilter: 'aes128_sched',
    mem: ['@@x25+0xc0@-0x28:16384', 'x0:32768'],
  });
  assert.equal(spec.backend, 'ebpf_uprobe');
  assert.equal(spec.gate, 'gate=0x70000800:250');
  assert.equal(spec.regFilter, 'filter=x21=0x6c80000000..0x6c80200000');
  assert.equal(spec.postFilter, 'aes128_sched');
  assert.deepEqual(spec.mem, ['@@x25+0xc0@-0x28:16384', 'x0:32768']);
  assert.throws(() => normalizeRootWatch({ backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', outputFormat: 'bin' }), /outputFormat/);
  const fallback = normalizeRootWatch({
    backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', fallbackPerf: true,
    mem: ['x0:1024'], maxEvents: 2048,
  });
  assert.equal(fallback.fallbackPerf, true);
  assert.throws(() => normalizeRootWatch({
    backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', fallbackPerf: true,
    postFilter: 'aes128_sched', mem: ['x0:1024'],
  }), /fallbackPerf/);
  assert.throws(() => normalizeRootWatch({
    backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', fallbackPerf: true, mem: ['x0:2048'],
  }), /fallbackPerf/);

  // perf backend still enforces strict 1024B / 4096B bounds and rejects ebpf-only V2 fields
  assert.throws(() => normalizeRootWatch({ backend: 'perf', tid: 100, addr: '0x70001000', mode: 'x', mem: ['x0:2048'] }));
  assert.throws(() => normalizeRootWatch({ backend: 'perf', tid: 100, addr: '0x70001000', mode: 'x', gate: { armAddr: '0x70000800', ttlMs: 50 } }));
  assert.throws(() => normalizeRootWatch({ backend: 'perf', tid: 100, addr: '0x70001000', mode: 'x', postFilter: 'aes128_sched' }));
  assert.throws(() => normalizeRootWatch({ backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', mem: ['x0:32768', 'x1:32768', 'x2:16'] }));
  assert.throws(() => normalizeRootWatch({ backend: 'ebpf_uprobe', addr: '0x70001000', mode: 'x', regFilter: { reg: 'x0', min: '0x2000', max: '0x1000' } }));
});

test('Mode-0 Agentless procfs & cgroup thaw methods are registered in protocol and operation_registry', () => {
  assert.ok(DEVICE_READ_METHODS.has('runtime.oopMaps'));
  assert.ok(DEVICE_READ_METHODS.has('runtime.oopMemoryRead'));
  assert.ok(DEVICE_WRITE_METHODS.has('runtime.thaw'));

  assert.equal(describeTool('runtime_diagnostics', { session: 's1' }).mode, 'read');
  assert.equal(describeTool('runtime_diagnostics', { session: 's1', action: 'oop_maps' }).mode, 'read');
  assert.equal(describeTool('runtime_diagnostics', { session: 's1', action: 'oop_read', addr: '0x1000' }).mode, 'read');
  assert.equal(describeTool('runtime_diagnostics', { session: 's1', action: 'thaw' }).mode, 'write');
});
