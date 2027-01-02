import test from 'node:test';
import assert from 'node:assert/strict';
import { projectRootSample, unwindArm64FpChainFromSample } from '../src/root_watch_model.ts';
import { analysisGuide } from '../src/analysis_guide.ts';
import { MCP_MAP } from '../src/mcp.ts';

function makeRegs(overrides: Record<number, string>): string[] {
  const regs = Array.from({ length: 33 }, () => '0x0');
  for (const [idx, val] of Object.entries(overrides)) regs[Number(idx)] = val;
  return regs;
}

test('Wave-8C P1-9: ebpf_uprobe unwinds ARM64 x29/x30 FP chain from captured stack snapshot', () => {
  const sp = 0x77675c2000n;
  const stackBuf = Buffer.alloc(4096);

  // Frame chain inside [sp, sp + 4096):
  //   hit at pc=0x75ca987990, x30=0x75ca71db74, x29=sp+0x40 (TBI-tagged 0xb4... to verify untagging!)
  //   [sp+0x40]: next_fp=sp+0x90, saved_lr=0x75ca71db74 (post-prologue duplicate of x30 -> deduped!)
  //   [sp+0x90]: next_fp=sp+0x120, saved_lr=0x75ca680100 (caller #2)
  //   [sp+0x120]: next_fp=sp+0x200, saved_lr=0xb4000075ca640204 (caller #3 with TBI tag)
  //   [sp+0x200]: next_fp=0x0, saved_lr=0x75ca600308 (caller #4 -> chain-end)
  stackBuf.writeBigUInt64LE(sp + 0x90n, 0x40);
  stackBuf.writeBigUInt64LE(0x75ca71db74n, 0x48);

  stackBuf.writeBigUInt64LE(sp + 0x120n, 0x90);
  stackBuf.writeBigUInt64LE(0x75ca680100n, 0x98);

  stackBuf.writeBigUInt64LE(sp + 0x200n, 0x120);
  stackBuf.writeBigUInt64LE(0xb4000075ca640204n, 0x128);

  stackBuf.writeBigUInt64LE(0n, 0x200);
  stackBuf.writeBigUInt64LE(0x75ca600308n, 0x208);

  const rawHex = stackBuf.toString('hex');
  const record = {
    seq: 1,
    bp: 0,
    backend: 'ebpf_uprobe',
    ip: '0x75ca987990',
    pid: 27532,
    tid: 27532,
    regs: makeRegs({
      29: '0xb4000077675c2040',
      30: '0x75ca71db74',
      31: '0x77675c2000',
      32: '0x75ca987990',
    }),
    chain: [],
    chainTruncated: false,
    stack: { addr: '0x77675c2000', requested: 4096, got: 4096, hex: rawHex },
  };

  const projected = projectRootSample(record, {});
  assert.deepEqual(projected.chain, [
    '0x75ca987990',
    '0x75ca71db74',
    '0x75ca680100',
    '0x75ca640204',
    '0x75ca600308',
  ]);
  assert.equal(projected.chainTruncated, false);
  assert.equal(projected.chainSource, 'ebpf-fp-stack-unwind');
  assert.equal(projected.chainStopReason, 'chain-end');
  assert.equal(projected.chainNote, undefined);
  assert.equal(projected.regs, undefined); // registers:false stays respected
  assert.equal(record.stack.hex, rawHex);  // raw evidence untouched
});

test('Wave-8C P1-9: ebpf_uprobe handles stack-snapshot-exhausted, stackBytes=0, and omitted/corrupt FP safely', () => {
  const sp = 0x77675c2000n;

  // 1. stack-snapshot-exhausted: frame 1 valid, next_fp lies beyond 512B stack capture
  const smallBuf = Buffer.alloc(512);
  smallBuf.writeBigUInt64LE(sp + 0x1000n, 0x20);
  smallBuf.writeBigUInt64LE(0x75ca700010n, 0x28);
  const partial = unwindArm64FpChainFromSample(
    makeRegs({ 29: '0x77675c2020', 30: '0x75ca71db74', 31: '0x77675c2000', 32: '0x75ca987990' }),
    { addr: '0x77675c2000', requested: 512, got: 512, hex: smallBuf.toString('hex') },
  );
  assert.deepEqual(partial.chain, ['0x75ca987990', '0x75ca71db74', '0x75ca700010']);
  assert.equal(partial.source, 'ebpf-fp-stack-unwind');
  assert.equal(partial.stopReason, 'stack-snapshot-exhausted');
  assert.match(String(partial.note), /stackBytes/);

  // 2. stackBytes=0 -> [pc, x30] with clear chainNote
  const noStack = projectRootSample({
    seq: 2,
    backend: 'ebpf_uprobe',
    ip: '0x75ca987990',
    regs: makeRegs({ 29: '0x77675c2020', 30: '0x75ca71db74', 31: '0x77675c2000', 32: '0x75ca987990' }),
    chain: [],
    chainTruncated: false,
    stack: { addr: '0x77675c2000', requested: 0, got: 0, hex: '' },
  }, {});
  assert.deepEqual(noStack.chain, ['0x75ca987990', '0x75ca71db74']);
  assert.equal(noStack.chainSource, 'ebpf-pc-lr-only');
  assert.equal(noStack.chainStopReason, 'no-stack-snapshot');
  assert.match(String(noStack.chainNote), /stackBytes=4096/);

  // 3. Omitted / non-ascending FP (cyclic pointer) stops safely without looping
  const cyclicBuf = Buffer.alloc(128);
  cyclicBuf.writeBigUInt64LE(sp + 0x20n, 0x20); // self-loop!
  cyclicBuf.writeBigUInt64LE(0x75ca700020n, 0x28);
  const cyclic = unwindArm64FpChainFromSample(
    makeRegs({ 29: '0x77675c2020', 30: '0x75ca71db74', 31: '0x77675c2000', 32: '0x75ca987990' }),
    { addr: '0x77675c2000', requested: 128, got: 128, hex: cyclicBuf.toString('hex') },
  );
  assert.deepEqual(cyclic.chain, ['0x75ca987990', '0x75ca71db74', '0x75ca700020']);
  assert.equal(cyclic.stopReason, 'non-ascending-fp');

  // 4. perf backend kernel chain is preserved untouched
  const perfProj = projectRootSample({
    seq: 3,
    ip: '0x75ca987990',
    regs: makeRegs({ 32: '0x75ca987990' }),
    chain: ['0x75ca987990', '0x75ca71db74'],
    chainTruncated: false,
    stack: { addr: '0x77675c2000', requested: 0, got: 0, hex: '' },
  }, {});
  assert.deepEqual(perfProj.chain, ['0x75ca987990', '0x75ca71db74']);
  assert.equal(perfProj.chainSource, undefined);
});

test('Wave-8C P1-9: analysis_guide(callgraph) and root_watch docs clarify ebpf_uprobe stackBytes FP unwinding', () => {
  const cg = analysisGuide('callgraph');
  assert.ok(cg.limits.some((l: string) => l.includes('ebpf_uprobe') && l.includes('stackBytes') && l.includes('ebpf-fp-stack-unwind')));
  const rwDesc = MCP_MAP.get('root_watch')?.description ?? '';
  assert.match(rwDesc, /ebpf-fp-stack-unwind/);
  assert.match(rwDesc, /ebpf-pc-lr-only/);
});
