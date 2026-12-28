import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { ensureDexIndex } from '../src/dex_index.ts';
import { reconstructSo } from '../src/dump_service.ts';
import { readMemEx, type MemRead } from '../src/memory_service.ts';
import { elfSegments } from '../src/elf_xref.ts';

function minimalDex(size = 112): Buffer {
  const buf = Buffer.alloc(size);
  buf.write('dex\n035\0', 0, 'latin1');
  buf.writeUInt32LE(size, 32);
  buf.writeUInt32LE(112, 36);
  return buf;
}

test('dex_index rethrows the original write failure even when ROLLBACK itself fails', () => {
  const proto = DatabaseSync.prototype as any;
  const origExec = proto.exec;
  const origPrepare = proto.prepare;
  let rollbacks = 0;
  proto.exec = function (sql: unknown) {
    const result = origExec.call(this, sql);
    if (String(sql).trim().toUpperCase() === 'ROLLBACK') {
      rollbacks++;
      throw new Error('rollback sentinel failure');
    }
    return result;
  };
  proto.prepare = function (sql: unknown) {
    const stmt = origPrepare.call(this, sql);
    if (/^\s*INSERT INTO dex_documents\b/i.test(String(sql))) {
      return new Proxy(stmt, {
        get(target: any, prop, receiver) {
          if (prop === 'run') return () => { throw new Error('original index write failure'); };
          const value = Reflect.get(target, prop, receiver);
          return typeof value === 'function' ? value.bind(target) : value;
        },
      });
    }
    return stmt;
  };
  try {
    assert.throws(
      () => ensureDexIndex(minimalDex()),
      (error: any) => error instanceof Error && /original index write failure/.test(error.message),
    );
    assert.equal(rollbacks, 1);
  } finally {
    proto.exec = origExec;
    proto.prepare = origPrepare;
  }
});

test('readMemEx enforces an optional max-size cap before issuing any target RPC', async () => {
  const capped = await readMemEx('no-such-session', 0x1000n, 1024, 256);
  assert.equal(capped.complete, false);
  assert.equal(capped.read, 0);
  assert.equal(capped.buf.length, 0);
  assert.equal(capped.requested, 1024);
  assert.match(String(capped.error), /exceeds max 256/);
  const invalid = await readMemEx('no-such-session', 0x1000n, -1);
  assert.equal(invalid.complete, false);
  assert.match(String(invalid.error), /invalid read size/);
});

function elfHeader(opts: { phoff?: bigint; phentsize?: number; phnum?: number } = {}): Buffer {
  const h = Buffer.alloc(64);
  h.writeUInt32LE(0x464c457f, 0);
  h[4] = 2; h[5] = 1;
  h.writeBigUInt64LE(opts.phoff ?? 64n, 32);
  h.writeUInt16LE(opts.phentsize ?? 56, 54);
  h.writeUInt16LE(opts.phnum ?? 1, 56);
  return h;
}

function phLoad(opts: { flags?: number; fileOffset?: bigint; vaddr?: bigint; filesz: bigint; memsz: bigint }): Buffer {
  const p = Buffer.alloc(56);
  p.writeUInt32LE(1, 0);                       // PT_LOAD
  p.writeUInt32LE(opts.flags ?? 5, 4);
  p.writeBigUInt64LE(opts.fileOffset ?? 0n, 8);
  p.writeBigUInt64LE(opts.vaddr ?? 0n, 16);
  p.writeBigUInt64LE(opts.filesz, 32);
  p.writeBigUInt64LE(opts.memsz, 40);
  return p;
}

function fakeReconstructReader(ehdr: Buffer, phResponse: MemRead, segments: Record<string, Buffer> = {}) {
  const reads: { addr: bigint; size: number }[] = [];
  const exReads: { addr: bigint; size: number; maxSize?: number }[] = [];
  const readMem = async (_sid: string, addr: bigint, size: number): Promise<Buffer> => {
    reads.push({ addr, size });
    return addr === 0x1000n && size === 64 ? ehdr : Buffer.alloc(0);
  };
  const readMemEx = async (_sid: string, addr: bigint, size: number, maxSize?: number): Promise<MemRead> => {
    exReads.push({ addr, size, maxSize });
    if (maxSize !== undefined && size > maxSize) {
      return { buf: Buffer.alloc(0), requested: size, read: 0, complete: false, error: `read size ${size} exceeds max ${maxSize}` };
    }
    if (addr === 0x1040n && phResponse.requested === size) return phResponse;
    const payload = segments[addr.toString(16)];
    if (payload) return { buf: payload, requested: size, read: payload.length, complete: payload.length === size };
    return { buf: Buffer.alloc(0), requested: size, read: 0, complete: false, error: 'unmapped' };
  };
  return { readMem, readMemEx, reads, exReads };
}

test('reconstructSo rejects huge phnum/phentsize tables and out-of-range phoff before reading them', async () => {
  const cases = [
    { ehdr: elfHeader({ phnum: 65535, phentsize: 65535 }), re: /program headers/ },
    { ehdr: elfHeader({ phnum: 32, phentsize: 65535 }), re: /program headers/ },
    { ehdr: elfHeader({ phoff: 1n << 40n }), re: /program headers/ },
  ];
  for (const { ehdr, re } of cases) {
    const fake = fakeReconstructReader(ehdr, { buf: Buffer.alloc(0), requested: 0, read: 0, complete: true });
    await assert.rejects(() => reconstructSo('s1', '1000', fake), re);
    assert.equal(fake.exReads.length, 0, 'a bad program-header table must not be fetched');
  }
});

test('reconstructSo reports a short program-header table and huge PT_LOAD filesz cleanly', async () => {
  const ehdr = elfHeader({ phnum: 2, phentsize: 56 });
  const short = fakeReconstructReader(ehdr, {
    buf: Buffer.alloc(64), requested: 112, read: 64, complete: false, error: 'short read (64/112 bytes)',
  });
  await assert.rejects(() => reconstructSo('s1', '1000', short), /program header table truncated/);
  assert.equal(short.exReads.length, 1);
  assert.equal(short.exReads[0].size, 112);

  const hugeFilesz = phLoad({ filesz: 1n << 62n, memsz: 1n << 62n });
  const fake = fakeReconstructReader(elfHeader(), {
    buf: hugeFilesz, requested: 56, read: 56, complete: true,
  });
  await assert.rejects(() => reconstructSo('s1', '1000', fake), /filesz exceeds image cap/);
  assert.equal(fake.exReads.length, 1, 'the oversized segment must not be read');
});

test('reconstructSo still rebuilds a valid PT_LOAD module with capped reads', async () => {
  const ehdr = elfHeader();
  const ph = phLoad({ filesz: 256n, memsz: 256n });
  const payload = Buffer.alloc(256);
  ehdr.copy(payload, 0);
  ph.copy(payload, 64);
  const fake = fakeReconstructReader(ehdr, { buf: ph, requested: 56, read: 56, complete: true }, {
    '1000': payload,
  });
  const out = await reconstructSo('s1', '1000', fake);
  assert.equal(out.length, 256);
  assert.deepEqual(elfSegments(out), [{ fileOffset: 0, vaddr: 0, fileSize: 256, executable: true }]);
  assert.equal(fake.exReads[0].maxSize, 1024 * 1024);
  assert.equal(fake.exReads[1].maxSize, 512 * 1024 * 1024);
});
