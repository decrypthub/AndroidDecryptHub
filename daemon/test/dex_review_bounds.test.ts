import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCoverage, analyzeDexCode, codeItemOfDetailed, DEX_MAX_STRING_BYTES, extractMethodCode, invokeXref, parseDex, stripMethodCode } from '../src/dex.ts';

function baseDex(size: number): Buffer {
  const buf = Buffer.alloc(size);
  buf.write('dex\n035\0', 0, 'latin1');
  buf.writeUInt32LE(size, 32);
  buf.writeUInt32LE(112, 36);
  return buf;
}

// 153-byte crafted dump: class_data_item declares uleb counts of 2^32-1 with no data behind them.
function hostileClassDataDex(): Buffer {
  const buf = baseDex(153);
  buf.writeUInt32LE(1, 96);          // class_defs_size
  buf.writeUInt32LE(112, 100);       // class_defs_off
  buf.writeUInt32LE(144, 112 + 24);  // class_data_off
  for (let i = 0; i < 4; i++) buf[144 + i] = 0xff;
  buf[148] = 0x0f;
  return buf;
}

test('hostile class_data counts terminate immediately instead of spinning the event loop', () => {
  const buf = hostileClassDataDex();
  const d = parseDex(buf);
  assert.equal(d.counts.classes, 1);
  const started = Date.now();
  assert.equal(analyzeCoverage(buf, d).total, 0);
  assert.deepEqual(extractMethodCode(buf, d, ''), []);
  assert.equal(invokeXref(buf, d).methodsWithCode, 0);
  assert.equal(analyzeDexCode(buf, d).methodsWithCode, 0);
  assert.equal(codeItemOfDetailed(buf, 0).ok, false);
  assert.equal(stripMethodCode(buf, 0).length, buf.length);
  assert.ok(Date.now() - started < 1000, 'a crafted count must not walk 2^32 iterations');
});

test('shared string_data offsets are decoded once and bounded', () => {
  const n = 400, len = 100_000;
  const dataOff = 112 + n * 4;
  const buf = Buffer.alloc(dataOff + 4 + len + 1);
  buf.write('dex\n035\0', 0, 'latin1');
  buf.writeUInt32LE(buf.length, 32);
  buf.writeUInt32LE(112, 36);
  buf.writeUInt32LE(n, 56);
  buf.writeUInt32LE(112, 60);
  for (let i = 0; i < n; i++) buf.writeUInt32LE(dataOff, 112 + i * 4);
  buf[dataOff] = 0x80 | (len & 0x7f);        // uleb length (not validated for content)
  buf[dataOff + 1] = len >> 7;
  buf.fill(0x61, dataOff + 2, dataOff + 2 + len);
  buf[dataOff + 2 + len] = 0;
  const started = Date.now();
  const d = parseDex(buf);
  assert.equal(d.strings.length, n);
  assert.equal(d.strings[0].length, len);
  assert.equal(d.strings[n - 1], d.strings[0]);
  assert.ok(Date.now() - started < 2000, 'shared offsets must not be decoded once per id');
});

test('a single oversized string is rejected instead of decoded', () => {
  const n = 1, len = DEX_MAX_STRING_BYTES + 16;
  const dataOff = 112 + n * 4;
  const buf = Buffer.alloc(dataOff + 1 + len);
  buf.write('dex\n035\0', 0, 'latin1');
  buf.writeUInt32LE(buf.length, 32);
  buf.writeUInt32LE(112, 36);
  buf.writeUInt32LE(1, 56);
  buf.writeUInt32LE(112, 60);
  buf.writeUInt32LE(dataOff, 112);
  buf[dataOff] = 0x40;                     // uleb utf16 length; payload starts at dataOff+1
  buf.fill(0x61, dataOff + 1);
  assert.throws(() => parseDex(buf), /string data too large/);
});

test('shared proto type lists are cached and oversized type lists are rejected', () => {
  const build = (count: number) => {
    const protoCount = 400;
    const protoOff = 112, protoEnd = protoOff + protoCount * 12;
    const typeOff = protoEnd, stringIdsOff = typeOff + 4, strDataOff = stringIdsOff + 4;
    const listOff = strDataOff + 8;
    const buf = Buffer.alloc(listOff + 4 + count * 2);
    buf.write('dex\n035\0', 0, 'latin1');
    buf.writeUInt32LE(buf.length, 32);
    buf.writeUInt32LE(112, 36);
    buf.writeUInt32LE(1, 56); buf.writeUInt32LE(stringIdsOff, 60);
    buf.writeUInt32LE(1, 64); buf.writeUInt32LE(typeOff, 68);
    buf.writeUInt32LE(protoCount, 72); buf.writeUInt32LE(protoOff, 76);
    buf.writeUInt32LE(strDataOff, stringIdsOff);
    buf[typeOff] = 0;
    buf[strDataOff] = 3; buf.write('Lx;', strDataOff + 1, 'latin1'); buf[strDataOff + 4] = 0;
    buf.writeUInt32LE(count, listOff);
    for (let i = 0; i < count; i++) buf.writeUInt16LE(0, listOff + 4 + i * 2);
    for (let i = 0; i < protoCount; i++) {
      const o = protoOff + i * 12;
      buf.writeUInt32LE(0, o); buf.writeUInt32LE(0, o + 4); buf.writeUInt32LE(listOff, o + 8);
    }
    return buf;
  };
  const started = Date.now();
  const shared = parseDex(build(2));
  assert.equal(shared.protos.length, 400);
  assert.deepEqual(shared.protos[0].params, ['Lx;', 'Lx;']);
  assert.equal(shared.protos[399].descriptor, '(Lx;Lx;)Lx;');
  assert.ok(Date.now() - started < 2000);
  assert.throws(() => parseDex(build(300)), /type_list/);
});

test('header tables past the buffer are a clean validation error', () => {
  const buf = baseDex(112);
  buf.writeUInt32LE(0xffffffff, 56);
  buf.writeUInt32LE(112, 60);
  assert.throws(() => parseDex(buf), /string_ids table out of bounds/);
});
