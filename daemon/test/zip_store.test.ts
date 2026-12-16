import test from 'node:test';
import assert from 'node:assert/strict';
import { buildStoredZip,writeStoredZip } from '../src/zip_store.ts';
import fs from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {crc32} from 'node:zlib';
import { packageSoDirs } from '../src/dump_inventory.ts';

test('stored zip round-trips local file headers', () => {
  const zip = buildStoredZip([
    { name: 'manifest.json', data: Buffer.from('{"ok":true}') },
    { name: 'dex/01_classes.dex', data: Buffer.from('dex\n000') },
  ]);
  assert.equal(zip.readUInt32LE(0), 0x04034b50);
  assert.ok(zip.includes(Buffer.from('manifest.json')));
  assert.ok(zip.includes(Buffer.from('dex/01_classes.dex')));
  // End of central directory signature
  assert.ok(zip.includes(Buffer.from([0x50, 0x4b, 0x05, 0x06])));
});

test('package so dirs include private lib and mapped parents', () => {
  const dirs = packageSoDirs(['/data/app/~~x==/com.ex-y==/lib/arm64/libfoo.so'], 'com.ex');
  assert.ok(dirs.includes('/data/app/~~x==/com.ex-y==/lib/arm64'));
  assert.ok(dirs.includes('/data/data/com.ex/lib'));
  assert.ok(dirs.includes('/data/data/com.ex/files'));
});

test('disk-streamed ZIP entries round-trip bytes, incremental CRC and SHA with bounded chunks',async()=>{
 const dir=fs.mkdtempSync(join(tmpdir(),'adh-zip-stream-'));try{
  const dex=Buffer.alloc(3*1024*1024,0xab),source=join(dir,'classes.dex'),dest=join(dir,'bundle.zip');fs.writeFileSync(source,dex);
  const result=await writeStoredZip([{name:'dex/classes.dex',path:source},{name:'manifest.json',data:Buffer.from('{"ok":true}')}],dest),zip=fs.readFileSync(dest);
  assert.equal(result.size,zip.length);assert.equal(result.sha256,createHash('sha256').update(zip).digest('hex'));
  const central=zip.readUInt32LE(zip.length-22+16);assert.equal(zip.readUInt32LE(central),0x02014b50);assert.equal(zip.readUInt16LE(central+8),0x808);assert.equal(zip.readUInt32LE(central+16),crc32(dex));assert.equal(zip.readUInt32LE(central+24),dex.length);
  const start=30+zip.readUInt16LE(26);assert.deepEqual(zip.subarray(start,start+dex.length),dex);assert.equal(zip.readUInt32LE(start+dex.length),0x08074b50);assert.deepEqual(fs.readdirSync(dir).sort(),['bundle.zip','classes.dex']);
  await assert.rejects(writeStoredZip([{name:'missing',path:join(dir,'missing')}],dest));assert.equal(createHash('sha256').update(fs.readFileSync(dest)).digest('hex'),result.sha256);assert.deepEqual(fs.readdirSync(dir).sort(),['bundle.zip','classes.dex']);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
