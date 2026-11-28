import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,openSync,writeSync,closeSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {scanJsonlSync,jsonlScanStats} from '../src/jsonl_stream.ts';

function fixture(){const dir=mkdtempSync(join(tmpdir(),'adh-jsonl-'));return{file:join(dir,'history.jsonl'),close(){rmSync(dir,{recursive:true,force:true});}};}
test('forward and reverse scans preserve Unicode and byte offsets at every chunk boundary',()=>{
  const f=fixture();try{
    const lines=['{"text":"中文🙂"}','bad json','{"text":"é"}'];writeFileSync(f.file,lines.join('\n'));
    for(let chunkBytes=1;chunkBytes<32;chunkBytes++){
      const rows=[...scanJsonlSync(f.file,{chunkBytes})],back=[...scanJsonlSync(f.file,{chunkBytes,reverse:true})];
      assert.deepEqual(rows.map(r=>r.text),lines);assert.deepEqual(back,rows.slice().reverse());
      assert.equal(rows[1].offset,Buffer.byteLength(lines[0]+'\n'));assert.equal(rows[2].terminated,false);
    }
  }finally{f.close();}
});
test('empty lines, CRLF and a valid final non-newline record retain their original text',()=>{
  const f=fixture();try{writeFileSync(f.file,'\n{"a":1}\r\n\n{"a":2}');for(const reverse of [false,true]){const stats=jsonlScanStats(),rows=[...scanJsonlSync(f.file,{reverse,stats,chunkBytes:3})];assert.deepEqual(rows.map(r=>r.text),reverse?['{"a":2}','{"a":1}\r']:['{"a":1}\r','{"a":2}']);assert.equal(stats.lines,2);assert.equal(stats.unterminatedLines,1);}}finally{f.close();}
});
test('oversize and invalid UTF-8 lines are bounded, accounted, and strict maintenance refuses them',()=>{
  const f=fixture();try{
    writeFileSync(f.file,Buffer.concat([Buffer.from('1\n'+'x'.repeat(1000)+'\n'),Buffer.from([0xff,10]),Buffer.from('2\n')]));
    for(const reverse of [false,true]){const stats=jsonlScanStats();assert.deepEqual([...scanJsonlSync(f.file,{reverse,stats,maxLineBytes:16,chunkBytes:7})].map(r=>r.text),reverse?['2','1']:['1','2']);assert.equal(stats.lines,4);assert.equal(stats.oversizedLines,1);assert.equal(stats.invalidUtf8Lines,1);assert.throws(()=>[...scanJsonlSync(f.file,{reverse,maxLineBytes:16,strict:true})],/original file was not replaced/);}
  }finally{f.close();}
});
test('physical line budgets also stop on invalid skipped lines rather than scanning unbounded older data',()=>{
  const f=fixture();try{writeFileSync(f.file,Buffer.from([49,10,0xff,10,0xfe,10]));const stats=jsonlScanStats();assert.deepEqual([...scanJsonlSync(f.file,{reverse:true,maxLines:2,stats})],[]);assert.equal(stats.lines,2);assert.equal(stats.invalidUtf8Lines,2);}finally{f.close();}
});
test('a near-gigabyte sparse log tail is read without allocating or decoding its total size',()=>{
  const f=fixture();try{
    const fd=openSync(f.file,'w'),tail=Buffer.from('\n{"seq":9}\n{"seq":10}\n');try{writeSync(fd,tail,0,tail.length,981*1024*1024);}finally{closeSync(fd);}
    assert.ok(statSync(f.file).size>980*1024*1024);
    const stats=jsonlScanStats(),rows=[];for(const row of scanJsonlSync(f.file,{reverse:true,stats})){rows.push(JSON.parse(row.text));if(rows.length===2)break;}
    assert.deepEqual(rows,[{seq:10},{seq:9}]);assert.ok(stats.bytesRead<=128*1024);
  }finally{f.close();}
});
