/** Bounded byte-oriented JSONL scans. A log's total size never becomes a JS string. */
import {closeSync, fstatSync, openSync, readSync} from 'node:fs';

export const JSONL_CHUNK_BYTES = 128 * 1024;
// The old Agent frame limit is 64 MiB; do not silently impose a smaller record limit on history.
export const JSONL_MAX_LINE_BYTES = 64 * 1024 * 1024;
export interface JsonlScanStats {
  bytesRead:number; lines:number; oversizedLines:number; invalidUtf8Lines:number; unterminatedLines:number;
}
export const jsonlScanStats = ():JsonlScanStats => ({bytesRead:0,lines:0,oversizedLines:0,invalidUtf8Lines:0,unterminatedLines:0});
export interface JsonlLine {text:string; offset:number; bytes:number; terminated:boolean}
export interface JsonlScanOptions {
  reverse?:boolean; chunkBytes?:number; maxLineBytes?:number; endOffset?:number; maxLines?:number;
  /** Maintenance must abort without replacing the original if any bytes cannot be retained. */
  strict?:boolean; stats?:JsonlScanStats;
}

export function* scanJsonlSync(file:string, options:JsonlScanOptions = {}):Generator<JsonlLine> {
  const chunkBytes=options.chunkBytes??JSONL_CHUNK_BYTES,maxLineBytes=options.maxLineBytes??JSONL_MAX_LINE_BYTES;
  if(!Number.isSafeInteger(chunkBytes)||chunkBytes<1||chunkBytes>JSONL_MAX_LINE_BYTES)throw new RangeError('invalid JSONL chunk budget');
  if(!Number.isSafeInteger(maxLineBytes)||maxLineBytes<1||maxLineBytes>JSONL_MAX_LINE_BYTES)throw new RangeError('invalid JSONL line budget');
  if(options.maxLines!==undefined&&(!Number.isSafeInteger(options.maxLines)||options.maxLines<0))throw new RangeError('invalid JSONL line count');
  const stats=options.stats??jsonlScanStats(),fd=openSync(file,'r');
  try {
    const size=fstatSync(fd).size,end=options.endOffset??size;
    if(!Number.isSafeInteger(end)||end<0||end>size)throw new RangeError('invalid JSONL end offset');
    if(options.maxLines===0)return;
    const initialLines=stats.lines,limited=()=>options.maxLines!==undefined&&stats.lines-initialLines>=options.maxLines;
    const block=Buffer.allocUnsafe(chunkBytes),decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
    let parts:Buffer[]=[],bytes=0,oversized=false;
    const add=(fragment:Buffer)=>{
      bytes+=fragment.length;
      if(oversized)return;
      if(bytes>maxLineBytes){oversized=true;parts=[];return;}
      if(fragment.length)parts.push(Buffer.from(fragment));
    };
    const line=(offset:number,terminated:boolean):JsonlLine|undefined=>{
      if(!bytes)return;
      stats.lines++;
      if(!terminated)stats.unterminatedLines++;
      if(oversized){
        stats.oversizedLines++;
        if(options.strict)throw new Error(`JSONL line exceeds ${maxLineBytes} bytes at ${file}:${offset}; original file was not replaced`);
        return;
      }
      let text:string;
      try{text=decoder.decode(parts.length===1?parts[0]:Buffer.concat(options.reverse?parts.slice().reverse():parts,bytes));}
      catch(error){
        stats.invalidUtf8Lines++;
        if(options.strict)throw new Error(`Invalid UTF-8 JSONL line at ${file}:${offset}; original file was not replaced`,{cause:error});
        return;
      }
      return {text,offset,bytes,terminated};
    };
    const reset=()=>{parts=[];bytes=0;oversized=false;};
    if(options.reverse){
      let pos=end,lineEnd=end;
      while(pos>0){
        const want=Math.min(chunkBytes,pos);pos-=want;
        const got=readSync(fd,block,0,want,pos);stats.bytesRead+=got;
        if(got!==want)throw new Error(`JSONL file changed while reading ${file}`);
        let right=got;
        while(right>0){
          const nl=block.lastIndexOf(10,right-1);
          if(nl<0){add(block.subarray(0,right));break;}
          add(block.subarray(nl+1,right));
          const row=line(pos+nl+1,lineEnd<end);
          reset();lineEnd=pos+nl;
          if(row)yield row;
          if(limited())return;
          right=nl;
        }
      }
      const row=line(0,lineEnd<end);if(row)yield row;
    }else{
      let pos=0,lineStart=0;
      while(pos<end){
        const want=Math.min(chunkBytes,end-pos),got=readSync(fd,block,0,want,pos);stats.bytesRead+=got;
        if(got!==want)throw new Error(`JSONL file changed while reading ${file}`);
        let left=0;
        while(left<got){
          const nl=block.subarray(0,got).indexOf(10,left);
          if(nl<0){add(block.subarray(left,got));break;}
          add(block.subarray(left,nl));const row=line(lineStart,true);reset();lineStart=pos+nl+1;
          if(row)yield row;
          if(limited())return;
          left=nl+1;
        }
        pos+=got;
      }
      const row=line(lineStart,false);if(row)yield row;
    }
  }finally{closeSync(fd);}
}
