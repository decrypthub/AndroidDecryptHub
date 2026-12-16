// Minimal stored (no compression) ZIP writer for unpack bundles. No third-party deps.
import { crc32 } from 'node:zlib';
import {createHash,randomUUID} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {open,rename,unlink,mkdir} from 'node:fs/promises';
import {dirname} from 'node:path';

/** ZIP32 stored entries with data descriptors: CRC and SHA are incremental, only
 * central-directory metadata is retained. A failed write never publishes a partial ZIP. */
export async function writeStoredZip(files:({name:string;path:string}|{name:string;data:Buffer})[],destination:string){
  if(files.length>65535)throw new Error('ZIP32 entry limit exceeded');
  await mkdir(dirname(destination),{recursive:true});const tmp=destination+'.'+randomUUID()+'.tmp',fd=await open(tmp,'wx',0o600),hash=createHash('sha256');
  const central:Buffer[]=[];let offset=0,closed=false;
  const write=async(buffer:Buffer)=>{if(offset+buffer.length>0xffffffff)throw new Error('ZIP32 byte limit exceeded');let at=0;while(at<buffer.length){const r=await fd.write(buffer,at,buffer.length-at);if(!r.bytesWritten)throw new Error('ZIP write made no progress');at+=r.bytesWritten;}hash.update(buffer);offset+=buffer.length;};
  try{
    for(const file of files){
      if(!file.name||file.name.startsWith('/')||file.name.includes('\\')||file.name.split('/').some(p=>p==='..'||p==='.')||file.name.includes('\0'))throw new Error('invalid ZIP entry name');
      const name=Buffer.from(file.name,'utf8');if(name.length>65535)throw new Error('ZIP name limit exceeded');
      const start=offset,local=Buffer.alloc(30);local.writeUInt32LE(0x04034b50);local.writeUInt16LE(20,4);local.writeUInt16LE(0x808,6);local.writeUInt16LE(name.length,26);await write(local);await write(name);
      let size=0,crc=0;
      const chunks='path'in file?createReadStream(file.path,{highWaterMark:65536}):(async function*(){yield file.data;})();
      for await(const chunk of chunks){size+=chunk.length;if(size>0xffffffff)throw new Error('ZIP32 entry size exceeded');crc=crc32(chunk,crc)>>>0;await write(chunk);}
      const descriptor=Buffer.alloc(16);descriptor.writeUInt32LE(0x08074b50);descriptor.writeUInt32LE(crc,4);descriptor.writeUInt32LE(size,8);descriptor.writeUInt32LE(size,12);await write(descriptor);
      const cen=Buffer.alloc(46);cen.writeUInt32LE(0x02014b50);cen.writeUInt16LE(20,4);cen.writeUInt16LE(20,6);cen.writeUInt16LE(0x808,8);cen.writeUInt32LE(crc,16);cen.writeUInt32LE(size,20);cen.writeUInt32LE(size,24);cen.writeUInt16LE(name.length,28);cen.writeUInt32LE(start,42);central.push(cen,name);
    }
    const centralOffset=offset;for(const part of central)await write(part);
    const end=Buffer.alloc(22);end.writeUInt32LE(0x06054b50);end.writeUInt16LE(files.length,8);end.writeUInt16LE(files.length,10);end.writeUInt32LE(offset-centralOffset,12);end.writeUInt32LE(centralOffset,16);await write(end);
    await fd.sync();await fd.close();closed=true;await rename(tmp,destination);return{path:destination,size:offset,sha256:hash.digest('hex')};
  }finally{if(!closed)await fd.close().catch(()=>{});await unlink(tmp).catch(()=>{});}
}

export function buildStoredZip(files: { name: string; data: Buffer }[]): Buffer {
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const file of files) {
    const name = Buffer.from(file.name, 'utf8');
    const crc = crc32(file.data) >>> 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(file.data.length, 18);
    local.writeUInt32LE(file.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0);
    cen.writeUInt16LE(20, 4);
    cen.writeUInt16LE(20, 6);
    cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(file.data.length, 20);
    cen.writeUInt32LE(file.data.length, 24);
    cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE(offset, 42);
    locals.push(local, name, file.data);
    central.push(cen, name);
    offset += local.length + name.length + file.data.length;
  }
  const centralBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralBuf, end]);
}
