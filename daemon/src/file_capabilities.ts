import {createHash} from 'node:crypto';
import {requireDeviceConnection} from './device_bridge.ts';
import {callDeviceDataCapability} from './device_data.ts';
import {DeviceError} from './device_protocol.ts';

/** Bounded, generation-pinned reads. The Device enforces package roots and FD /
 * inode rules; the Host validates every chunk before previewing or persisting. */
export async function readPackageBytes(pkg:string,path:string,cap:number,serial?:string){
  if(!Number.isSafeInteger(cap)||cap<1||cap>64*1024*1024)throw new DeviceError('INVALID_ARGUMENT','文件读取预算无效');
  const connection=await requireDeviceConnection(serial);const chunks:Buffer[]=[];
  let offset=0,total:number|undefined,revision:string|undefined;
  for(;;){
    const maxBytes=Math.min(65536,cap-offset);
    if(maxBytes===0)break;
    const result=await callDeviceDataCapability('files.read',{package:pkg,path,offset,maxBytes,...(revision?{revision}:{})},connection);
    if(result?.path!==path||result.offset!==offset||!Number.isSafeInteger(result.totalBytes)||result.totalBytes<0||typeof result.revision!=='string'||!result.revision||result.revision.length>256||typeof result.bytesBase64!=='string'||typeof result.complete!=='boolean')throw new DeviceError('INVALID_REPLY','文件分块元数据无效');
    const bytes=Buffer.from(result.bytesBase64,'base64');
    if(bytes.toString('base64')!==result.bytesBase64||bytes.length>maxBytes||offset+bytes.length>result.totalBytes||result.sha256!==createHash('sha256').update(bytes).digest('hex'))throw new DeviceError('INVALID_REPLY','文件分块长度或 SHA 校验失败');
    if(total!==undefined&&(total!==result.totalBytes||revision!==result.revision))throw new DeviceError('SOURCE_CHANGED','读取期间源文件变化；未拼接不同版本');
    total=result.totalBytes;revision=result.revision;
    chunks.push(bytes);offset+=bytes.length;
    if(result.complete!==(offset===total))throw new DeviceError('INVALID_REPLY','文件完整性声明与偏移不符');
    if(result.complete||offset===cap)break;
    if(bytes.length===0)throw new DeviceError('INVALID_REPLY','文件游标没有前进');
  }
  const bytes=Buffer.concat(chunks,offset);
  return {bytes,totalBytes:total??0,revision:revision??'',complete:offset===total,connectionId:connection.id};
}
export async function listPackageEntries(pkg:string,path:string,cap=2000,serial?:string){
  const connection=await requireDeviceConnection(serial);const entries:any[]=[];const names=new Set<string>();
  let offset=0,revision:string|undefined,complete=true;
  for(let page=0;page<Math.ceil(cap/200)+1;page++){
    const result=await callDeviceDataCapability('files.list',{package:pkg,path,offset,limit:Math.min(200,cap-entries.length),...(revision?{revision}:{})},connection);
    if(result?.path!==path||!Array.isArray(result.entries)||typeof result.revision!=='string'||!result.revision||typeof result.complete!=='boolean'||result.entries.length>Math.min(200,cap-entries.length))throw new DeviceError('INVALID_REPLY','文件目录页无效');
    if(revision!==undefined&&revision!==result.revision)throw new DeviceError('SOURCE_CHANGED','目录分页期间已变化');
    revision=result.revision;complete&&=result.complete;
    for(const entry of result.entries){
      if(typeof entry?.name!=='string'||!entry.name||entry.name==='.'||entry.name==='..'||/[\x00-\x1f\x7f/\\]/.test(entry.name)||!['file','directory'].includes(entry.type)||!Number.isSafeInteger(entry.size)||entry.size<0||!Number.isFinite(entry.mtime)||entry.mtime<0||names.has(entry.name))throw new DeviceError('INVALID_REPLY','目录含无效或重复项目');
      names.add(entry.name);entries.push(entry);
    }
    if(result.nextOffset===null)return {entries,complete,revision};
    if(entries.length===cap)return {entries,complete:false,revision};
    if(!Number.isSafeInteger(result.nextOffset)||result.nextOffset<=offset||!result.entries.length)throw new DeviceError('INVALID_REPLY','目录游标没有前进');
    offset=result.nextOffset;
  }
  throw new DeviceError('PAGE_LIMIT','目录分页超出预算');
}
