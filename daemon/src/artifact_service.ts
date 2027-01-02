// Artifact writing, streaming downloads and explicit artifact/index maintenance.
import {dumps, pruneArtifacts, rememberDump} from "./artifact_store.ts";
import {readFile, writeFile, open, unlink, rename} from "node:fs/promises";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {writeFileSync, existsSync} from "node:fs";
import {checkpoint, localEffect} from "./execution_context.ts";
import {deleteDexDocument} from "./dex_index.ts";
import {log} from "./host_environment.ts";
import {settings} from "./host_settings.ts";
import {type DumpMeta} from "./host_types.ts";
import {createHash, randomUUID} from "node:crypto";
import {captureFile} from "./storage.ts";
import {broadcast} from "./live_events.ts";
import {sessions} from "./session_store.ts";
import {sendCmd} from "./runtime_commands.ts";
import {readRuntimeOwnedBulk} from "./runtime_gateway.ts";
// ---- dump buffer helpers (b64|sha → Buffer / file path) ------------------
export async function dumpBuf(a: any): Promise<Buffer> {
  if (a.b64) return Buffer.from(a.b64, 'base64');
  if (a.sha && dumps.get(a.sha)) {
    try { return await readFile(dumps.get(a.sha)!.path); }
    catch { const e: any = new Error('dump missing'); e.status = 404; throw e; }   // registry knows it, disk lost it
  }
  const e: any = new Error('need b64 or known sha'); e.status = 400; throw e;
}

// File-path variant for the shell-out analyzers (llvm-objdump/readelf need a path, not a
// Buffer). Known sha → its stored path (no copy); b64 → a unique temp file the caller unlinks.
let tmpSeq = 0;

export async function dumpBufPath(a: any): Promise<{ path: string; tmp: string | null }> {
  if (a.sha && dumps.get(a.sha)) return { path: dumps.get(a.sha)!.path, tmp: null };
  if (a.b64) { const tmp = join(tmpdir(), `adh_so_${Date.now()}_${++tmpSeq}.so`); writeFileSync(tmp, Buffer.from(a.b64, 'base64')); return { path: tmp, tmp }; }
  const e: any = new Error('need b64 or known sha'); e.status = 400; throw e;
}


// ---- dump engine ---------------------------------------------------------
function inferKind(b: Buffer): string {
  if (b.length >= 4 && b[0] === 0x64 && b[1] === 0x65 && b[2] === 0x78 && b[3] === 0x0a) return 'dex';
  if (b.length >= 4 && b[0] === 0x63 && b[1] === 0x64 && b[2] === 0x65 && b[3] === 0x78) return 'cdex';
  if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'so';
  if (b.length >= 2 && b[0] === 0x50 && b[1] === 0x4b) return 'zip';
  if (b.length >= 4 && b[0] === 0x76 && b[1] === 0x64 && b[2] === 0x65 && b[3] === 0x78) return 'vdex';
  if (b.length >= 4 && b[0] === 0x6f && b[1] === 0x61 && b[2] === 0x74 && b[3] === 0x0a) return 'oat';
  return 'region';
}


// Explicit artifact maintenance, wired to the dex index. Never called by import, startup,
// settings patches or artifact writes. Failures remain observable to the maintenance caller.
export function pruneArtifactsAndIndex(protectSha?: string) {
  checkpoint();
  try {
    const r = pruneArtifacts((sha) => {
      try { deleteDexDocument(sha); }
      catch (e) { log(`[artifacts] 索引行未删除 ${sha.slice(0, 16)}(已删文件，索引将留下陈旧行):`, (e as Error).message); }
    }, protectSha);
    if (r.removed || r.failed) {
      log(`[artifacts] 回收 ${r.removed} 个（释放 ${(r.bytesFreed / 1048576).toFixed(1)} MiB，`
        + `剩余 ${(r.remainingBytes / 1048576).toFixed(1)} MiB / 上限 ${(settings.artifacts.maxBytes / 1048576).toFixed(0)} MiB，保留 ${r.kept}）`
        + (r.failed ? `，${r.failed} 个删除失败` : ''));
    }
    return r;
  } catch (e) { log('[artifacts] 回收失败:', (e as Error).message); return null; }
}


// Persist an in-memory buffer as a dump artifact, in the same store, directory and naming scheme
// dumpRegion uses, so everything downstream (dumps_list, /api/dumps/download, dex_index by sha)
// works on it unchanged.
//
// This exists because the repair routes used to hand the repaired dex back INLINE as base64. For a
// real packed target that is a 120 MB dex -> a 160 MB reply, which overflows the MCP/HTTP reply and
// leaves the caller with something it cannot use anyway (it already had the bytes). Returning the
// sha and a stored artifact instead makes the repaired dex indexable and downloadable like any
// other dump.
export async function persistArtifact(
  buf: Buffer,
  fields: Pick<DumpMeta, 'source' | 'addr' | 'tag' | 'sessionId' | 'package'>,
  opts: { requestedSize?: number; complete?: boolean; note?: string } = {},
): Promise<{ meta: DumpMeta; dedup: boolean }> {
  const sha = createHash('sha256').update(buf).digest('hex');
  const existing = dumps.get(sha);
  if (existing) return { meta: existing, dedup: true };
  const kind = inferKind(buf);
  checkpoint();
  const path = captureFile(`${sha.slice(0, 16)}.${kind}.bin`);
  if (!existsSync(path)) await writeFile(path, buf);
  const meta: DumpMeta = {
    sha256: sha, size: buf.length,
    requestedSize: opts.requestedSize ?? buf.length,
    complete: opts.complete ?? true,
    ...fields, capturedAt: Date.now(), path, kind,
    ...(opts.note ? { note: opts.note } : {}),
  };
  rememberDump(meta);
  broadcast('dump.new', meta);

  return { meta, dedup: false };
}


/** Streamed artifact commit shared by memory/file bulk. No concatenated whole dump or inline MCP
 * result: sync the temporary file, then publish its verified hash/size/provenance after rename. */
export async function persistArtifactStream(chunks:AsyncIterable<Buffer>,fields:Pick<DumpMeta,'source'|'addr'|'tag'|'sessionId'|'package'>,requestedSize:number,note:string):Promise<{meta:DumpMeta;dedup:boolean;recorded:boolean}>{
  const tmp=captureFile('bulk-'+randomUUID()+'.partial'),file=await open(tmp,'wx',0o600),hash=createHash('sha256');let size=0,prefix=Buffer.alloc(0),closed=false;
  try{
    for await(const chunk of chunks){checkpoint(fields.sessionId);if(chunk.length>65536||size+chunk.length>requestedSize)throw new Error('bulk artifact exceeded its fixed byte budget');if(prefix.length<16)prefix=Buffer.concat([prefix,chunk.subarray(0,16-prefix.length)]);hash.update(chunk);let offset=0;while(offset<chunk.length){const written=await file.write(chunk,offset,chunk.length-offset);if(written.bytesWritten<1)throw new Error('artifact write made no progress');offset+=written.bytesWritten;}size+=chunk.length;}
    await file.sync();await file.close();closed=true;checkpoint(fields.sessionId);
    const sha=hash.digest('hex'),existing=dumps.get(sha),complete=size===requestedSize;
    if(existing){await unlink(tmp);return{meta:{...existing,...fields,size,requestedSize,complete,note},dedup:true,recorded:false};}
    const kind=inferKind(prefix),path=captureFile(`${sha}.${kind}.bin`);
    await rename(tmp,path);
    const meta:DumpMeta={sha256:sha,size,requestedSize,complete,...fields,path,kind,capturedAt:Date.now(),note};
    localEffect(()=>rememberDump(meta,{requireProvenance:true}),{kind:'host',action:'artifact.bulk.commit',session:fields.sessionId});broadcast('dump.new',meta);return{meta,dedup:false,recorded:true};
  }catch(error){if(!closed)await file.close().catch(()=>{});await unlink(tmp).catch(()=>{});throw error;}
}

function bulkBytes(reply:any,want:number):Buffer {
  if(!reply||reply.ok!==true||typeof reply.b64!=='string')throw new Error(reply?.error??'bulk read failed');
  const body=Buffer.from(reply.b64,'base64');
  if(body.toString('base64')!==reply.b64||body.length>want||reply.read!==undefined&&reply.read!==body.length)throw new Error('bulk bytes/count are invalid');
  return body;
}

export async function downloadRuntimeFile(sid:string,path:string):Promise<{meta:DumpMeta;dedup:boolean;recorded:boolean;released:boolean;releaseError?:string}>{
  const session=sessions.get(sid);if(session?.route?.kind!=='device-runtime')throw new Error('authenticated Runtime file source required');
  const prepared=await sendCmd(sid,'bulk_prepare',{source:'file',path},15000);
  if(prepared?.ok!==true||!/^[a-f0-9]{64}$/.test(prepared.transferId??'')){
    const detail=typeof prepared?.error==='string'&&prepared.error.trim()?prepared.error.trim():'';
    const err=new Error(detail?`bulk_prepare ${path} failed: ${detail} (no guessed resource was released)`:'invalid prepared file identity; no guessed resource was released');
    if(typeof prepared?.code==='string'&&prepared.code)(err as any).code=prepared.code;
    throw err;
  }
  const size=Number(prepared.size),transferId=prepared.transferId;
  async function* chunks(){let offset=0;while(offset<size){const want=Math.min(65536,size-offset),reply=await readRuntimeOwnedBulk(sid,'file',transferId,{offset:String(offset),size:want},15000),body=bulkBytes(reply,want);if(reply.transferId!==transferId||reply.offset!==String(offset)||reply.nextOffset!==String(offset+body.length)||reply.totalBytes!==String(size)||!body.length)throw new Error('prepared file source changed or a bulk chunk is missing');offset+=body.length;yield body;if(body.length<want)break;}}
  let result:Awaited<ReturnType<typeof persistArtifactStream>>|undefined,error:unknown,released=false,releaseError:string|undefined;
  try{if(typeof prepared.size!=='string'||!/^(0|[1-9][0-9]*)$/.test(prepared.size)||BigInt(prepared.size)>512n*1024n*1024n)throw new Error('invalid or oversized prepared file descriptor');result=await persistArtifactStream(chunks(),{source:'agent-file',addr:'',tag:path,sessionId:sid,package:session.package},size,'fixed-inode-live-version-checked; source is not an immutable snapshot');}catch(e){error=e;}
  finally{try{released=(await sendCmd(sid,'bulk_release',{transferId},5000)).ok===true;if(!released)releaseError='Runtime did not acknowledge exact prepared file release';}catch(e){releaseError=(e as Error).message;}}
  if(error)throw error;return{...result!,released,...(releaseError?{releaseError}:{})};
}


// Dump [addr, addr+size) by orchestrating chunked agent reads, then sha256 + dedup + persist.
export async function dumpRegion(sid: string, addrHex: string, size: number, tag: string): Promise<{ meta: DumpMeta; dedup: boolean; recorded?: boolean }> {
  // Validate before doing anything: Number(undefined) is NaN, and `while (remaining > 0)` with NaN
  // does nothing - the old code then hashed an empty buffer and reported a successful 0-byte dump.
  if (!Number.isSafeInteger(size) || size <= 0) throw new Error(`dump size must be a positive integer (got ${size})`);
  const DUMP_MAX = 512 * 1024 * 1024;
  if (size > DUMP_MAX) throw new Error(`dump size ${size} exceeds the ${DUMP_MAX} byte cap`);
  const runtime=sessions.get(sid);
  if(runtime?.route?.kind==='device-runtime'){
    async function* chunks(){let addr=BigInt('0x'+addrHex),remaining=size;while(remaining>0){const want=Math.min(65536,remaining),reply=await sendCmd(sid,'read',{addr:addr.toString(16),size:want},20000),body=bulkBytes(reply,want);if(!body.length)break;yield body;addr+=BigInt(body.length);remaining-=body.length;if(body.length<want)break;}}
    return persistArtifactStream(chunks(),{source:'memory',addr:addrHex,tag,sessionId:sid,package:runtime.package},size,'live-nonatomic memory read; complete describes transferred bytes, not a process snapshot');
  }
  const CHUNK = 1 << 20;                          // matches agent per-read cap
  let addr = BigInt('0x' + addrHex);
  const parts: Buffer[] = [];
  let remaining = size;
  while (remaining > 0) {
    const want = Math.min(CHUNK, remaining);
    const r = await sendCmd(sid, 'read', { addr: addr.toString(16), size: want }, 20_000);
    if (!r.ok) { if (parts.length) break; throw new Error(`read failed @0x${addr.toString(16)}: ${r.error}`); }
    // A mid-dump failure keeps what arrived, but the meta below says so (complete:false).
    const b = Buffer.from(r.b64, 'base64');
    parts.push(b);
    addr += BigInt(b.length);
    remaining -= b.length;
    if (b.length < want) break;                   // short read (unreadable tail)
  }
  const buf = Buffer.concat(parts);
  const sha = createHash('sha256').update(buf).digest('hex');
  const existing = dumps.get(sha);
  // Dedup by content, but describe THIS request: the stored meta carries the completeness of the
  // request that created it. A short read whose bytes match an earlier artifact used to inherit
  // that artifact meta (complete:true, a smaller requestedSize), so a truncated dump came back
  // looking whole.
  if (existing) {
    // Two different things must not be confused here:
    //  - the BYTES are the old artifact (that is the point of dedup, and no new record is written
    //    and no dump.new is broadcast — the store's entry is unchanged);
    //  - the REQUEST is this one (who asked, for which range, in which session). Returning the old
    //    meta verbatim made a panel dump of an already-known range look like a `mcp` artifact from
    //    a previous session, while the caller still promised "written to the record list".
    const s = sessions.get(sid);
    return {
      meta: {
        ...existing,
        size: buf.length,
        requestedSize: size,
        complete: buf.length === size,
        tag: tag || existing.tag,
        addr: addrHex,
        sessionId: sid,
        package: s?.package ?? existing.package,
      },
      dedup: true,
      // Explicit for callers: nothing was added to the record list for this call.
      recorded: false,
    };
  }
  const s = sessions.get(sid);
  const kind = inferKind(buf);
  checkpoint();
  const path = captureFile(`${sha.slice(0, 16)}.${kind}.bin`);
  if (!existsSync(path)) await writeFile(path, buf);
  const complete = buf.length === size;
  const meta: DumpMeta = {
    sha256: sha, size: buf.length, requestedSize: size, complete, source: 'region', addr: addrHex, tag,
    sessionId: sid, package: s?.package ?? '?', capturedAt: Date.now(), path, kind,
  };
  rememberDump(meta);
  broadcast('dump.new', meta);

  return { meta, dedup: false };
}
