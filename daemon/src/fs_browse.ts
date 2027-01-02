// Device filesystem browsing through the target process (list_dir / read_file).
//
// The web file panel does not use this. It reads the app sandbox by package via sandbox_fs.ts,
// so the directory is visible when the process is gone. This module is the in-process view
// shared by MCP (fs_list / fs_read) and the session-only REST routes, including the device
// checks that read /proc/self. One implementation, so the two agent surfaces cannot drift.
//
// Reading a target file is an analysis capability, not a convenience: shared_prefs, keystores,
// certificates, config files and extraction scripts all live here. The agent caps a read at 1 MB
// and reports `truncated` honestly; the host never pretends a truncated read is complete.
import {sendCmd} from "./runtime_commands.ts";
import {downloadRuntimeFile} from "./artifact_service.ts";
import {sessions} from "./session_store.ts";
import {open} from 'node:fs/promises';

export interface BrowseDeps { send: typeof sendCmd }
const defaultDeps: BrowseDeps = { send: sendCmd };

export interface DeviceEntry {
  name: string;
  /** d = directory, f = regular file, l = symlink, o = other/stat-failed. */
  type: 'd' | 'f' | 'l' | 'o';
  size: number;
  mode: number;
  mtime: number;
}

export interface DirListing {
  ok: true;
  path: string;
  count: number;
  truncated: boolean;
  entries: DeviceEntry[];
}

export async function listDeviceDir(session: string, path: string, deps: BrowseDeps = defaultDeps): Promise<DirListing> {
  const p = String(path ?? '');
  if (!p) throw new Error('need path');
  const r = await deps.send(session, 'list_dir', { path: p }, 20_000);
  if (!r?.ok) throw new Error(`list_dir ${p} failed: ${r?.error ?? 'unknown error'}`);
  const entries: DeviceEntry[] = Array.isArray(r.entries) ? r.entries : [];
  return {
    ok: true,
    path: String(r.path ?? p),
    count: Number(r.count ?? entries.length),
    truncated: r.truncated === true,
    entries,
  };
}

/** A bounded, printable view of a byte buffer - enough to judge what a file is. */
export function summarizeFile(buf: Buffer, previewBytes = 2048): { bytes: number; binary: boolean; textPreview: string; lineCount: number } {
  const bytes = buf.length;
  const binary = buf.includes(0);
  const slice = buf.subarray(0, Math.max(0, previewBytes));
  const textPreview = slice.toString('latin1').replace(/[^\x09\x0a\x0d\x20-\x7e]/g, '.');
  const lineCount = buf.length ? buf.toString('latin1').split('\n').length : 0;
  return { bytes, binary, textPreview, lineCount };
}

/** Above this the full text is dropped: a 1 MB echo helps nobody and bloats the MCP reply. */
export const FILE_TEXT_LIMIT = 262_144;

export interface FileRead extends ReturnType<typeof summarizeFile> {
  ok: true;
  path: string;
  /** Bytes actually returned (agent caps at 1 MB). */
  size: number;
  /** Full size on the device, as reported by the agent's fstat. */
  fsize: number;
  truncated: boolean;
  /** The whole file as UTF-8 text, when includeText was set and the file passed the guards. */
  text?: string;
  /** Why `text` is absent even though includeText was set (never a silent omission). */
  textOmitted?: string;
  /** Present only when includeBase64 is set: the raw bytes, for binary targets. */
  b64?: string;
  base64Omitted?:string;
  lineCountComplete?:boolean;
  previewTruncated?:boolean;
  previewBytes?:number;
  artifact?:{sha256:string;path:string;size:number;complete:boolean;released:boolean;releaseError?:string;consistency:string};
}

function resolvePreviewBytes(raw: number | undefined, maxCap?: number): number {
  const n = Number(raw ?? 2048);
  const base = Number.isFinite(n) ? Math.max(0, Math.floor(n)) : 2048;
  return maxCap !== undefined ? Math.min(maxCap, base) : base;
}

export interface FileReadOptions {mode?:'preview'|'artifact';includeBase64?:boolean;includeText?:boolean;previewBytes?:number}
/** Explicit owned transfer. The full file stays on the Host; JSON contains only a small preview/receipt. */
export async function readRuntimeFileArtifact(session:string,path:string,opts:FileReadOptions={}):Promise<FileRead>{
  if(sessions.get(session)?.route?.kind!=='device-runtime')throw new Error('artifact mode requires a negotiated Runtime bulk source; legacy previews remain separate');
  const result=await downloadRuntimeFile(session,path),meta=result.meta,file=await open(meta.path,'r');
  const prefix=Buffer.alloc(Math.min(meta.size,65536));let read=0;
  try{while(read<prefix.length){const next=await file.read(prefix,read,prefix.length-read,read);if(!next.bytesRead)break;read+=next.bytesRead;}}finally{await file.close();}
  if(read!==prefix.length)throw new Error('Host artifact preview is missing committed bytes');
  const summary=summarizeFile(prefix,resolvePreviewBytes(opts.previewBytes,4096));
  const complete=meta.complete===true,all=prefix.length===meta.size;
  const value:FileRead={...summary,ok:true,path,size:meta.size,fsize:meta.requestedSize??meta.size,bytes:meta.size,previewBytes:summary.bytes,truncated:!complete,lineCountComplete:all,previewTruncated:!all,artifact:{sha256:meta.sha256,path:meta.path,size:meta.size,complete,released:result.released,...(result.releaseError?{releaseError:result.releaseError}:{}),consistency:'fixed-inode-live-version-checked; not an immutable snapshot'}};
  if(opts.includeBase64){if(all)value.b64=prefix.toString('base64');else value.base64Omitted='full file is a Host artifact; inline base64 is limited to 65536 bytes';}
  if(opts.includeText){if(!all)value.textOmitted='full file is a Host artifact; inline text is limited to 65536 bytes';else if(summary.binary)value.textOmitted='binary content (NUL byte present): use the Host artifact';else value.text=prefix.toString('utf8');}
  return value;
}

export async function readDeviceFile(session: string, path: string, opts: FileReadOptions = {}, deps: BrowseDeps = defaultDeps): Promise<FileRead> {
  const p = String(path ?? '');
  if (!p) throw new Error('need path');
  if(opts.mode==='artifact')return readRuntimeFileArtifact(session,p,opts);
  const r = await deps.send(session, 'read_file', { path: p }, 25_000);
  if (!r?.ok) {
    const rawErr = String(r?.error ?? 'unknown error');
    if (rawErr === 'LOCAL_FS_UNSUPPORTED_TYPE') {
      throw Object.assign(new Error(`LOCAL_FS_UNSUPPORTED_TYPE: ${p} is a directory or non-regular file (use fs_list to browse directories)`), { code: 'LOCAL_FS_UNSUPPORTED_TYPE' });
    }
    if (rawErr === 'LOCAL_FS_UNSUPPORTED_FILESYSTEM') {
      throw Object.assign(new Error(`LOCAL_FS_UNSUPPORTED_FILESYSTEM: ${p} is on a pseudo-filesystem (/proc, /sys, /dev) not supported by fs_read (use maps_query or process_list instead)`), { code: 'LOCAL_FS_UNSUPPORTED_FILESYSTEM' });
    }
    throw new Error(`read_file ${p} failed: ${rawErr}`);
  }
  if (typeof r.b64 !== 'string' || r.b64.length % 4 !== 0) throw new Error(`read_file ${p} returned a malformed base64 payload`);
  const runtime=sessions.get(session)?.route?.kind==='device-runtime';
  if(runtime&&r.b64.length>4*Math.ceil(65536/3))throw new Error('Runtime preview exceeds the 65536 byte cap; use fs_read mode:artifact');
  const buf = Buffer.from(r.b64, 'base64');
  if(runtime&&(buf.length>65536||buf.toString('base64')!==r.b64||r.size!==buf.length||!Number.isSafeInteger(r.fsize)||r.fsize<0||typeof r.truncated!=='boolean'))throw new Error('Runtime preview has malformed base64/size/fsize/truncation evidence');
  const truncated=r.truncated===true||runtime&&r.fsize!==buf.length;
  const summary = summarizeFile(buf, runtime ? resolvePreviewBytes(opts.previewBytes, 4096) : resolvePreviewBytes(opts.previewBytes));
  const base = {
    ok: true as const,
    path: String(r.path ?? p),
    size: Number(r.size ?? buf.length),
    fsize: Number.isFinite(Number(r.fsize)) ? Number(r.fsize) : buf.length,
    truncated,
    ...summary,
    ...(opts.includeBase64 ? { b64: r.b64 } : {}),
    ...(runtime?{lineCountComplete:!truncated,previewTruncated:truncated}:{}),
  };
  if (!opts.includeText) return base;
  // Binary content and huge files are where a full text field would be actively misleading (or
  // enormous), so they are reported as omitted with a reason instead of pasted regardless.
  if (summary.binary) return { ...base, textOmitted: 'binary content (NUL byte present): use textPreview or includeBase64' };
  if (summary.bytes > FILE_TEXT_LIMIT) return { ...base, textOmitted: `file is ${summary.bytes} bytes (limit ${FILE_TEXT_LIMIT}): use includeBase64 or a smaller target` };
  return { ...base, text: buf.toString('utf8') };
}
