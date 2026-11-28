import {readPackageBytes,listPackageEntries} from './file_capabilities.ts';
import {deviceRequestScope} from './agent_scope.ts';
export const SANDBOX_LIST_CAP = 2000;
export const SANDBOX_READ_CAP = 1024 * 1024;

const PKG_RE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/;

export interface SandboxEntry {
  name: string;
  type: 'd' | 'f' | 'l' | 'o';
  size: number;
  mode: number;
  mtime: number;
}

export interface SandboxListing {
  ok: true;
  path: string;
  count: number;
  truncated: boolean;
  entries: SandboxEntry[];
}

export interface SandboxRead {
  ok: true;
  path: string;
  /** Bytes actually returned (capped). */
  size: number;
  /** Full size on the device. */
  fsize: number;
  truncated: boolean;
  b64: string;
}

export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

export function assertPackage(pkg: string): string {
  const p = String(pkg ?? '').trim();
  if (!PKG_RE.test(p)) throw new Error('包名不正确');
  return p;
}

/** Absolute path with `.` and empty segments removed. `..` is refused, not resolved. */
export function normalizeAbs(raw: string): string {
  const path = String(raw ?? '').replace(/\\/g, '/').trim();
  if (!path.startsWith('/') || path.includes('\0') || /[\r\n]/.test(path)) throw new Error('这个路径不在该应用的沙盒里');
  const parts: string[] = [];
  for (const seg of path.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') throw new Error('这个路径不在该应用的沙盒里');
    parts.push(seg);
  }
  return '/' + parts.join('/');
}

export function pathInSandbox(pkg: string, abs: string): boolean {
  const roots = [
    `/data/data/${pkg}`,
    `/storage/emulated/0/Android/data/${pkg}`,
    `/storage/emulated/0/Android/obb/${pkg}`,
    `/sdcard/Android/data/${pkg}`,
    `/sdcard/Android/obb/${pkg}`,
  ];
  if (roots.some((r) => abs === r || abs.startsWith(r + '/'))) return true;
  const user = abs.match(/^\/data\/user(?:_de)?\/\d+\/([^/]+)(?:\/|$)/);
  return user?.[1] === pkg;
}

/** Package-private dirs plus the installed APK tree under /data/app/…/<pkg>-…/ */
export function pathOwnedByPackage(pkg: string, abs: string): boolean {
  if (pathInSandbox(pkg, abs)) return true;
  const esc = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^/data/app/(?:~~[^/]+/)?${esc}(?:-[^/]+)?(?:/|$)`).test(abs);
}

/** Any absolute device path. `..` and control characters stay refused. */
export function confineDevicePath(raw: string): string {
  try { return normalizeAbs(raw); }
  catch { throw new Error('路径无效'); }
}

export function confineSandboxPath(pkg: string, raw: string): string {
  const p = assertPackage(pkg);
  const abs = normalizeAbs(raw);
  if (!pathInSandbox(p, abs)) throw new Error('这个路径不在该应用的沙盒里');
  return abs;
}

export function confinePackagePath(pkg: string, raw: string): string {
  const p = assertPackage(pkg);
  const abs = normalizeAbs(raw);
  if (!pathOwnedByPackage(p, abs)) throw new Error('这个路径不属于该应用');
  return abs;
}

/** Cap for pulling APK-shipped .so files (sandbox text reads stay at SANDBOX_READ_CAP). */
export const PACKAGE_FILE_READ_CAP = 64 * 1024 * 1024;


export async function pullPackageFile(pkg:string,raw:string):Promise<SandboxRead>{const p=assertPackage(pkg);return capabilityRead(p,confinePackagePath(p,raw),PACKAGE_FILE_READ_CAP);}
export async function listDevicePath(raw:string):Promise<SandboxListing>{return capabilityList(assertPackage(deviceRequestScope()?.package||''),confineDevicePath(raw));}
export async function readDevicePath(raw:string):Promise<SandboxRead>{return capabilityRead(assertPackage(deviceRequestScope()?.package||''),confineDevicePath(raw),SANDBOX_READ_CAP);}
export async function listSandboxDir(pkg:string,raw:string):Promise<SandboxListing>{const p=assertPackage(pkg);return capabilityList(p,confineSandboxPath(p,raw));}
export async function readSandboxFile(pkg:string,raw:string):Promise<SandboxRead>{const p=assertPackage(pkg);return capabilityRead(p,confineSandboxPath(p,raw),SANDBOX_READ_CAP);}
async function capabilityList(pkg:string,path:string):Promise<SandboxListing>{
 const result=await listPackageEntries(pkg,path,SANDBOX_LIST_CAP);
 return {ok:true,path,count:result.entries.length,truncated:!result.complete,
   entries:result.entries.map(e=>({name:e.name,type:e.type==='directory'?'d':'f',size:e.size,mode:Number.isInteger(e.mode)?e.mode:0,mtime:e.mtime}))};
}
async function capabilityRead(pkg:string,path:string,cap:number):Promise<SandboxRead>{
 const result=await readPackageBytes(pkg,path,cap);
 return {ok:true,path,size:result.bytes.length,fsize:result.totalBytes,truncated:!result.complete,b64:result.bytes.toString('base64')};
}
