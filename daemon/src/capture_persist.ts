import {captureHistoryIfOpen,captureHistoryFor} from './capture_history.ts';
import {scanJsonlSync,jsonlScanStats,JSONL_MAX_LINE_BYTES,type JsonlLine,type JsonlScanStats} from './jsonl_stream.ts';
import {captureMatchesScope,deviceRequestScope,captureDeviceKey,captureScopeKey,type AgentDeviceBinding} from './agent_scope.ts';
// Package-scoped capture log on disk. Agent still only rings+drains; Host owns the durable store.
// Layout: {dataDir}/packages/<package>/captures.jsonl — one JSON object per line.
import {
  appendFileSync, closeSync, existsSync, fstatSync, fsyncSync, mkdirSync, openSync, readFileSync, readSync,
  readdirSync, renameSync, unlinkSync, writeSync, rmSync, statSync,
} from 'node:fs';
import { join } from 'node:path';
import {randomUUID} from 'node:crypto';

// Subset of Host Capture needed for disk — kept local so this module never imports state.ts.
export interface PersistedCapture {
  id: number;
  sessionId: string;
  deviceBinding?:Readonly<AgentDeviceBinding>;
  source: string;
  func: string;
  algo: string;
  op: string;
  category: string;
  inl: number;
  tid: number;
  tsNs: number;
  ts: number;
  hex: string;
  preview: string;
  package?: string;
  conn?: string;
  keyHex?: string;
  ivHex?: string;
  outHex?: string;
  path?: string;
  callStack?: string;
  outl?:number; keyl?:number; ivl?:number;
  recordSchema?:string; javaTarget?:string; javaTargetTruncated?:boolean; javaHookId?:number;
  captureMethodId?:string; inputBytesPresent?:boolean; inputScope?:string;
  cryptoObjectId?:string; cryptoFlowId?:string; inputTotalBytes?:string; inputUpdateCount?:number;
  inputComplete?:boolean; inputTruncated?:boolean; inputGap?:boolean;
  cryptoFamily?:string; outputTotalBytes?:string; outputComplete?:boolean; outputTruncated?:boolean; outputGap?:boolean;
  aadHex?:string; aadl?:number; aadTotalBytes?:string; aadUpdateCount?:number; aadComplete?:boolean; aadTruncated?:boolean; aadGap?:boolean;
  initializationObserved?:boolean; keyBytesPresent?:boolean; ivBytesPresent?:boolean;


}

function retentionKey(c:{deviceBinding?:Readonly<AgentDeviceBinding>}){return captureDeviceKey(c.deviceBinding)??'legacy-unverified';}
const PKG_RE = /^[a-zA-Z0-9._-]+$/;

// Reject path traversal and junk so a package name never escapes packages/.
export function safePackageDirName(pkg: string): string | null {
  if (!pkg || pkg === '?' || pkg === '.' || pkg === '..' || !PKG_RE.test(pkg)) return null;
  return pkg;
}

export function packageCapturesPath(dataDir: string, pkg: string): string | null {
  const safe = safePackageDirName(pkg);
  if (!safe) return null;
  return join(dataDir, 'packages', safe, 'captures.jsonl');
}

export function appendCaptureLine(dataDir: string, entry: PersistedCapture): void {
  const pkg = entry.package && entry.package !== '?' ? entry.package : '';
  const path = packageCapturesPath(dataDir, pkg);
  if (!path) return;
  mkdirSync(join(dataDir, 'packages', safePackageDirName(pkg)!), { recursive: true });
  appendFileSync(path, JSON.stringify(entry) + '\n');
}

export function appendCaptureLines(dataDir: string, pkg: string, entries: PersistedCapture[]): void {
  const path = packageCapturesPath(dataDir, pkg);
  if (!path || entries.length === 0) return;
  mkdirSync(join(dataDir, 'packages', safePackageDirName(pkg)!), { recursive: true });
  appendFileSync(path, entries.map((entry) => JSON.stringify(entry)).join('\n') + '\n');
}

// 单条删除不重写主文件（可能几百 MB）：packages/<pkg>/captures.deleted.jsonl 追加墓碑，
// 恢复、分页、详情、导出所有读取路径统一过滤。
const deletedIdsCache = new Map<string, Set<number>>();

export function deletedCaptureIds(dataDir: string, pkg: string): Set<number> {
  const safe = safePackageDirName(pkg);
  const empty = new Set<number>();
  if (!safe) return empty;
  const path = join(dataDir, 'packages', safe, 'captures.deleted.jsonl');
  const cached = deletedIdsCache.get(path);
  if (cached) return cached;
  if (existsSync(path)) {
    try {
      for (const line of scanJsonlSync(path)) {
        try {
          const id = Number((JSON.parse(line.text) as { id?: number }).id);
          if (Number.isFinite(id)) empty.add(id);
        } catch { /* skip corrupt line */ }
      }
    } catch { /* unreadable → treat as none */ }
  }
  deletedIdsCache.set(path, empty);
  return empty;
}

export function markCaptureDeleted(dataDir: string, pkg: string, id: number): void {
  const safe = safePackageDirName(pkg);
  if (!safe || !Number.isFinite(id) || id <= 0) return;
  mkdirSync(join(dataDir, 'packages', safe), { recursive: true });
  appendFileSync(join(dataDir, 'packages', safe, 'captures.deleted.jsonl'), JSON.stringify({ id }) + '\n');
  deletedCaptureIds(dataDir, safe).add(id);
  captureHistoryIfOpen(dataDir)?.deleteMany([id]);
}

interface RetentionPlan {before:number;remaining:number;keepFrom:Map<string,number>;retain:number;cutoff:number;identity:ReturnType<typeof statSync>}
function retentionPlan(file:string,retain:number,cutoff:number):RetentionPlan {
  const counts=new Map<string,number>(),keepFrom=new Map<string,number>(),identity=statSync(file);
  let before=0,remaining=0;
  // One threshold per device, not a Set/string for every row in a gigabyte log.
  for(const line of scanJsonlSync(file,{reverse:true,strict:true})){
    before++;
    try{
      const c=JSON.parse(line.text),ts=Number(c.ts)||0;
      if(cutoff&&ts&&ts<cutoff)continue;
      if(retain>0){const key=retentionKey(c),n=Math.min(retain+1,(counts.get(key)??0)+1);counts.set(key,n);if(n>retain)continue;keepFrom.set(key,line.offset);}
    }catch{/* Keep corrupt JSON exactly as before; never delete unknown data on maintenance. */}
    remaining++;
  }
  return {before,remaining,keepFrom,retain,cutoff,identity};
}
function keepPlannedLine(line:JsonlLine,plan:RetentionPlan):boolean {
  try{const c=JSON.parse(line.text),ts=Number(c.ts)||0;if(plan.cutoff&&ts&&ts<plan.cutoff)return false;return plan.retain<1||line.offset>=(plan.keepFrom.get(retentionKey(c))??Infinity);}
  catch{return true;}
}
function rewriteRetained(file:string,plan:RetentionPlan):void {
  if(plan.before===plan.remaining)return;
  const tmp=file+'.tmp-'+randomUUID();let fd:number|undefined;
  try{
    fd=openSync(tmp,'wx');
    for(const line of scanJsonlSync(file,{strict:true})){
      if(!keepPlannedLine(line,plan))continue;
      const bytes=Buffer.from(line.text+(line.terminated?'\n':''),'utf8');let at=0;
      while(at<bytes.length)at+=writeSync(fd,bytes,at,bytes.length-at);
    }
    fsyncSync(fd);closeSync(fd);fd=undefined;
    const current=statSync(file),old=plan.identity;
    if(current.size!==old.size||current.ino!==old.ino||current.mtimeMs!==old.mtimeMs||current.ctimeMs!==old.ctimeMs)throw new Error('capture log changed during maintenance; original file was not replaced');
    if(plan.remaining)renameSync(tmp,file);else unlinkSync(file);
  }finally{if(fd!==undefined)closeSync(fd);if(existsSync(tmp))unlinkSync(tmp);}
}

// Keep the newest retain rows per device for one package (explicit maintenance only).
export function trimPackageCapturesFile(dataDir: string, pkg: string, retain: number): void {
  const path = packageCapturesPath(dataDir, pkg);
  if (!path || !existsSync(path) || retain < 1) return;
  rewriteRetained(path,retentionPlan(path,retain,0));
}

/** Preview or explicitly enforce both disk rules. Read failures are reported, never success. */
export function retainCaptureFiles(dataDir: string, policy: { retain: number; maxAgeDays: number }, dryRun = true, now = Date.now()) {
  const packages: { package: string; before: number; remaining: number; removed: number }[] = [];
  const errors: string[] = [];
  const root = join(dataDir, 'packages');
  if (!existsSync(root)) return { packages, removed: 0, errors };
  for (const name of readdirSync(root)) {
    if (!safePackageDirName(name)) continue;
    const path = join(root, name, 'captures.jsonl');
    if (!existsSync(path)) continue;
    try {
      const cutoff = policy.maxAgeDays > 0 ? now - policy.maxAgeDays * 86400000 : 0;
      const plan=retentionPlan(path,policy.retain,cutoff),removed=plan.before-plan.remaining;
      if(!dryRun)rewriteRetained(path,plan);
      packages.push({ package: name, before: plan.before, remaining: plan.remaining, removed });
    } catch (error) { errors.push(`${name}: ${(error as Error).message}`); }
  }
  return { packages, removed: packages.reduce((n, p) => n + p.removed, 0), errors };
}

// Load durable captures from every packages/<pkg>/captures.jsonl (newest retain lines each).
export function loadCapturesFromDisk(dataDir: string, retain: number,report?:(file:string,stats:JsonlScanStats)=>void): PersistedCapture[] {
  const root = join(dataDir, 'packages');
  if (!existsSync(root)) return [];
  const out: PersistedCapture[] = [];
  for (const name of readdirSync(root)) {
    if (!safePackageDirName(name)) continue;
    const path = join(root, name, 'captures.jsonl');
    if (!existsSync(path)) continue;
    const deleted = deletedCaptureIds(dataDir, name);
    const counts=new Map<string,number>(),stats=jsonlScanStats();
    try{for (const line of scanJsonlSync(path,{reverse:true,stats})) {
      try {
        const c = JSON.parse(line.text) as PersistedCapture;
        if(retain>0){const key=retentionKey(c),n=Math.min(retain+1,(counts.get(key)??0)+1);counts.set(key,n);if(n>retain)continue;}
        if (!c || typeof c.id !== 'number') continue;
        if (deleted.size && deleted.has(c.id)) continue;
        if (!c.package) c.package = name;
        if (captureMatchesScope(c)) out.push(c);
      } catch {
        // skip corrupt line
      }
    }}catch{/* Unreadable files cannot be restored; other packages remain available. */}
    if(stats.oversizedLines||stats.invalidUtf8Lines)report?.(path,stats);
  }
  out.sort((a, b) => a.id - b.id || a.ts - b.ts);
  return out;
}

export interface PackageCaptureStat {
  package: string;
  lines: number;
  bytes: number;
  oldestTs: number;
  newestTs: number;
}

/** Per-package disk stats for the packages/<pkg>/captures.jsonl logs. */
function listLegacyPackageCaptureStats(dataDir: string): PackageCaptureStat[] {
  const root=join(dataDir,'packages');if(!existsSync(root))return [];
  const scoped=!!(captureScopeKey()||deviceRequestScope()?.package),out:PackageCaptureStat[]=[];
  for(const name of readdirSync(root)){
    if(!safePackageDirName(name))continue;const path=join(root,name,'captures.jsonl');if(!existsSync(path))continue;
    let bytes=0,lines=0,oldestTs=0,newestTs=0;
    try{
      const stats=jsonlScanStats(),deleted=scoped?deletedCaptureIds(dataDir,name):null;
      if(!scoped)bytes=statSync(path).size;
      for(const line of scanJsonlSync(path,{stats})){try{const c=JSON.parse(line.text);
        if(scoped){if(deleted!.has(c.id)||!captureMatchesScope({...c,package:c.package||name}))continue;lines++;bytes+=line.bytes+1;}
        const ts=Number(c.ts)||0;if(!oldestTs||(ts&&ts<oldestTs))oldestTs=ts;if(ts>newestTs)newestTs=ts;
      }catch{/* Unproven/corrupt lines remain global disk metadata only, never attributed to a phone. */}}
      if(!scoped)lines=stats.lines;
    }catch{continue;}
    if(scoped&&!lines)continue;
    // Scoped bytes describe retained serialized records, not the physical shared-file allocation.
    out.push({package:name,lines,bytes,oldestTs,newestTs});
  }
  return out.sort((a,b)=>a.package.localeCompare(b.package));
}

function captureHistoryForRead(dataDir:string){return captureHistoryIfOpen(dataDir)??(existsSync(join(dataDir,'capture-history.sqlite'))?captureHistoryFor(dataDir):undefined);}
/** SQLite is authoritative. Merge only legacy rows absent from that archive, honoring
 * tombstones and authenticated scope on both sources. Iteration does not load the DB in RAM. */
function* mergedPackageCaptures(dataDir:string,pkg:string,history:NonNullable<ReturnType<typeof captureHistoryForRead>>):Generator<{record:any;text:string}>{
  const deleted=deletedCaptureIds(dataDir,pkg);
  for(const record of history.records(pkg))if(!deleted.has(record.id)&&captureMatchesScope(record))yield{record,text:JSON.stringify(record)};
  const path=packageCapturesPath(dataDir,pkg);if(!path||!existsSync(path))return;
  for(const line of scanJsonlSync(path,{strict:true})){
    let record:any;try{record=JSON.parse(line.text);}catch{continue;}
    if(!record||!Number.isSafeInteger(record.id)||deleted.has(record.id))continue;
    record={...record,package:record.package||pkg};if(!captureMatchesScope(record))continue;
    const archived=history.find(record.id);if(archived&&archived.package===pkg&&captureDeviceKey(archived.deviceBinding)===captureDeviceKey(record.deviceBinding))continue;
    yield{record,text:line.text};
  }
}
export function listPackageCaptureStats(dataDir:string):PackageCaptureStat[]{
  const history=captureHistoryForRead(dataDir);if(!history)return listLegacyPackageCaptureStats(dataDir);
  const root=join(dataDir,'packages'),pkgs=new Set(history.packages());
  if(existsSync(root))for(const name of readdirSync(root))if(safePackageDirName(name)&&existsSync(join(root,name,'captures.jsonl')))pkgs.add(name);
  const out:PackageCaptureStat[]=[];
  for(const pkg of pkgs){let bytes=0,lines=0,oldestTs=0,newestTs=0;
    for(const {record,text}of mergedPackageCaptures(dataDir,pkg,history)){lines++;bytes+=Buffer.byteLength(text)+1;const ts=Number(record.ts)||0;if(ts&&(!oldestTs||ts<oldestTs))oldestTs=ts;newestTs=Math.max(newestTs,ts);}
    if(lines)out.push({package:pkg,lines,bytes,oldestTs,newestTs});
  }
  return out.sort((a,b)=>a.package.localeCompare(b.package));
}

/** Delete one package's captures.jsonl (and its directory if empty). */
export function clearPackagePersistedCaptures(dataDir: string, pkg: string): string[] {
  captureHistoryIfOpen(dataDir)?.clearWhere(captureScopeKey(),pkg);
  const errors: string[] = [];
  const safe = safePackageDirName(pkg);
  if (!safe) return [`包名不正确: ${pkg}`];
  const dir = join(dataDir, 'packages', safe);
  const path = join(dir, 'captures.jsonl');
  if(captureScopeKey()){
    // Tombstones preserve other phones, unknown history and malformed rows byte-for-byte.
    if(existsSync(path))try{for(const line of scanJsonlSync(path)){try{const c=JSON.parse(line.text);if(captureMatchesScope({...c,package:c.package||pkg}))markCaptureDeleted(dataDir,pkg,c.id);}catch{}}}catch(e){errors.push((e as Error).message);}
    return errors;
  }
  try { if (existsSync(path)) unlinkSync(path); } catch (e) { errors.push(`${path}: ${(e as Error).message}`); }
  try {
    if (existsSync(dir) && readdirSync(dir).length === 0) rmSync(dir, { recursive: true, force: true });
  } catch (e) { errors.push(`${dir}: ${(e as Error).message}`); }
  return errors;
}

/** Drop records older than maxAgeDays from each package file. maxAgeDays<=0 means no age prune. */
export function pruneCapturesOlderThan(dataDir: string, maxAgeDays: number, now = Date.now()): number {
  if (maxAgeDays <= 0) return 0;
  const cutoff = now - maxAgeDays * 86400000;
  const root = join(dataDir, 'packages');
  if (!existsSync(root)) return 0;
  let dropped = 0;
  for (const name of readdirSync(root)) {
    if (!safePackageDirName(name)) continue;
    const path = join(root, name, 'captures.jsonl');
    if (!existsSync(path)) continue;
    try{const plan=retentionPlan(path,0,cutoff);rewriteRetained(path,plan);dropped+=plan.before-plan.remaining;}
    catch{/* Failed scans/replacements preserve the source, rather than deleting unknown bytes. */}
  }
  return dropped;
}

/** Compatibility text export is bounded. Larger exports need a streamed artifact, not MCP JSON. */
function readLegacyPackageCapturesJsonl(dataDir: string, pkg: string): string | null {
  const path = packageCapturesPath(dataDir, pkg);
  if (!path || !existsSync(path)) return null;
  const tooLarge=()=>Object.assign(new Error('Capture text export exceeds 64 MiB; use a paged query or streamed artifact'),{code:'CAPTURE_EXPORT_TOO_LARGE'});
  if(!captureScopeKey()&&!deviceRequestScope()?.package){if(statSync(path).size>JSONL_MAX_LINE_BYTES)throw tooLarge();return readFileSync(path,'utf8');}
  const lines:string[]=[];let bytes=0;
  for(const line of scanJsonlSync(path,{strict:true})){
    let c:any;try{c=JSON.parse(line.text);}catch{continue;}
    if(!c||!captureMatchesScope({...c,package:c.package||pkg}))continue;
    bytes+=line.bytes+(lines.length?1:0);if(bytes>JSONL_MAX_LINE_BYTES)throw tooLarge();lines.push(line.text);
  }
  return lines.join('\n');
}

export function readPackageCapturesJsonl(dataDir:string,pkg:string):string|null{
  if(!safePackageDirName(pkg))return null;
  const history=captureHistoryForRead(dataDir);if(!history)return readLegacyPackageCapturesJsonl(dataDir,pkg);
  const rows:{id:number;text:string}[]=[];let bytes=0;
  for(const {record,text}of mergedPackageCaptures(dataDir,pkg,history)){
    bytes+=Buffer.byteLength(text)+1;if(bytes>JSONL_MAX_LINE_BYTES)throw Object.assign(new Error('Capture text export exceeds 64 MiB; use a paged query or streamed artifact'),{code:'CAPTURE_EXPORT_TOO_LARGE'});
    rows.push({id:record.id,text});
  }
  return rows.length?rows.sort((a,b)=>a.id-b.id).map(row=>row.text).join('\n')+'\n':null;
}

// Drop the entire packages/ tree under dataDir.
export function clearAllPersistedCaptures(dataDir: string): string[] {
  captureHistoryIfOpen(dataDir)?.clearWhere(captureScopeKey(),deviceRequestScope()?.package);
  const errors: string[] = [];
  const root = join(dataDir, 'packages');
  if (!existsSync(root)) return errors;
  if(captureScopeKey()){for(const name of readdirSync(root))if(safePackageDirName(name))errors.push(...clearPackagePersistedCaptures(dataDir,name));return errors;}
  try {
    rmSync(root, { recursive: true, force: true });
  } catch (e) {
    errors.push(`${root}: ${(e as Error).message}`);
    // Best-effort per file if the tree delete failed mid-way.
    try {
      for (const name of readdirSync(root)) {
        const path = join(root, name, 'captures.jsonl');
        try { if (existsSync(path)) unlinkSync(path); } catch (err) { errors.push(`${path}: ${(err as Error).message}`); }
      }
    } catch {
      // ignore
    }
  }
  return errors;
}

// Evict oldest records of pkg from the in-memory list until that package has at most retain.
// Returns how many were removed (oldest first).
export function evictPackageFromMemory<T extends { package?: string;deviceBinding?:Readonly<AgentDeviceBinding> }>(list: T[], pkg: string, retain: number): T[] {
  if (retain < 1) return [];
  const buckets=new Map<string,number[]>();
  for(let i=0;i<list.length;i++)if((list[i].package&&list[i].package!=='?'?list[i].package:'')===pkg){const k=retentionKey(list[i]);if(!buckets.has(k))buckets.set(k,[]);buckets.get(k)!.push(i);}
  const removeAt=new Set<number>();
  for(const bucket of buckets.values())for(const i of bucket.slice(0,Math.max(0,bucket.length-retain)))removeAt.add(i);
  const evicted: T[] = [];
  for (let i = list.length - 1; i >= 0; i--) {
    if (!removeAt.has(i)) continue;
    evicted.push(list[i]);
    list.splice(i, 1);
  }
  return evicted.reverse();
}

// Re-apply per-package retain across the whole in-memory list (e.g. after settings change).
export function enforcePerPackageRetain<T extends { package?: string;deviceBinding?:Readonly<AgentDeviceBinding> }>(list: T[], retain: number): T[] {
  const pkgs = new Set<string>();
  for (const c of list) pkgs.add(c.package && c.package !== '?' ? c.package : '');
  const all: T[] = [];
  for (const pkg of pkgs) all.push(...evictPackageFromMemory(list, pkg, retain));
  return all;
}

export interface CapturePageQuery {
  package?: string | null;
  session?: string | null;
  categories?: string[] | null;
  since?: number;
  beforeId?: number | null;
  fromTs?: number | null;
  toTs?: number | null;
  q?: string | null;
  limit: number;
}

const REV_CHUNK = 128 * 1024;

function narrowUpperOffset(fd: number, size: number, beforeId: number | null, toTs: number | null): number {
  if (size <= 512 * 1024 || (beforeId == null && toTs == null)) return size;
  let lo = 0, hi = size;
  const probe = Buffer.allocUnsafe(REV_CHUNK);
  for (let step = 0; step < 22 && hi - lo > 256 * 1024; step++) {
    const mid = Math.floor((lo + hi) / 2);
    const n = readSync(fd, probe, 0, Math.min(REV_CHUNK, hi - mid), mid);
    if (n <= 0) break;
    const nl1 = probe.subarray(0, n).indexOf(10);
    if (nl1 < 0 || nl1 + 1 >= n) break;
    const nl2 = probe.subarray(nl1 + 1, n).indexOf(10);
    if (nl2 < 0) break;
    const line = probe.subarray(nl1 + 1, nl1 + 1 + nl2).toString('utf8');
    let rec: { id?: number; ts?: number } | null = null;
    try { rec = JSON.parse(line); } catch { break; }
    if (!rec || typeof rec.id !== 'number') break;
    const tooNew = (beforeId != null && rec.id >= beforeId) || (toTs != null && (rec.ts ?? 0) > toTs);
    if (tooNew) hi = mid + nl1 + 1;
    else lo = mid + nl1 + 1 + nl2 + 1;
  }
  return hi;
}

function scanOneFilePage(
  filePath: string,
  pkgName: string,
  q: CapturePageQuery,
  catSet: Set<string> | null,
  needle: string,
  deleted: Set<number>,
): { items: PersistedCapture[]; hasMore: boolean } {
  const fd = openSync(filePath, 'r');
  try {
    const size = fstatSync(fd).size;
    if (size <= 0) return { items: [], hasMore: false };
    const beforeId = q.beforeId != null && Number.isFinite(q.beforeId) ? q.beforeId : null;
    const fromTs = q.fromTs != null && Number.isFinite(q.fromTs) ? q.fromTs : null;
    const toTs = q.toTs != null && Number.isFinite(q.toTs) ? q.toTs : null;
    const since = q.since && q.since > 0 ? q.since : 0;
    const want = Math.max(1, q.limit) + 1;

    const endOffset = narrowUpperOffset(fd, size, beforeId, toTs);
    const rev: PersistedCapture[] = [];

    for(const line of scanJsonlSync(filePath,{reverse:true,endOffset})){
        let c: PersistedCapture;
        try { c = JSON.parse(line.text) as PersistedCapture; } catch { continue; }
        if (!c || typeof c.id !== 'number') continue;
        if (deleted.size && deleted.has(c.id)) continue;
        if (beforeId != null && c.id >= beforeId) continue;
        if (toTs != null && c.ts > toTs) continue;
        if (since > 0 && c.id <= since) break;
        if (fromTs != null && c.ts < fromTs) break;
        if (q.session && c.sessionId !== q.session) continue;
        if (catSet && !catSet.has(c.category)) continue;
        if (needle) {
          const hay = `${c.algo || ''} ${c.op || ''} ${c.func || ''} ${c.javaTarget || ''} ${c.captureMethodId || ''} ${c.path || ''} ${c.preview || ''}`.toLowerCase();
          if (!hay.includes(needle)) continue;
        }
        if (!c.package) c.package = pkgName;
        if (!captureMatchesScope(c)) continue;
        rev.push(c);
        if (rev.length >= want) break;
    }
    const hasMore = rev.length > q.limit;
    if (hasMore) rev.length = q.limit;
    rev.reverse();
    return { items: rev, hasMore };
  } finally {
    closeSync(fd);
  }
}

/** Reverse-paged query over persisted captures.jsonl files (bounded I/O via binary-offset narrow + reverse chunks). */
export function queryPersistedCapturesPage(
  dataDir: string,
  q: CapturePageQuery,
): { items: PersistedCapture[]; hasMore: boolean } | null {
  const catSet = q.categories && q.categories.length ? new Set(q.categories) : null;
  const needle = (q.q ?? '').trim().toLowerCase();
  if (q.package) {
    const path = packageCapturesPath(dataDir, q.package);
    if (!path || !existsSync(path)) return null;
    return scanOneFilePage(path, q.package, q, catSet, needle, deletedCaptureIds(dataDir, q.package));
  }
  const root = join(dataDir, 'packages');
  if (!existsSync(root)) return null;
  const merged: PersistedCapture[] = [];
  let anyMore = false;
  for (const name of readdirSync(root)) {
    if (!safePackageDirName(name)) continue;
    const path = join(root, name, 'captures.jsonl');
    if (!existsSync(path)) continue;
    const sub = scanOneFilePage(path, name, q, catSet, needle, deletedCaptureIds(dataDir, name));
    if (sub.hasMore) anyMore = true;
    merged.push(...sub.items);
  }
  if (!merged.length && !anyMore) return null;
  merged.sort((a, b) => a.id - b.id || a.ts - b.ts);
  const hasMore = anyMore || merged.length > q.limit;
  return { items: merged.slice(-q.limit), hasMore };
}

/** Lookup a single capture record by id on disk when it has been evicted from the bounded in-memory window. */
export function findPersistedCaptureById(dataDir: string, id: number, pkg?: string): PersistedCapture | null {
  if (!Number.isFinite(id) || id <= 0) return null;
  const candidates: { name: string; path: string }[] = [];
  if (pkg) {
    const p = packageCapturesPath(dataDir, pkg);
    if (p && existsSync(p)) candidates.push({ name: pkg, path: p });
  }
  const root = join(dataDir, 'packages');
  if (existsSync(root)) {
    for (const name of readdirSync(root)) {
      if (name === pkg || !safePackageDirName(name)) continue;
      const p = join(root, name, 'captures.jsonl');
      if (existsSync(p)) candidates.push({ name, path: p });
    }
  }
  for (const { name, path } of candidates) {
    const deleted = deletedCaptureIds(dataDir, name);
    if (deleted.size && deleted.has(id)) continue;
    const page = scanOneFilePage(path, name, { beforeId: id + 1, since: id - 1, limit: 1 }, null, '', deleted);
    if (page.items.length && page.items[0].id === id) return page.items[0];
  }
  return null;
}

export function markCaptureIdsDeleted(dataDir:string,pkg:string,ids:number[]){const safe=safePackageDirName(pkg);if(!safe)throw new Error('invalid package');if(!ids.length)return;mkdirSync(join(dataDir,'packages',safe),{recursive:true});appendFileSync(join(dataDir,'packages',safe,'captures.deleted.jsonl'),ids.map(id=>JSON.stringify({id})).join('\n')+'\n');const deleted=deletedCaptureIds(dataDir,safe);for(const id of ids)deleted.add(id);}
