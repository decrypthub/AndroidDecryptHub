import {detached} from './execution_context.ts';
import {deviceCacheKey,deviceApplications,deviceScopeGet,deviceScopeReplace,deviceSerial} from './device_bridge.ts';
const MANAGER_PKG = 'com.adh.manager';
const CACHE_MS = 3000;

export interface ScopedApp { package: string; label: string }

export function parseScopePackages(raw: string): string[] {
  const start = raw.indexOf('{');
  const end = raw.lastIndexOf('}');
  const text = (start >= 0 && end > start ? raw.slice(start, end + 1) : raw).trim();
  if (!text) return [];
  const obj = JSON.parse(text) as { packages?: unknown };
  if (!Array.isArray(obj.packages)) throw new Error('scope JSON has no packages array');
  const out: string[] = [];
  for (const item of obj.packages) {
    const pkg = String(item ?? '').trim();
    if (!pkg || pkg === MANAGER_PKG || out.includes(pkg)) continue;
    out.push(pkg);
  }
  return out;
}

type ScopeCache={at:number;packages:string[];error:string|null};
const caches=new Map<string,ScopeCache>();
const getCache=()=>caches.get(deviceCacheKey())??null;
const setCache=(value:ScopeCache)=>caches.set(deviceCacheKey(),value);
// The job's value is the label write, not the label: `resolveLabel` is consumed inside the .then.
const labelJobs = new Map<string, Promise<void>>();

async function resolveLabel(pkg:string):Promise<string>{return (await deviceApplications(deviceSerial())).find(app=>app.p===pkg)?.l||pkg;}
const labelsByDevice=new Map<string,Map<string,string>>();
function deviceLabels(){const k=deviceCacheKey();let v=labelsByDevice.get(k);if(!v){v=new Map();labelsByDevice.set(k,v);}return v;}

/** Names already known. A package with no name yet is still listed; the lookup fills in later. */
export function scopeSwitcherApps(packages: string[], labels: ReadonlyMap<string, string> = deviceLabels()): ScopedApp[] {
  return packages.map(pkg => ({ package: pkg, label: labels.get(pkg) || pkg }));
}

function startLabel(pkg: string): void {
  const resolvedLabels=deviceLabels(),jobKey=deviceCacheKey()+'\n'+pkg;
  if (resolvedLabels.has(pkg) || labelJobs.has(jobKey)) return;
  const job = detached(()=>resolveLabel(pkg)).then(label => {
    resolvedLabels.set(pkg, label || pkg);
  }).catch(() => {
    resolvedLabels.set(pkg, pkg);
  });
  labelJobs.set(jobKey, job);
}

/** Cached allowlist packages only — never merge capture-disk history into this list. */
export function cachedScopePackages(): string[] {
  const cache=getCache();return cache?.packages ? [...cache.packages] : [];
}

/**
 * Pure rule: may the Host auto-arm capture for this session?
 *
 * - `entry === 'jni_onload'` is the self-load path (the sandbox dlopens the agent): always
 *   allowed, because 模拟注入 targets are usually not in scope.json.
 * - a scope that was never read successfully fails open, so Zygisk sessions still arm.
 * - otherwise the package must be in the checked scope list.
 *
 * This used to special-case the sandbox PACKAGE NAME, which put a target's identity inside the
 * daemon; the red-line gate could not see it (it only scanned C/C++ in the daemon tree). The
 * agent already reports HOW it was loaded, so keying on that is both target-agnostic and truer:
 * any process that loaded the agent itself is a deliberate self-injection.
 */
export function autoArmAllowed(
  pkg: string,
  entry: string | undefined,
  scope: { packages: string[]; error: string | null } | null,
): boolean {
  if (!pkg || pkg === '?') return false;
  if (entry === 'jni_onload') return true;
  if (!scope) return true;
  if (scope.error && scope.packages.length === 0) return true;
  return scope.packages.includes(pkg);
}

/** Whether Host should auto-arm capture for this package. */
export function shouldAutoArmPackage(pkg: string, entry?: string): boolean {
  return autoArmAllowed(pkg, entry, getCache());
}

/** Packages currently checked on the attached phone, with launcher names. */
export async function scopedApps(now = Date.now()): Promise<{ apps: ScopedApp[]; error: string | null }> {
  let cache=getCache();
  if (!cache || now - cache.at >= CACHE_MS) {
    try {
      const snapshot=await rpcScopeGet();
      const stdout=JSON.stringify(snapshot.document);
      cache = { at: now, packages: parseScopePackages(stdout), error: null };
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      // A failed read must not wipe the list the page is already showing.
      cache = { at: now, packages: cache?.packages ?? [], error: message.split('\n')[0].slice(0, 240) };
    }
  }
  setCache(cache);
  for (const pkg of cache.packages) startLabel(pkg);
  // Switcher truth = scope.json only. Capture history on disk must not invent checked apps.
  return { apps: scopeSwitcherApps(cache.packages), error: cache.error };
}

// --- scope write (host = the AI/operator channel) ------------------------------------------------
// The Zygisk companion reads scope.json at process specialization, so a package added here is only
// injected after its next cold start. The device daemon owns the file at runtime; writing it through
// adb+su is the host-side equivalent of the Manager switch and keeps "analyze any app" scriptable.

const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;

export interface ScopeFile { packages: string[]; version: number; mode: string; error: string | null }

/** Keep the complete document: phone policy and future fields are not Host-owned. */
export function parseScopeDocument(raw: string): Record<string, any> {
  const start = raw.indexOf('{'), end = raw.lastIndexOf('}');
  const text = (start >= 0 && end > start ? raw.slice(start, end + 1) : raw).trim();
  const doc = JSON.parse(text);
  if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !Array.isArray(doc.packages)) {
    throw new Error('scope JSON has no packages array');
  }
  return doc;
}

export function scopeWithPackages(raw: string, packages: string[], meta: { version?: number; mode?: string } = {}) {
  const doc = parseScopeDocument(raw);
  return {
    version: meta.version ?? 2, mode: meta.mode ?? 'allowlist', ...doc,
    packages: [...new Set(packages.map(p => p.trim()).filter(p => PKG_RE.test(p) && p !== MANAGER_PKG))],
  };
}

async function rpcScopeGet(){return deviceScopeGet(deviceSerial());}

/** Full scope.json (packages + version/mode), read through root. Never throws: errors are reported. */
export async function readScopeFile(): Promise<ScopeFile> {
  let snap:any;try{snap=await rpcScopeGet();}catch(error){return {packages:[],version:2,mode:'allowlist',error:(error as Error).message};}
  if (snap?.document && typeof snap.document === 'object') {
    const doc = snap.document;
    return {
      packages: parseScopePackages(JSON.stringify(doc)),
      version: Number(doc.version) || 2,
      mode: typeof doc.mode === 'string' && doc.mode ? doc.mode : 'allowlist',
      error: null,
    };
  }
  return {packages:[],version:2,mode:'allowlist',error:'设备没有返回有效的作用域文档'};
}

/** One package in, or one package out. A full replacement is not a panel click. */
export function scopePanelOp(body: unknown): { package: string; add: boolean } | { error: string } {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { error: '需要指定一个应用' };
  const rec = body as Record<string, unknown>;
  const keys = Object.keys(rec);
  if (keys.some((key) => key !== 'add' && key !== 'remove')) return { error: '只能加入或移出一个应用' };
  const add = Array.isArray(rec.add) ? rec.add : null;
  const remove = Array.isArray(rec.remove) ? rec.remove : null;
  if ((add && remove) || (!add && !remove) || (add ?? remove)!.length !== 1) return { error: '只能加入或移出一个应用' };
  const pkg = String((add ?? remove)![0] ?? '').trim();
  if (!PKG_RE.test(pkg) || pkg === MANAGER_PKG) return { error: '包名无效' };
  return { package: pkg, add: add !== null };
}

/** Pure merge: `add` wins over `remove`? No — an explicit remove in the same call wins. */
export function mergeScope(current: string[], op: { add?: unknown[]; remove?: unknown[] }): string[] {
  const clean = (list: unknown[] | undefined) => (list ?? [])
    .map((p) => String(p ?? '').trim())
    .filter((p) => PKG_RE.test(p) && p !== MANAGER_PKG);
  const out = new Set(current.filter((p) => PKG_RE.test(p)));
  for (const p of clean(op.add)) out.add(p);
  for (const p of clean(op.remove)) out.delete(p);
  return [...out];
}

export async function packageInstalled(pkg:string):Promise<boolean>{return PKG_RE.test(pkg)&&(await deviceApplications(deviceSerial())).some(app=>app.p===pkg);}

/**
 * Replace the allowlist. Read back after writing: a silent half-write would mean the next cold start
 * is not injected and the analysis then looks like "the app refused the agent" (a false negative we
 * cannot afford). The file's SELinux label is part of the write, not an afterthought.
 */
export async function writeScopePackages(
  packages: string[],
  meta: { version?: number; mode?: string } = {},
): Promise<{ ok: boolean; packages: string[]; error?: string }> {
  const clean = [...new Set(packages.map((p) => p.trim()).filter((p) => PKG_RE.test(p) && p !== MANAGER_PKG))];
  let snap:any;try{snap=await rpcScopeGet();}catch(error){return {ok:false,packages:clean,error:(error as Error).message};}
  if (snap?.document && typeof snap.scopeRevision === 'string' && Number.isSafeInteger(snap.stateRevision)) {
    try {
      const next = scopeWithPackages(JSON.stringify(snap.document), clean, meta);
      const reply = await deviceScopeReplace(deviceSerial(), next, snap.scopeRevision, snap.stateRevision);
      const doc = reply?.result?.document;
      if (!doc) return { ok: false, packages: clean, error: `device scope write failed: ${reply?.code || reply?.state || 'no result'}` };
      const got = parseScopePackages(JSON.stringify(doc));
      // The device normalizes the document on write (policy merge, key order), so compare the
      // package set, not the bytes — the RPC write itself is atomic and CAS-checked.
      const want = new Set(clean);
      if (reply.state !== 'succeeded' || got.length !== want.size || got.some(p => !want.has(p))) {
        return { ok: false, packages: got, error: `scope write did not stick (state=${reply?.state || 'unknown'})` };
      }
      setCache({ at: Date.now(), packages: got, error: null });
      return { ok: true, packages: got };
    } catch (e) {
      return { ok: false, packages: clean, error: (e instanceof Error ? e.message : String(e)).split('\n')[0].slice(0, 240) };
    }
  }
  return {ok:false,packages:clean,error:'设备没有返回有效的作用域版本；未写入'};
}
