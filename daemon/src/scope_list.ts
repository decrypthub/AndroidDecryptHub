import {legacyDeviceCompatibility,requireLegacyDeviceCompatibility} from './legacy_device.ts';
import { checkpoint, detached, trackedEffect } from './execution_context.ts';
// The web switcher lists the packages checked in the phone's injection scope
// (/data/adb/adh/scope.json). That file is root-only; adb is how the host reads it.
// Display names come from each base APK's manifest (aapt), cached per package.
import { execFile } from 'node:child_process';
import { adbExec, adbExecBuffer } from './adb_wire.ts';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual, promisify } from 'node:util';
import { crc32 } from 'node:zlib';
import { shQuote } from './sandbox_fs.ts';
import { deviceCacheKey, deviceApplications, callDeviceCapability, deviceScopeGet, deviceScopeReplace, deviceSerial ,deviceAdbPrefix} from './device_bridge.ts';

const execFileP = promisify(execFile);
const SCOPE_PATH = '/data/adb/adh/scope.json';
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

/** aapt `dump badging` → the launcher name. Prefer a zh label when one is present. */
export function applicationLabel(badging: string): string {
  const lines = badging.split(/\r?\n/);
  const pick = (prefix: string) => {
    const line = lines.find(l => l.startsWith(prefix));
    const matched = line?.match(/:'(.*)'\s*$/);
    return matched ? matched[1].replace(/\\'/g, "'") : '';
  };
  return pick('application-label-zh') || pick('application-label:') || '';
}

type ScopeCache={at:number;packages:string[];error:string|null};
const caches=new Map<string,ScopeCache>();
const getCache=()=>caches.get(deviceCacheKey())??null;
const setCache=(value:ScopeCache)=>caches.set(deviceCacheKey(),value);
// The job's value is the label write, not the label: `resolveLabel` is consumed inside the .then.
const labelJobs = new Map<string, Promise<void>>();

function adbBase(serial = deviceSerial()): string[] {
  return deviceAdbPrefix(serial);
}

async function adbShell(command: string): Promise<string> {
  requireLegacyDeviceCompatibility();
  const { stdout } = await trackedEffect(() => adbExec([...adbBase(), 'shell', command], { timeout: 15000, maxBuffer: 4 * 1024 * 1024 }));
  return String(stdout ?? '');
}

async function adbOut(command: string): Promise<Buffer> {
  requireLegacyDeviceCompatibility();
  const { stdout } = await trackedEffect(() => adbExecBuffer([...adbBase(), 'exec-out', command], { timeout: 30000, maxBuffer: 80 * 1024 * 1024 }));
  return stdout;
}

function findAapt(): string | null {
  const root = process.env.ANDROID_SDK_ROOT || process.env.ANDROID_HOME
    || join(homedir(), 'AppData', 'Local', 'Android', 'Sdk');
  const tools = join(root, 'build-tools');
  if (!existsSync(tools)) return null;
  const versions = readdirSync(tools).sort().reverse();
  for (const version of versions) {
    const exe = join(tools, version, process.platform === 'win32' ? 'aapt.exe' : 'aapt');
    if (existsSync(exe)) return exe;
  }
  return null;
}

function storedZip(files: { name: string; data: Buffer }[]): Buffer {
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const file of files) {
    const name = Buffer.from(file.name);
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

async function resolveLabel(pkg: string): Promise<string> {
  if(!legacyDeviceCompatibility()){const metadata=await callDeviceCapability('applications.metadata',{package:pkg});return String(metadata.label||pkg);}

  const aapt = findAapt();
  if (!aapt) return pkg;
  const listed = await adbShell(`pm path ${pkg}`);
  const lines = listed.split(/\r?\n/).map(s => s.trim()).filter(s => s.startsWith('package:'));
  const apk = lines.find(s => s.endsWith('/base.apk')) ?? lines[0];
  if (!apk) return pkg;
  const path = apk.slice('package:'.length).replace(/'/g, '');
  const quoted = `'${path}'`;
  const manifest = await adbOut(`su -c "unzip -p ${quoted} AndroidManifest.xml"`);
  const arsc = await adbOut(`su -c "unzip -p ${quoted} resources.arsc"`);
  if (manifest.length < 8 || arsc.length < 8) return pkg;
  const dir = mkdtempSync(join(tmpdir(), 'adh-label-'));
  try {
    const zipPath = join(dir, 'base.apk');
    writeFileSync(zipPath, storedZip([
      { name: 'AndroidManifest.xml', data: manifest },
      { name: 'resources.arsc', data: arsc },
    ]));
    const { stdout } = await trackedEffect(() => execFileP(aapt, ['dump', 'badging', zipPath], {
      timeout: 20000, windowsHide: true, maxBuffer: 4 * 1024 * 1024,
    }));
    return applicationLabel(String(stdout ?? '')) || pkg;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Rebuild a minimal APK (manifest + resources.arsc + extra entries) and run each `aapt dump` pass.
 *  Each dump entry is `[kind, ...files]`, e.g. `['badging']` or `['xmltree', 'r/a/a.xml']`. */
export async function apkAaptDumps(apk: string, files: string[], dumps: string[][]): Promise<string[]> {
  const aapt = findAapt();
  if (!aapt || !apk.startsWith('/')) return dumps.map(() => '');
  let manifest = await adbOut(`su -c ${shQuote(`unzip -p ${shQuote(apk)} AndroidManifest.xml`)}`);
  if (manifest.length < 8) manifest = await adbOut(`su -c ${shQuote(`unzip -p ${shQuote(apk)} AndroidManifest.xml`)}`);
  let arsc = await adbOut(`su -c ${shQuote(`unzip -p ${shQuote(apk)} resources.arsc`)}`);
  if (arsc.length < 8) arsc = await adbOut(`su -c ${shQuote(`unzip -p ${shQuote(apk)} resources.arsc`)}`);
  if (manifest.length < 8 || arsc.length < 8) return dumps.map(() => '');
  const entries = [
    { name: 'AndroidManifest.xml', data: manifest },
    { name: 'resources.arsc', data: arsc },
  ];
  for (const name of files) {
    if (name.startsWith('/') || name.includes('..') || entries.some(e => e.name === name)) continue;
    const data = await adbOut(`su -c ${shQuote(`unzip -p ${shQuote(apk)} ${shQuote(name)}`)}`);
    if (data.length >= 4) entries.push({ name, data });
  }
  const dir = mkdtempSync(join(tmpdir(), 'adh-aapt-'));
  try {
    const zipPath = join(dir, 'base.apk');
    writeFileSync(zipPath, storedZip(entries));
    const out: string[] = [];
    for (const dump of dumps) {
      try {
        const { stdout } = await trackedEffect(() => execFileP(aapt, ['dump', dump[0], zipPath, ...dump.slice(1)], {
          timeout: 30000, windowsHide: true, maxBuffer: 64 * 1024 * 1024,
        }));
        out.push(String(stdout ?? ''));
      } catch (e) {
        out.push(String((e as { stdout?: unknown })?.stdout ?? ''));
      }
    }
    return out;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Badging text for one installed APK. Callers pick the label and the real launcher icon from it. */
export async function apkBadging(apk: string): Promise<string> {
  const [badging] = await apkAaptDumps(apk, [], [['badging']]);
  return badging.includes('package:') ? badging : '';
}

export async function apkXmlTree(apk: string, xmlPath: string): Promise<string> {
  if (!xmlPath || xmlPath.includes('..') || xmlPath.startsWith('/')) return '';
  const [tree] = await apkAaptDumps(apk, [xmlPath], [['xmltree', xmlPath]]);
  return tree;
}

/** Highest-density full launcher bitmap. Foreground-only and monochrome layers are not the icon. */
export function pickBadgingIcon(badging: string): string {
  const rows: { density: number; path: string; rank: number }[] = [];
  let applicationIcon = '';
  for (const line of badging.split(/\r?\n/)) {
    const iconMatched = /^application:\s+label='[^']*'\s+icon='([^']+)'/i.exec(line);
    if (iconMatched && !applicationIcon && /\.(png|webp|xml)$/i.test(iconMatched[1])) {
      applicationIcon = iconMatched[1];
    }
    const matched = /^application-icon-(\d+):'([^']+)'/.exec(line);
    if (!matched || !/\.(png|webp)$/i.test(matched[2])) continue;
    const path = matched[2];
    const rank = /monochrome|foreground|background/i.test(path) ? 0 : /round/i.test(path) ? 1 : 2;
    rows.push({ density: Number(matched[1]) || 0, path, rank });
  }
  rows.sort((a, b) => b.rank - a.rank || b.density - a.density);
  const full = rows.find(row => row.rank > 0);
  if (full) return full.path;
  // Some APKs only expose the application icon attribute (no density variants).
  if (applicationIcon) return applicationIcon;
  // Adaptive-only packages: show the foreground glyph rather than nothing.
  return rows.find(row => /foreground/i.test(row.path))?.path || '';
}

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

// The agent dials 127.0.0.1 on the phone. That only reaches this daemon while
// `adb reverse` is in place, and the tunnel disappears on USB reconnect.
let reverseBusy = false;
let reverseState = '';
export function ensureAdbReverse(ports: number[], log: (line: string) => void): void {
  if (reverseBusy || !ports.length) return;
  reverseBusy = true;
  const args = adbBase();
  const finish = (state: string, line: string) => {
    if (state !== reverseState) {
      reverseState = state;
      log(line);
    }
    reverseBusy = false;
  };
  void (async () => {
    try {
      const { stdout } = await adbExec([...args, 'get-state'], { timeout: 4000 });
      if (String(stdout ?? '').trim() !== 'device') {
        finish('no-device', 'adb reverse: 没有在线设备，目标进程连不上本机');
        return;
      }
      let failed = '';
      await Promise.all(ports.map(async (port) => {
        try { await adbExec([...args, 'reverse', `tcp:${port}`, `tcp:${port}`], { timeout: 8000 }); }
        catch (e) { if (!failed) failed = e instanceof Error ? e.message.split('\n')[0] : String(e); }
      }));
      if (failed) finish('fail', `adb reverse 失败: ${failed.slice(0, 180)}`);
      else finish('ok', `adb reverse: ${ports.map(p => 'tcp:' + p).join(' ')} → 本机`);
    } catch {
      finish('no-device', 'adb reverse: 没有在线设备，目标进程连不上本机');
    }
  })();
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
      const stdout=snapshot?.document?JSON.stringify(snapshot.document):await adbShell(`su -c 'cat ${SCOPE_PATH}'`);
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

export interface ScopeIO { read(): Promise<string>; write(body: string): Promise<void> }
const scopeIO: ScopeIO = {
  read: () => adbShell(`su -c 'cat ${SCOPE_PATH}'`),
  async write(body) {
    const dir = mkdtempSync(join(tmpdir(), 'adh-scope-'));
    const local = join(dir, 'scope.json');
    const token = randomUUID();
    const uploaded = `/data/local/tmp/adh-scope-${token}.json`;
    const staged = `/data/adb/adh/.scope-${token}.tmp`;
    try {
      writeFileSync(local, body, 'utf8');
      await trackedEffect(() => adbExec([...adbBase(), 'push', local, uploaded], { timeout: 20000 }));
      // Set ownership/label BEFORE the atomic rename; never expose a truncated scope file.
      await adbShell(`su -c 'cp ${uploaded} ${staged} && chown root:root ${staged} && chmod 644 ${staged} && chcon u:object_r:adb_data_file:s0 ${staged} && mv -f ${staged} ${SCOPE_PATH}'`);
    } finally {
      try { await adbShell(`su -c 'rm -f ${uploaded} ${staged}'`); } catch { /* staging only */ }
      rmSync(dir, { recursive: true, force: true });
    }
  },
};

// The adh.device/1 channel is primary; adb+su is the fallback when the device
// daemon is unreachable. RPC failure replies surface real codes (STALE_SCOPE…).
async function rpcScopeGet(): Promise<any | null> {
  const serial = deviceSerial();
  return deviceScopeGet(serial).catch(error=>{if(legacyDeviceCompatibility())return null;throw error;});
}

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
  try {
    const raw = await adbShell(`su -c 'cat ${SCOPE_PATH}'`);
    const start = raw.indexOf('{');
    const end = raw.lastIndexOf('}');
    const text = (start >= 0 && end > start ? raw.slice(start, end + 1) : raw).trim();
    const obj = text ? JSON.parse(text) as { packages?: unknown; version?: unknown; mode?: unknown } : {};
    return {
      packages: parseScopePackages(raw),
      version: Number(obj.version) || 2,
      mode: typeof obj.mode === 'string' && obj.mode ? obj.mode : 'allowlist',
      error: null,
    };
  } catch (e) {
    return { packages: [], version: 2, mode: 'allowlist', error: (e instanceof Error ? e.message : String(e)).split('\n')[0].slice(0, 240) };
  }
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

export async function packageInstalled(pkg: string): Promise<boolean> {
  if (!PKG_RE.test(pkg)) return false;
  try {
    if(!legacyDeviceCompatibility())return (await deviceApplications(deviceSerial()))?.some(app=>app.p===pkg)===true;
    const out = await adbShell(`pm path ${pkg}`);
    return /^package:/m.test(out);
  } catch(error) {
    if(!legacyDeviceCompatibility())throw error;
    return false;
  }
}

/**
 * Replace the allowlist. Read back after writing: a silent half-write would mean the next cold start
 * is not injected and the analysis then looks like "the app refused the agent" (a false negative we
 * cannot afford). The file's SELinux label is part of the write, not an afterthought.
 */
export async function writeScopePackages(
  packages: string[],
  meta: { version?: number; mode?: string } = {},
  io: ScopeIO = scopeIO,
): Promise<{ ok: boolean; packages: string[]; error?: string }> {
  const clean = [...new Set(packages.map((p) => p.trim()).filter((p) => PKG_RE.test(p) && p !== MANAGER_PKG))];
  let snap:any;try{snap=io===scopeIO?await rpcScopeGet():null;}catch(error){return {ok:false,packages:clean,error:(error as Error).message};}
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
  try {
    // Re-read immediately before writing. Missing/corrupt/unreadable input refuses the update.
    const next = scopeWithPackages(await io.read(), clean, meta);
    await io.write(`${JSON.stringify(next, null, 2)}\n`);
    const back = await io.read();
    const got = parseScopePackages(back);
    if (!isDeepStrictEqual(parseScopeDocument(back), next)) {
      return { ok: false, packages: got, error: 'scope write did not stick: complete document differs (including hook policy)' };
    }
    setCache({ at: Date.now(), packages: got, error: null });
    return { ok: true, packages: got };
  } catch (e) {
    return { ok: false, packages: clean, error: (e instanceof Error ? e.message : String(e)).split('\n')[0].slice(0, 240) };
  }
}
