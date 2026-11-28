import {legacyDeviceCompatibility,requireLegacyDeviceCompatibility} from './legacy_device.ts';
import { adbExec } from './adb_wire.ts';
import { apkBadging, applicationLabel, pickBadgingIcon } from './scope_list.ts';
import { deviceCacheKey, deviceApplications, deviceSerial ,deviceAdbPrefix} from './device_bridge.ts';
const PKG_RE = /^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)*$/;

export interface CatalogApp {
  package: string;
  apk: string;
  label: string;
  system: boolean;
  running: '' | 'background' | 'foreground';
  iconVersion?: string;
  hasIcon?: boolean;
}

interface Listed extends CatalogApp { icon: string }

interface CatalogCache {
  listed:Listed[];listedAt:number;runningByPackage:Map<string,''|'background'|'foreground'>;runningAt:number;
  runningJob:Promise<void>|null;labels:Map<string,string>;icons:Map<string,string>;pumping:boolean;identityJobs:Map<string,Promise<void>>;
}
const catalogCaches=new Map<string,CatalogCache>();
function cache():CatalogCache {
  const key=deviceCacheKey();let value=catalogCaches.get(key);
  if(!value){if(catalogCaches.size>=64)catalogCaches.delete(catalogCaches.keys().next().value!);value={listed:[],listedAt:0,runningByPackage:new Map(),runningAt:0,runningJob:null,labels:new Map(),icons:new Map(),pumping:false,identityJobs:new Map()};catalogCaches.set(key,value);}
  return value;
}

function adbBase(serial = deviceSerial()): string[] {
  return deviceAdbPrefix(serial);
}

async function adbShell(command: string, serial = deviceSerial()): Promise<string> {
  requireLegacyDeviceCompatibility();
  const { stdout } = await adbExec([...adbBase(serial), 'shell', command], { timeout: 20000, maxBuffer: 8 * 1024 * 1024 });
  return String(stdout ?? '');
}

async function managerCatalog(): Promise<Map<string, { label: string; system: boolean }> | null> {
  const out = await adbShell(`content call --uri 'content://com.adh.manager.daemon-bridge' --method appCatalog`);
  const b64 = /base64=([A-Za-z0-9+/=]+)\}/.exec(out)?.[1] || '';
  if (!b64) return null;
  try {
    const arr = JSON.parse(Buffer.from(b64, 'base64').toString()) as { p: string; l: string; s: boolean }[];
    const map = new Map<string, { label: string; system: boolean }>();
    for (const row of arr) {
      if (row.p && PKG_RE.test(row.p)) map.set(row.p, { label: row.l || row.p, system: row.s });
    }
    return map;
  } catch {
    return null;
  }
}

export function parsePackageLines(text: string, system: boolean): Listed[] {
  const rows: Listed[] = [];
  for (const line of text.split(/\r?\n/)) {
    const matched = /^package:(.+)=([A-Za-z0-9_.]+)$/.exec(line.trim());
    if (!matched || !PKG_RE.test(matched[2]) || !matched[1].startsWith('/')) continue;
    rows.push({ package: matched[2], apk: matched[1], label: '', system, running: '', icon: '' });
  }
  return rows;
}

function runningPackages(ps: string, focus: string): Map<string, '' | 'background' | 'foreground'> {
  const out = new Map<string, '' | 'background' | 'foreground'>();
  for (const line of ps.split(/\n/)) {
    const name = line.trim().split(/\s+/).pop() || '';
    const pkg = name.split(':')[0];
    if (PKG_RE.test(pkg)) out.set(pkg, pkg === focus ? 'foreground' : 'background');
  }
  if (focus && PKG_RE.test(focus)) out.set(focus, 'foreground');
  return out;
}

async function readRunningState(serial = deviceSerial()): Promise<Map<string, '' | 'background' | 'foreground'>> {
  if(!legacyDeviceCompatibility()){
    const apps=await deviceApplications(serial);const out=new Map<string,''|'background'|'foreground'>();
    for(const a of apps??[]){const running=a.running??a.r;if(running==='foreground'||running==='background')out.set(a.p,running);}
    return out;
  }
  const [processes, activity] = await Promise.all([
    adbShell('ps -A', serial),
    adbShell('dumpsys activity activities', serial),
  ]);
  const focus = /topResumedActivity=ActivityRecord\{[^\n]*\su\d+\s+([A-Za-z0-9_.]+)\//.exec(activity)?.[1] || '';
  return runningPackages(processes, focus);
}

async function refreshRunningState(serial = deviceSerial()): Promise<void> {
  if (!cache().runningJob) {
    cache().runningJob = (async () => {
      cache().runningByPackage = await readRunningState(serial);
      cache().runningAt = Date.now();
    })().finally(() => { cache().runningJob = null; });
  }
  await cache().runningJob;
}

async function refreshList(serial = deviceSerial()): Promise<Listed[]> {
  const active = serial === deviceSerial();
  const rpcApps = await deviceApplications(serial).catch(error=>{if(legacyDeviceCompatibility())return null;throw error;});
  if (rpcApps) {
    const running = new Map<string, ''|'background'|'foreground'>(rpcApps.filter(a=>['foreground','background'].includes(a.running??a.r)).map(a=>[a.p,a.running??a.r]));
    if (active) for (const app of rpcApps) if (app?.p && PKG_RE.test(app.p)) cache().labels.set(app.p, app.l || app.p);
    const rows = rpcApps
      .filter(app => app?.p && PKG_RE.test(app.p))
      .map(app => ({
        package: app.p as string, apk: '', label: (active ? cache().labels.get(app.p) : '') || app.l || app.p,
        system: !!app.s, running: running.get(app.p) || '', icon: active ? cache().icons.get(app.p) || '' : '',
        iconVersion: app.u ? String(app.v || 0) + ':' + String(app.u) : app.v ? String(app.v) : '',
        hasIcon: app.i === true,
      }));
    if (active) {
      cache().listed = rows; cache().listedAt = Date.now(); cache().runningByPackage = running; cache().runningAt = Date.now();
      void pumpIdentity();
    }
    return rows;
  }
  requireLegacyDeviceCompatibility();
  const runningRead = readRunningState(serial).catch(() => new Map<string, '' | 'background' | 'foreground'>());
  const [user, system, manager] = await Promise.all([
    adbShell('pm list packages -f -3', serial),
    adbShell('pm list packages -f -s', serial),
    active ? managerCatalog().catch(() => null) : Promise.resolve(null),
  ]);
  const running = await runningRead;
  if (manager) {
    for (const [pkg, info] of manager) cache().labels.set(pkg, info.label);
  }
  const byPackage = new Map<string, Listed>();
  for (const row of parsePackageLines(system, true)) byPackage.set(row.package, row);
  for (const row of parsePackageLines(user, false)) byPackage.set(row.package, row);
  const rows: Listed[] = [...byPackage.values()].map(row => ({
    ...row,
    label: (active ? cache().labels.get(row.package) : '') || row.label,
    icon: active ? cache().icons.get(row.package) || '' : '',
    running: running.get(row.package) || '',
  }));
  if (active) {
    cache().listed = rows; cache().listedAt = Date.now(); cache().runningByPackage = running; cache().runningAt = Date.now();
    void pumpIdentity();
  }
  return rows;
}

async function resolveIdentity(row: Listed): Promise<void> {
  // The Manager already named this app; the icon resolves lazily from the APK on request.
  // Pulling every app's resources.arsc here just for a badging icon hint floods adb.
  if (cache().labels.has(row.package)) {
    cache().icons.set(row.package, '');
    return;
  }
  try {
    const text = await apkBadging(row.apk);
    if (!cache().labels.has(row.package)) cache().labels.set(row.package, applicationLabel(text) || row.package);
    cache().icons.set(row.package, pickBadgingIcon(text));
  } catch {
    if (!cache().labels.has(row.package)) cache().labels.set(row.package, row.package);
    cache().icons.set(row.package, '');
  }
}

async function pumpIdentity(): Promise<void> {
  if (cache().pumping) return;
  cache().pumping = true;
  try {
    const pending = cache().listed.filter(row => !cache().icons.has(row.package)).sort((a, b) => Number(a.system) - Number(b.system));
    let index = 0;
    const worker = async () => {
      while (index < pending.length) await resolveIdentity(pending[index++]);
    };
    await Promise.all([worker(), worker()]);
  } finally {
    cache().pumping = false;
  }
}

export async function readAppCatalog(serial?: string): Promise<CatalogApp[]> {
  // A foreign serial gets a one-shot read; the shared label/icon caches and
  // the catalog cache belong to the observed device only. Package metadata is
  // stable, while running state is refreshed separately and more often.
  if (serial && serial !== deviceSerial()) {
    return (await refreshList(serial)).map(({ icon: _icon, ...row }) => row);
  }
  if (!cache().listedAt || Date.now() - cache().listedAt > 60000) await refreshList();
  else if (!cache().runningAt || Date.now() - cache().runningAt > 10000) await refreshRunningState().catch(() => {});
  return cache().listed.map(row => ({
    package: row.package,
    apk: row.apk,
    label: cache().labels.get(row.package) || row.label,
    system: row.system,
    running: cache().runningByPackage.get(row.package) || row.running,
    iconVersion: row.iconVersion,
    hasIcon: row.hasIcon,
  }));
}



/** Resolve this one package's label/icon now instead of waiting for the background queue. */
export async function ensureCatalogIdentity(pkg: string): Promise<void> {
  let row = cache().listed.find(item => item.package === pkg);
  if (!row) {
    await refreshList().catch(() => {});
    row = cache().listed.find(item => item.package === pkg);
  }
  if (!row || cache().icons.has(pkg)) return;
  let job = cache().identityJobs.get(pkg);
  if (!job) {
    job = resolveIdentity(row).finally(() => cache().identityJobs.delete(pkg));
    cache().identityJobs.set(pkg, job);
  }
  await job;
}

export function catalogIcon(pkg: string): { apk: string; path: string } | null {
  if (!cache().icons.has(pkg)) return null;
  const row = cache().listed.find(item => item.package === pkg);
  return row ? { apk: row.apk, path: cache().icons.get(pkg) || '' } : { apk: '', path: '' };
}
