import {createHash} from 'node:crypto';
import {deviceCacheKey,deviceIcon,deviceSerial} from './device_bridge.ts';
import {isValidPackage} from './mcp_onboarding.ts';
export interface PackageIcon { body: Buffer; type: string; etag: string }

export const PACKAGE_ICON_CACHE_MAX = 256;
export const PACKAGE_ICON_VERSION_MAX = 80;
const cache = new Map<string, { at: number; v: PackageIcon | null }>();
const inflight = new Map<string, Promise<PackageIcon | null>>();
const POS_TTL = 600_000;
const NEG_TTL = 300_000;

function validIconPackage(pkg: string): boolean {
  return typeof pkg === 'string' && pkg.length <= 255 && isValidPackage(pkg);
}
function boundedVersion(version: unknown): string {
  return String(version ?? '').slice(0, PACKAGE_ICON_VERSION_MAX);
}
function cacheKey(serial: string | undefined, pkg: string, version: string): string {
  return JSON.stringify([deviceCacheKey(serial), pkg, version]);
}
function storeCache(key: string, value: PackageIcon | null, now = Date.now()): void {
  // Drop expired entries first, then refresh LRU order and evict the oldest beyond the cap.
  for (const [k, entry] of cache) {
    if (now - entry.at >= (entry.v ? POS_TTL : NEG_TTL)) cache.delete(k);
  }
  cache.delete(key);
  cache.set(key, { at: now, v: value });
  while (cache.size > PACKAGE_ICON_CACHE_MAX) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
}

/** Test-only: reset the bounded icon cache and inflight map. */
export function clearPackageIconCacheForTests(): void {
  cache.clear();
  inflight.clear();
}
/** Test-only: current number of cached icon entries (positive + negative). */
export function packageIconCacheSizeForTests(): number {
  return cache.size;
}

function tagged(body: Buffer, type: string): PackageIcon {
  return { body, type, etag: '"' + createHash('sha256').update(body).digest('hex') + '"' };
}

function iconUnavailable(): Error {
  const error = new Error('设备图标服务不可用') as Error & { code?: string };
  error.code = 'DEVICE_ICON_UNAVAILABLE';
  return error;
}

async function resolveIcon(pkg:string,serial=deviceSerial()):Promise<PackageIcon|null>{
 if(!serial)throw iconUnavailable();
 let icon;try{icon=await deviceIcon(serial,pkg);}catch{throw iconUnavailable();}
 if(icon==='none')return null;
 if(!icon)throw iconUnavailable();
 return tagged(icon,'image/png');
}
export type PackageIconResolver = (pkg: string, serial?: string) => Promise<PackageIcon | null>;
// Cache only the PNG resolved and validated by the current Device capability.
export async function readPackageIcon(pkg: string, serial?: string, version = '', resolver: PackageIconResolver = resolveIcon): Promise<PackageIcon | null> {
  if (!validIconPackage(pkg)) return null;
  const key = cacheKey(serial, pkg, boundedVersion(version));
  const now = Date.now();
  const hit = cache.get(key);
  if (hit && now - hit.at < (hit.v ? POS_TTL : NEG_TTL)) {
    // Refresh LRU position.
    cache.delete(key);
    cache.set(key, hit);
    return hit.v;
  }
  if (hit) cache.delete(key);
  let job = inflight.get(key);
  if (!job) {
    job = resolver(pkg, serial).then(result => {
      storeCache(key, result);
      return result;
    }).finally(() => inflight.delete(key));
    inflight.set(key, job);
  }
  return job;
}
