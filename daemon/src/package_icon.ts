import {createHash} from 'node:crypto';
import {deviceCacheKey,deviceIcon,deviceSerial} from './device_bridge.ts';
export interface PackageIcon { body: Buffer; type: string; etag: string }

const cache = new Map<string, { at: number; v: PackageIcon | null }>();
const inflight = new Map<string, Promise<PackageIcon | null>>();
const POS_TTL = 600_000;
const NEG_TTL = 300_000;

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
// Cache only the PNG resolved and validated by the current Device capability.
export async function readPackageIcon(pkg: string, serial?: string, version = ''): Promise<PackageIcon | null> {
  const key = deviceCacheKey(serial) + ':' + pkg + ':' + version;
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < (hit.v ? POS_TTL : NEG_TTL)) return hit.v;
  let job = inflight.get(key);
  if (!job) {
    job = resolveIcon(pkg, serial).then(result => {
      cache.set(key, { at: Date.now(), v: result });
      return result;
    }).finally(() => inflight.delete(key));
    inflight.set(key, job);
  }
  return job;
}
