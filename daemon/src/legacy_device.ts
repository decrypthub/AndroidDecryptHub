// Explicit pre-platform compatibility only. Never enabled by a failed capability call.
import {DeviceError} from './device_protocol.ts';
export function legacyDeviceCompatibility(explicit=false):boolean {
  return explicit || process.env.ADH_LEGACY_DEVICE_COMPAT==='1';
}
export function requireLegacyDeviceCompatibility(explicit=false):void {
  if(!legacyDeviceCompatibility(explicit))throw new DeviceError('DEVICE_CAPABILITY_REQUIRED','需要已认证的 Device 能力连接；未尝试 ADB/su 业务回退');
}
