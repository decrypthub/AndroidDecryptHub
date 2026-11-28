import type {DeviceConnection} from './transport/device_transport.ts';
import {DeviceError,deviceMethodMode,validateRuntimeAgentParams} from './device_protocol.ts';
import {checkpoint} from './execution_context.ts';

const channels=new WeakMap<DeviceConnection,Promise<DeviceConnection>>();
export async function openDeviceDataConnection(base:DeviceConnection):Promise<DeviceConnection>{
  if(base.rpc.stream.destroyed)throw new DeviceError('DEVICE_OFFLINE','pinned control connection is offline; no data failover');
  let job=channels.get(base);
  if(!job){
    job=(async()=>{
      const {getDevices}=await import('./device_host.ts');
      const c=await getDevices().openDataConnection({deviceId:base.peer.deviceId,connectionId:base.id});
      c.rpc.stream.once('close',()=>{if(channels.get(base)===job)channels.delete(base);});
      base.rpc.stream.once('close',()=>{void c.close().catch(()=>{});channels.delete(base);});
      return c;
    })();
    channels.set(base,job);job.catch(()=>{if(channels.get(base)===job)channels.delete(base);});
  }
  const c=await job;if(c.rpc.stream.destroyed)throw new DeviceError('DEVICE_OFFLINE','independent data channel closed; this read was not replayed');return c;
}
export async function callDeviceDataCapability(method:string,params:any,base:DeviceConnection,budgetMs=15000):Promise<any>{
  if(deviceMethodMode(method)!=='read')throw new DeviceError('PERMISSION_DENIED','data channel accepts negotiated read capabilities only');
  const c=await openDeviceDataConnection(base);
  if(c.peer.capabilities.deniedMethods?.includes(method))throw new DeviceError('PERMISSION_DENIED','data connection grant denies this read');
  if(c.peer.capabilities.methods[method]!=='read')throw new DeviceError('CAPABILITY_UNSUPPORTED','data connection does not advertise this read; no control/ADB fallback');
  validateRuntimeAgentParams(method,params,c.peer);checkpoint();
  return c.rpc.request(method,params,{deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId},undefined,Math.max(1,Math.min(60000,Math.floor(budgetMs))));
}
