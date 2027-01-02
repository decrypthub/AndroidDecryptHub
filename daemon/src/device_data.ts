import type {DeviceConnection} from './transport/device_transport.ts';
import {DeviceError,deviceMethodMode,validateRuntimeAgentParams} from './device_protocol.ts';
import {checkpoint} from './execution_context.ts';

export async function openDeviceDataConnection(base:DeviceConnection):Promise<DeviceConnection>{
  if(base.rpc.stream.destroyed)throw new DeviceError('DEVICE_OFFLINE','pinned control connection is offline; no data failover');
  const {getDevices}=await import('./device_host.ts');return getDevices().openDataConnection({deviceId:base.peer.deviceId,connectionId:base.id});
}
export async function callDeviceDataCapability(method:string,params:any,base:DeviceConnection,budgetMs=15000):Promise<any>{
  if(deviceMethodMode(method)!=='read')throw new DeviceError('PERMISSION_DENIED','data channel accepts negotiated read capabilities only');
  const c=await openDeviceDataConnection(base);
  if(c.peer.capabilities.deniedMethods?.includes(method))throw new DeviceError('PERMISSION_DENIED','data connection grant denies this read');
  if(c.peer.capabilities.methods[method]!=='read')throw new DeviceError('CAPABILITY_UNSUPPORTED','data connection does not advertise this read; no control/ADB fallback');
  validateRuntimeAgentParams(method,params,c.peer);checkpoint();
  try{
    return await c.rpc.request(method,params,{deviceId:c.peer.deviceId,bootId:c.peer.bootId,daemonInstanceId:c.peer.daemonInstanceId},undefined,Math.max(1,Math.min(60000,Math.floor(budgetMs))));
  }catch(error){
    const code=(error as {code?:string})?.code;
    if(code==='DEVICE_RPC_TIMEOUT'||code==='RPC_BACKPRESSURE'||code==='INVALID_FRAME'||code==='DEVICE_DISCONNECTED'||c.rpc.closedReason||c.rpc.stream.destroyed){
      const {getDevices}=await import('./device_host.ts');
      getDevices().invalidateDataConnection(base,c);
    }
    throw error;
  }
}
