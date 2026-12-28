import {AsyncLocalStorage} from 'node:async_hooks';
import type {RuntimeAgentTarget} from './device_protocol.ts';

export class AgentScopeError extends Error {
  status=409;
  code:string;
  constructor(code:string,message:string){super(message);this.code=code;}
}
export interface UsbAgentDeviceBinding {
  kind:'usb-route';
  package:string;
  serial:string;transportId:string;leaseId:string;bootId:string;
  deviceAgentPort:number;hostAgentPort:number;verifiedAt:number;
  // Explicit trusted-host USB routing + procfs proof, NOT DeviceRpc key authentication.
  assurance:'explicit-usb-route';
  linkEvidence?:'usb-devpath'|'windows-adb-roster';
  process:Readonly<{pid:number;uid:number;starttimeTicks:string;name:string}>;
}
export interface RuntimeAgentDeviceBinding {
  kind:'device-runtime';package:string;deviceId:string;connectionId:string;bootId:string;daemonInstanceId:string;
  serial?:string;verifiedAt:number;assurance:'authenticated-device-runtime';
  target:Readonly<RuntimeAgentTarget>;process:Readonly<{pid:number;uid:number;starttimeTicks:string;name:string}>;
}
export type AgentDeviceBinding=UsbAgentDeviceBinding|RuntimeAgentDeviceBinding;
export interface DeviceRequestScope {serial?:string;package?:string;session?:string;deviceId?:string;connectionId?:string}
const scopeStorage=new AsyncLocalStorage<Readonly<DeviceRequestScope>>();
export const deviceRequestScope=()=>scopeStorage.getStore();
export function validDeviceSerial(value:string){return /^[A-Za-z0-9_.:[\]-]{1,200}$/.test(value);}
export function validPackage(value:string){return /^[A-Za-z][\w]*(?:\.[A-Za-z][\w]*)+$/.test(value);}
export function withDeviceScope<T>(scope:DeviceRequestScope,fn:()=>T):T {
  if(scope.serial!==undefined&&!validDeviceSerial(scope.serial))throw new AgentScopeError('INVALID_DEVICE_SCOPE','无效的设备串号');
  if(scope.package!==undefined&&!validPackage(scope.package))throw new AgentScopeError('INVALID_PACKAGE_SCOPE','无效的应用包名');
  const parent=deviceRequestScope();
  if(scope.deviceId!==undefined&&!/^[a-f0-9-]{36}$/i.test(scope.deviceId))throw new AgentScopeError('INVALID_DEVICE_SCOPE','无效的设备身份');
  if(scope.connectionId!==undefined&&(!scope.connectionId||scope.connectionId.length>200||/[\r\n\0]/.test(scope.connectionId)))throw new AgentScopeError('INVALID_DEVICE_SCOPE','无效的连接身份');
  for(const key of ['serial','package','session','deviceId','connectionId'] as const)
    if(parent?.[key]&&scope[key]&&parent[key]!==scope[key])throw new AgentScopeError('TARGET_SCOPE_CONFLICT',`请求的 ${key} 与已固定目标不一致`);
  return scopeStorage.run(Object.freeze({...parent,...scope}),fn);
}
export function httpDeviceScope(headers:Record<string,unknown>):DeviceRequestScope {
  const scope:DeviceRequestScope={};
  for(const [header,key] of [['x-adh-device-serial','serial'],['x-adh-package','package'],['x-adh-device-id','deviceId'],['x-adh-connection-id','connectionId']] as const){
    const value=headers[header];if(value===undefined||value==='')continue;
    if(typeof value!=='string')throw new AgentScopeError('INVALID_DEVICE_SCOPE','目标标头必须只有一个值');
    scope[key]=value;
  }
  return scope;
}
/** Host-created sockets/timers take their own verified target, not the browser that happened
 * to create the listener. This is not exposed as a client-supplied authorization bypass. */
export function independentDeviceScope<T>(scope:DeviceRequestScope,fn:()=>T):T{return scopeStorage.exit(()=>withDeviceScope(scope,fn));}
// Tool-level scope check shared by describeTool and direct Device dispatch. A request pinned via
// x-adh-device-id / x-adh-connection-id / x-adh-package / x-adh-device-serial may not name another
// device, connection, package or session — including packages nested in devices.call params.
export function assertToolScope(name: string, args: Record<string, any> | undefined | null): void {
  const scope = deviceRequestScope();
  if (!scope || !args || typeof args !== 'object') return;
  const text = (value: unknown): string | undefined => typeof value === 'string' && value.length > 0 ? value : undefined;
  const conflict = (what: string): never => { throw new AgentScopeError('TARGET_SCOPE_CONFLICT', `请求的 ${what} 与已固定目标不一致`); };
  const deviceId = text(args.deviceId), connectionId = text(args.connectionId), serial = text(args.serial);
  const pkg = text(args.package), session = text(args.session);
  if (scope.deviceId && deviceId && deviceId !== scope.deviceId) conflict('deviceId');
  if (scope.connectionId && connectionId && connectionId !== scope.connectionId) conflict('connectionId');
  if (scope.serial && serial && serial !== scope.serial) conflict('serial');
  if (scope.session && session && session !== scope.session) conflict('session');
  if (scope.package) {
    for (const value of [pkg, text(args.target?.package), text(args.params?.package), text(args.params?.target?.package)]) {
      if (value && value !== scope.package) conflict('package');
    }
  }
  if (name === 'devices' && scope.deviceId) {
    const action = String(args.action ?? 'list');
    if (['connect', 'disconnect', 'reconcile', 'call', 'info', 'capabilities'].includes(action) && deviceId !== scope.deviceId)
      conflict('deviceId');
  }
}

export interface ScopedSession {
  sessionId:string;package:string;process:string;pid:number;uid:number;starttimeTicks?:string;
  online:boolean;connectedAt:number;deviceBinding?:Readonly<AgentDeviceBinding>;
}
export function assertSessionScope(target:ScopedSession,scope=deviceRequestScope()):void {
  if(scope?.session&&scope.session!==target.sessionId)throw new AgentScopeError('TARGET_SCOPE_CONFLICT','会话已改变');
  if(scope?.package&&scope.package!==target.package)throw new AgentScopeError('TARGET_SCOPE_CONFLICT','应用与当前请求不一致');
  if(scope?.serial&&(!target.deviceBinding||target.deviceBinding.serial!==scope.serial))
    throw new AgentScopeError('DEVICE_SESSION_UNVERIFIED','此会话未绑定所选设备，请重新连接该设备的已认证 Runtime');
  if(scope?.deviceId&&(target.deviceBinding?.kind!=='device-runtime'||target.deviceBinding.deviceId!==scope.deviceId))throw new AgentScopeError('DEVICE_SESSION_UNVERIFIED','会话没有绑定到选中的认证设备');
  if(scope?.connectionId&&(target.deviceBinding?.kind!=='device-runtime'||target.deviceBinding.connectionId!==scope.connectionId))throw new AgentScopeError('TARGET_SCOPE_CONFLICT','会话认证连接已改变');
  const proof=target.deviceBinding?.process;
  if(target.deviceBinding&&target.deviceBinding.package!==target.package)throw new AgentScopeError('TARGET_SCOPE_CONFLICT','进程验证与应用包名不一致');
  if(proof&&(target.pid!==proof.pid||target.uid!==proof.uid||target.starttimeTicks!==proof.starttimeTicks||target.process!==proof.name))
    throw new AgentScopeError('PROCESS_GENERATION_CHANGED','会话进程身份与验证时不一致');
}
export function selectAgentSession<T extends ScopedSession>(rows:T[],options:{package?:string;serial?:string}={}):T|undefined {
  const scope=deviceRequestScope();const serial=options.serial??scope?.serial,pkg=options.package??scope?.package;
  let online=rows.filter(s=>s.online&&(!pkg||s.package===pkg)&&captureMatchesDevice(s,serial)&&(!scope?.connectionId||s.deviceBinding?.kind==='device-runtime'&&s.deviceBinding.connectionId===scope.connectionId));
  if(!online.length)return undefined;
  const devices=new Set(online.map(s=>captureDeviceKey(s.deviceBinding)||'legacy-unverified'));
  if(devices.size>1)throw new AgentScopeError('AMBIGUOUS_DEVICE','同名应用来自多个设备，请先选择设备或会话');
  if(new Set(online.map(s=>s.package)).size>1)throw new AgentScopeError('AMBIGUOUS_APP','有多个在线应用，请指定应用或会话');
  const main=online.filter(s=>s.process===s.package);if(main.length)online=main;
  if(new Set(online.map(s=>`${s.pid}:${s.uid}:${s.starttimeTicks??'legacy'}`)).size>1)
    throw new AgentScopeError('AMBIGUOUS_PROCESS','此应用有多个进程，请指定会话');
  const selected=online.sort((a,b)=>b.connectedAt-a.connectedAt)[0];assertSessionScope(selected,scope);return selected;
}
export function freezeDeviceBinding(binding:AgentDeviceBinding):Readonly<AgentDeviceBinding>{
  return Object.freeze({...binding,...(binding.kind==='device-runtime'?{target:Object.freeze({...binding.target})}:{}),process:Object.freeze({...binding.process})});
}
export function captureDeviceKey(binding?:Readonly<AgentDeviceBinding>):string|undefined{return binding?.kind==='device-runtime'?binding.deviceId:binding?.serial;}
export function captureScopeKey():string|undefined{return deviceRequestScope()?.deviceId??deviceRequestScope()?.serial;}
export function captureMatchesDevice(entry:{deviceBinding?:Readonly<AgentDeviceBinding>},serial=deviceRequestScope()?.serial):boolean {
  const deviceId=deviceRequestScope()?.deviceId;
  return (!serial||entry.deviceBinding?.serial===serial)&&(!deviceId||entry.deviceBinding?.kind==='device-runtime'&&entry.deviceBinding.deviceId===deviceId);
}
export async function verifyAgentBinding(target:ScopedSession):Promise<void>{
  assertSessionScope(target);const binding=target.deviceBinding;if(!binding)return;
  if(binding.kind==='device-runtime'){
    const {getDevices}=await import('./device_host.ts'),c=getDevices().connectionFor({deviceId:binding.deviceId,connectionId:binding.connectionId});
    if(c.peer.bootId!==binding.bootId||c.peer.daemonInstanceId!==binding.daemonInstanceId)throw new AgentScopeError('DEVICE_ROUTE_EXPIRED','设备认证代际已变化；不会自动重绑');
    return;
  }
  throw new AgentScopeError('DEVICE_SESSION_UNVERIFIED','只接受已认证的 Device Runtime 会话；历史 USB 元数据不是执行通道');
}

export function captureMatchesScope(entry:{package?:string;deviceBinding?:Readonly<AgentDeviceBinding>}):boolean {
  const scope=deviceRequestScope();return captureMatchesDevice(entry)&&(!scope?.package||entry.package===scope.package);
}
export function assertRequestedTarget(serial?:string,pkg?:string):void{
  const scope=deviceRequestScope();
  if(serial&&scope?.serial&&serial!==scope.serial)throw new AgentScopeError('TARGET_SCOPE_CONFLICT','操作设备与当前请求不一致');
  if(pkg&&scope?.package&&pkg!==scope.package)throw new AgentScopeError('TARGET_SCOPE_CONFLICT','操作应用与当前请求不一致');
}

export function scopeSessionRows<T extends ScopedSession>(rows:T[]):T[]{
  const scope=deviceRequestScope();const result=rows.filter(s=>captureMatchesDevice(s)&&(!scope?.package||s.package===scope.package));
  const domains=new Set(result.map(s=>captureDeviceKey(s.deviceBinding)??'legacy-unverified'));
  if(domains.size>1)throw new AgentScopeError('AMBIGUOUS_DEVICE','操作包含多个设备，请指定设备或会话');
  return result;
}
