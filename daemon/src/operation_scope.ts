import {OperationError} from './execution_context.ts';

export interface ResourceScope {deviceId:string;package?:string}
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const pkg=/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/;
export function validResourceScope(s:any):s is ResourceScope{return !!s&&typeof s==='object'&&!Array.isArray(s)&&Object.keys(s).every(k=>k==='deviceId'||k==='package')&&typeof s.deviceId==='string'&&uuid.test(s.deviceId)&&(s.package===undefined||typeof s.package==='string'&&s.package.length<=255&&pkg.test(s.package));}
export function applicationResource(deviceId:string,packageName:string){
 if(!validResourceScope({deviceId,package:packageName}))throw new OperationError('INVALID_RESOURCE','explicit device and APP identity required');
 return 'app:'+deviceId.toLowerCase()+':'+packageName;
}
export function declaredResourceScope(resource:string):ResourceScope|undefined{
 if(resource.startsWith('device:')&&uuid.test(resource.slice(7)))return {deviceId:resource.slice(7).toLowerCase()};
 if(resource.startsWith('app:')){const [,deviceId,packageName,...extra]=resource.split(':');if(!extra.length&&validResourceScope({deviceId,package:packageName}))return {deviceId:deviceId.toLowerCase(),package:packageName};}
}
/** Fixed capability semantics, not a caller-supplied "scope" hint. */
export function deviceOperationPackage(method:string,params:any):string|undefined{
 const value=method.startsWith('agent.')||method==='rootWatch.start'?params?.target?.package:
  ['process.control','files.writeText','early.stage','early.revoke','hooks.migration.apply','hooks.migration.rollback'].includes(method)?params?.package:undefined;
 return typeof value==='string'&&pkg.test(value)&&value.length<=255?value:undefined;
}
export function deviceOperationResource(deviceId:string,method:string,params:any){const name=deviceOperationPackage(method,params);return name?applicationResource(deviceId,name):'device:'+deviceId;}
/** Unattributed historical rows remain quarantined by their exact key; they are
 * neither a global lock nor executable routing proof for a new resource. */
export function resourcesConflict(controls:Record<string,{scope?:ResourceScope}>,a:string,b:string){
 if(a==='host'||b==='host'||a===b)return true;
 const sa=declaredResourceScope(a)??controls[a]?.scope,sb=declaredResourceScope(b)??controls[b]?.scope;
 return !!sa&&!!sb&&sa.deviceId.toLowerCase()===sb.deviceId.toLowerCase()&&(!sa.package||!sb.package||sa.package===sb.package);
}
