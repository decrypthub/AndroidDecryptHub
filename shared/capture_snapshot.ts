/** Deliberately cannot carry catalogs, handles, write tokens or operation outcomes. */
export interface CaptureSwitchState {on:boolean;authorized:boolean;activeFamilies:number;uncertainFamilies:number}
export interface CaptureSnapshot {
 schemaVersion:1;sampledAtUptimeMs:string;resourceVersion:string;changing:boolean;
 switches:{native:CaptureSwitchState;java:CaptureSwitchState}|null;
 controller:{state:'held'|'expired'|'available'|'unresolved';epoch:string;version:string};
}
export interface CaptureObservation {
 freshness:'fresh'|'historical'|'unavailable';snapshot:CaptureSnapshot|null;
 authority:'owned'|'readonly-other'|'readonly'|'unavailable';
 receivedAt?:number;ageMs?:number;rpcCount:number;code?:string;
}
const u64=(v:unknown)=>typeof v==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(v)&&BigInt(v)<=18446744073709551615n;
const exact=(v:any,keys:string[])=>!!v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export function validCaptureSnapshot(s:any):s is CaptureSnapshot {
 if(!exact(s,['schemaVersion','sampledAtUptimeMs','resourceVersion','changing','switches','controller'])||s.schemaVersion!==1||!u64(s.sampledAtUptimeMs)||!u64(s.resourceVersion)||typeof s.changing!=='boolean')return false;
 if(!exact(s.controller,['state','epoch','version'])||!['held','expired','available','unresolved'].includes(s.controller.state)||!u64(s.controller.epoch)||!u64(s.controller.version))return false;
 if(s.switches===null)return s.changing;
 if(!exact(s.switches,['native','java']))return false;
 return ['native','java'].every(k=>{const d=s.switches[k];return exact(d,['on','authorized','activeFamilies','uncertainFamilies'])&&typeof d.on==='boolean'&&typeof d.authorized==='boolean'&&['activeFamilies','uncertainFamilies'].every(f=>Number.isInteger(d[f])&&d[f]>=0&&d[f]<=255)&&(d.authorized||d.activeFamilies===0);});
}
