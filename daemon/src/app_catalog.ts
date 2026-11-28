import {deviceCacheKey,deviceApplications} from './device_bridge.ts';
export interface CatalogApp {package:string;apk:string;label:string;system:boolean;running:''|'background'|'foreground';iconVersion?:string;hasIcon?:boolean}
const catalogs=new Map<string,{at:number;rows:CatalogApp[]}>();
export async function readAppCatalog(serial?:string):Promise<CatalogApp[]>{
 const key=deviceCacheKey(serial),hit=catalogs.get(key);
 if(hit&&Date.now()-hit.at<3000)return hit.rows.map(row=>({...row}));
 const apps=await deviceApplications(serial);
 const rows:CatalogApp[]=apps.filter(app=>typeof app?.p==='string'&&/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$/.test(app.p)).map(app=>({
  package:app.p,apk:'',label:app.l||app.p,system:!!app.s,
  running:['foreground','background'].includes(app.running??app.r)?app.running??app.r:'',
  iconVersion:app.u?String(app.v||0)+':'+String(app.u):app.v?String(app.v):'',hasIcon:app.i===true,
 }));
 if(catalogs.size>=64&&!catalogs.has(key))catalogs.delete(catalogs.keys().next().value!);
 catalogs.set(key,{at:Date.now(),rows});return rows.map(row=>({...row}));
}
