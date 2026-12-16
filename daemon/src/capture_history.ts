/** Indexed Host archive. RAM/jsonl retention is a hot window, never this history's eviction policy. */
import {DatabaseSync,type StatementSync} from 'node:sqlite';
import {mkdirSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {captureDeviceKey} from './agent_scope.ts';
export type HistoryKind='crypto'|'system'|'net';
export const historyKind=(category:string):HistoryKind=>category==='crypto'?'crypto':category==='net'?'net':'system';
export const historyScope=(serial:string,pkg:string,kind:HistoryKind)=>JSON.stringify([serial,pkg,kind]);
export interface HistoryQuery {serial:string;package:string;kind:HistoryKind;beforeId?:number|null;since?:number;maxId?:number|null;limit?:number;fromTs?:number|null;toTs?:number|null;q?:string;category?:string;}
export class CaptureHistory {
 readonly db:DatabaseSync;
 private statements=new Map<string,StatementSync>();
 constructor(file:string){mkdirSync(dirname(file),{recursive:true});this.db=new DatabaseSync(file);this.db.exec(`PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS history_meta(key TEXT PRIMARY KEY,value INTEGER NOT NULL);
 INSERT OR IGNORE INTO history_meta VALUES('high_water',0);
 CREATE TABLE IF NOT EXISTS history_scopes(scope TEXT PRIMARY KEY,serial TEXT NOT NULL,package TEXT NOT NULL,kind TEXT NOT NULL,generation TEXT NOT NULL,next_display INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS history_records(id INTEGER PRIMARY KEY,scope TEXT NOT NULL,category TEXT NOT NULL,ts REAL NOT NULL,display_id INTEGER NOT NULL,search TEXT NOT NULL,body TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS history_scope_id ON history_records(scope,id);
 CREATE INDEX IF NOT EXISTS history_scope_time ON history_records(scope,ts,id);`);}
 // Repeated small capture batches used to prepare lookup/insert/meta/scope statements on every
 // arrival. Cache bounded SQL shapes, not values or query results; FULL/WAL durability is unchanged.
 private statement(sql:string){let stmt=this.statements.get(sql);if(!stmt){stmt=this.db.prepare(sql);if(this.statements.size>=128)this.statements.delete(this.statements.keys().next().value!);this.statements.set(sql,stmt);}return stmt;}
 get highWater(){return Number(this.statement("SELECT value FROM history_meta WHERE key='high_water'").get()!.value);}
 private scope(serial:string,pkg:string,kind:HistoryKind){const key=historyScope(serial,pkg,kind);let row=this.statement('SELECT * FROM history_scopes WHERE scope=?').get(key);if(!row){const generation=randomUUID();this.statement('INSERT INTO history_scopes VALUES(?,?,?,?,?,1)').run(key,serial,pkg,kind,generation);row={scope:key,serial,package:pkg,kind,generation,next_display:1};}return row;}
 /** insideTransaction is reserved for the shared durable event/projection transaction owner. */
 append<T extends Record<string,any>>(records:T[],insideTransaction=false):T[]{
  if(!records.length)return records;const lookup=this.statement('SELECT body FROM history_records WHERE id=?'),insert=this.statement('INSERT INTO history_records VALUES(?,?,?,?,?,?,?)'),scopes=new Map<string,any>(),committed:{record:T;displayId:number;captureGeneration:string}[]=[];let high=this.highWater;
  if(!insideTransaction)this.db.exec('BEGIN IMMEDIATE');try{for(const record of records){const c:any=record;if(!Number.isSafeInteger(c.id)||c.id<=0)throw new Error('invalid capture id');high=Math.max(high,c.id);const existing=lookup.get(c.id);if(existing){const old=JSON.parse(String(existing.body));if(old.package!==c.package||captureDeviceKey(old.deviceBinding)!==captureDeviceKey(c.deviceBinding))throw new Error('capture identity collision');committed.push({record,displayId:old.displayId,captureGeneration:old.captureGeneration});continue;}
   const serial=captureDeviceKey(c.deviceBinding)??'',pkg=c.package??'',kind=historyKind(c.category),key=historyScope(serial,pkg,kind);let scope=scopes.get(key);if(!scope){scope={...this.scope(serial,pkg,kind)};scopes.set(key,scope);}const displayId=scope.next_display++,captureGeneration=String(scope.generation);
   const search=[c.algo,c.op,c.func,c.javaTarget,c.captureMethodId,c.path,c.preview].filter(Boolean).join(' ').toLowerCase();insert.run(c.id,key,String(c.category??''),Number(c.ts)||0,displayId,search,JSON.stringify({...c,displayId,captureGeneration}));committed.push({record,displayId,captureGeneration});
  }for(const [key,s]of scopes)this.statement('UPDATE history_scopes SET next_display=? WHERE scope=?').run(s.next_display,key);this.statement("UPDATE history_meta SET value=? WHERE key='high_water'").run(high);if(!insideTransaction)this.db.exec('COMMIT');}catch(e){if(!insideTransaction&&this.db.isTransaction)this.db.exec('ROLLBACK');throw e;}
  // SQLITE_FULL may auto-rollback; preserve its original diagnostic instead of rolling back twice.
 // Do not advertise durable display numbers to callers when the transaction rolled back.
  for(const c of committed)Object.assign(c.record,{displayId:c.displayId,captureGeneration:c.captureGeneration});return records;
 }
 page(q:HistoryQuery){
  const scope=this.scope(q.serial,q.package,q.kind),where=['scope=?'],args:any[]=[scope.scope];
  if(q.maxId!=null){where.push('id<=?');args.push(q.maxId);}if(q.fromTs!=null){where.push('ts>=?');args.push(q.fromTs);}if(q.toTs!=null){where.push('ts<=?');args.push(q.toTs);}if(q.category){where.push('category=?');args.push(q.category);}
  if(q.q?.trim()){if(/^#\d+$/.test(q.q.trim())){where.push('display_id=?');args.push(Number(q.q.trim().slice(1)));}else{where.push("search LIKE ? ESCAPE '\\'");args.push('%'+q.q.toLowerCase().replace(/[\\%_]/g,'\\$&')+'%');}}
  const matched=Number(this.statement('SELECT count(*) AS n FROM history_records WHERE '+where.join(' AND ')).get(...args)!.n);
  if(q.beforeId!=null){where.push('id<?');args.push(q.beforeId);}if(q.since){where.push('id>?');args.push(q.since);}
  const limit=Math.max(1,Math.min(Math.floor(q.limit??300),10000)),rows=this.statement('SELECT body FROM history_records WHERE '+where.join(' AND ')+' ORDER BY id DESC LIMIT ?').all(...args,limit+1),hasMore=rows.length>limit;
  const items=rows.slice(0,limit).reverse().map(r=>JSON.parse(String(r.body)));return{items,matched,hasMore,nextBeforeId:hasMore?items[0]?.id??null:null,generation:String(scope.generation),highWater:this.highWater};
 }
 find(id:number){const r=this.statement('SELECT body FROM history_records WHERE id=?').get(id);return r?JSON.parse(String(r.body)):null;}
 *records(pkg?:string):Generator<any>{const sql='SELECT r.body FROM history_records r JOIN history_scopes s ON s.scope=r.scope'+(pkg?' WHERE s.package=?':'')+' ORDER BY r.id';for(const row of this.statement(sql).iterate(...(pkg?[pkg]:[])))yield JSON.parse(String(row.body));}
 packages():string[]{return this.statement('SELECT DISTINCT s.package FROM history_scopes s JOIN history_records r ON r.scope=s.scope').all().map(row=>String(row.package));}
 neighbors(serial:string,pkg:string,kind:HistoryKind,lo:number,hi:number,maxId=Number.MAX_SAFE_INTEGER){const scope=historyScope(serial,pkg,kind);return [...this.statement('SELECT body FROM history_records WHERE scope=? AND id<? ORDER BY id DESC LIMIT 64').all(scope,lo).reverse(),...this.statement('SELECT body FROM history_records WHERE scope=? AND id>? AND id<=? ORDER BY id ASC LIMIT 64').all(scope,hi,maxId)].map(r=>JSON.parse(String(r.body)));}
 deleteMany(ids:number[]){this.db.exec('BEGIN IMMEDIATE');try{const stmt=this.statement('DELETE FROM history_records WHERE id=?');for(const id of ids)stmt.run(id);this.db.exec('COMMIT');}catch(e){if(this.db.isTransaction)this.db.exec('ROLLBACK');throw e;}}
 clear(serial:string,pkg:string,kind:HistoryKind){const scope=this.scope(serial,pkg,kind),ids=this.statement('SELECT id FROM history_records WHERE scope=?').all(scope.scope).map(r=>Number(r.id)),generation=randomUUID();this.db.exec('BEGIN IMMEDIATE');try{this.statement('DELETE FROM history_records WHERE scope=?').run(scope.scope);this.statement('UPDATE history_scopes SET generation=?,next_display=1 WHERE scope=?').run(generation,scope.scope);this.db.exec('COMMIT');return{ids,generation};}catch(e){if(this.db.isTransaction)this.db.exec('ROLLBACK');throw e;}}
 clearWhere(serial?:string,pkg?:string){const where:string[]=[],args:string[]=[];if(serial){where.push('serial=?');args.push(serial);}if(pkg){where.push('package=?');args.push(pkg);}const scopes=this.statement('SELECT serial,package,kind FROM history_scopes'+(where.length?' WHERE '+where.join(' AND '):'')).all(...args);for(const s of scopes)this.clear(String(s.serial),String(s.package),s.kind as HistoryKind);}
 close(){this.statements.clear();this.db.close();}
}
const instances=new Map<string,CaptureHistory>();
export function captureHistoryFor(dataDir:string){const key=resolve(dataDir);let history=instances.get(key);if(!history){history=new CaptureHistory(join(key,'capture-history.sqlite'));instances.set(key,history);}return history;}
export function captureHistoryIfOpen(dataDir:string){return instances.get(resolve(dataDir));}
