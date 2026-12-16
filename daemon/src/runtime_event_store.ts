import {createHash} from 'node:crypto';
import type {CaptureHistory} from './capture_history.ts';
import {canonicalUint64,DeviceError,type RuntimeAgentTarget} from './device_protocol.ts';

export interface RuntimeEvent {seq:string;kind:'native'|'java';payload:Record<string,unknown>}
export interface RuntimeEventGap {fromSeq:string;toSeq:string;reason:string}
export interface RuntimeEventPage {afterSeq:string;nextSeq:string;headSeq:string;oldestSeq:string;records:RuntimeEvent[];gaps:RuntimeEventGap[];more:boolean;dropped:{busy:string;overwritten:string};[key:string]:unknown}
export const RUNTIME_EVENT_PAGE_MAX=96*1024*2;
export const runtimeSourceKey=(t:RuntimeAgentTarget)=>JSON.stringify([t.deviceId,t.bootId,t.agentInstanceId]);
const canonical=(v:unknown):string=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':v!==null&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);
const fingerprint=(v:unknown)=>createHash('sha256').update(canonical(v)).digest('hex');
function invalid(message:string):never{throw new DeviceError('INVALID_EVENT_PAGE',message);}
export function validateRuntimeEventPage(p:RuntimeEventPage,afterSeq:string):void{
  if(!p||p.ok!==true||p.afterSeq!==afterSeq||!['afterSeq','nextSeq','headSeq','oldestSeq'].every(k=>canonicalUint64(p[k]))||!Array.isArray(p.records)||p.records.length>8||!Array.isArray(p.gaps)||p.gaps.length>9||typeof p.more!=='boolean'||!canonicalUint64(p.dropped?.busy)||!canonicalUint64(p.dropped?.overwritten))invalid('invalid bounded cursor page envelope');
  if(Buffer.byteLength(JSON.stringify(p))>RUNTIME_EVENT_PAGE_MAX)invalid('event page exceeds negotiated bytes');
  const after=BigInt(p.afterSeq),next=BigInt(p.nextSeq),head=BigInt(p.headSeq),oldest=BigInt(p.oldestSeq);
  if(next<after||next>head||oldest>head||p.more&&next>=head||!p.more&&next!==head)invalid('cursor order/head coverage mismatch');
  const segments:{from:bigint;to:bigint}[]=[];let prior=after;
  for(const r of p.records){
    if(!r||!canonicalUint64(r.seq)||!['native','java'].includes(r.kind)||!r.payload||Array.isArray(r.payload)||typeof r.payload!=='object')invalid('invalid event record');
    const n=BigInt(r.seq);if(n<=prior||n>next)invalid('records are duplicate, unordered or outside this page');prior=n;segments.push({from:n,to:n});
  }
  for(const gap of p.gaps){if(!gap||!canonicalUint64(gap.fromSeq)||!canonicalUint64(gap.toSeq)||typeof gap.reason!=='string'||!gap.reason||gap.reason.length>64)invalid('invalid gap');const from=BigInt(gap.fromSeq),to=BigInt(gap.toSeq);if(from<=after||to<from||to>next)invalid('gap outside committed page');segments.push({from,to});}
  segments.sort((a,b)=>a.from<b.from?-1:a.from>b.from?1:0);let covered=after;
  for(const segment of segments){if(segment.from!==covered+1n)invalid('events and gaps do not exactly partition the committed interval');covered=segment.to;}
  if(covered!==next)invalid('page omits an unreported interval');
}

/** Raw source, projection and cursor share capture-history.sqlite and one FULL/WAL COMMIT. */
export class RuntimeEventStore {
  readonly history:CaptureHistory;
  private source;private addSource;private event;private addEvent;private addGap;private advance;private countGaps;
  constructor(history:CaptureHistory){
    this.history=history;history.db.exec(`CREATE TABLE IF NOT EXISTS runtime_sources(source TEXT PRIMARY KEY,target TEXT NOT NULL,cursor TEXT NOT NULL,head TEXT NOT NULL,updated_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS runtime_events(source TEXT NOT NULL,seq TEXT NOT NULL,hash TEXT NOT NULL,kind TEXT NOT NULL,body TEXT NOT NULL,capture_ids TEXT NOT NULL,PRIMARY KEY(source,seq));
      CREATE TABLE IF NOT EXISTS runtime_gaps(source TEXT NOT NULL,from_seq TEXT NOT NULL,to_seq TEXT NOT NULL,reason TEXT NOT NULL,PRIMARY KEY(source,from_seq,to_seq));`);
    this.source=history.db.prepare('SELECT target,cursor FROM runtime_sources WHERE source=?');
    this.addSource=history.db.prepare("INSERT OR IGNORE INTO runtime_sources VALUES(?,?,'0','0',?)");
    this.event=history.db.prepare('SELECT hash,capture_ids FROM runtime_events WHERE source=? AND seq=?');
    this.addEvent=history.db.prepare('INSERT INTO runtime_events VALUES(?,?,?,?,?,?)');
    this.addGap=history.db.prepare('INSERT OR IGNORE INTO runtime_gaps VALUES(?,?,?,?)');
    this.advance=history.db.prepare('UPDATE runtime_sources SET cursor=?,head=?,updated_at=? WHERE source=?');
    this.countGaps=history.db.prepare('SELECT COUNT(*) AS count FROM runtime_gaps WHERE source=?');
  }
  cursor(target:RuntimeAgentTarget):string{
    const row=this.source.get(runtimeSourceKey(target));if(!row)return '0';
    if(row.target!==canonical(target))throw new DeviceError('SOURCE_CONFLICT','Agent source id was reused with a different process identity');return String(row.cursor);
  }
  gapCount(target:RuntimeAgentTarget):number{this.cursor(target);return Number(this.countGaps.get(runtimeSourceKey(target))?.count??0);}
  commit<T extends {id:number}>(target:RuntimeAgentTarget,page:RuntimeEventPage,project:(event:RuntimeEvent,nextId:()=>number)=>T[],beforeCommit?:()=>void):{cursor:string;captures:T[];inserted:number;duplicate:boolean}{
    validateRuntimeEventPage(page,page.afterSeq);const source=runtimeSourceKey(target),db=this.history.db;let captures:T[]=[],inserted=0;
    db.exec('BEGIN IMMEDIATE');
    try{
      this.addSource.run(source,canonical(target),Date.now());const current=this.cursor(target),old=BigInt(current);
      if(BigInt(page.afterSeq)>old||BigInt(page.afterSeq)<old&&BigInt(page.nextSeq)>old)throw new DeviceError('CURSOR_MISMATCH','page does not start at the durable committed cursor; not automatically rebased');
      const duplicate=BigInt(page.nextSeq)<=old;let id=this.history.highWater;
      for(const event of page.records){
        const hash=fingerprint({kind:event.kind,payload:event.payload}),existing=this.event.get(source,event.seq);
        if(existing){if(existing.hash!==hash)throw new DeviceError('SOURCE_CONFLICT','same AgentInstance/seq has different payload bytes');continue;}
        if(duplicate)throw new DeviceError('SOURCE_CONFLICT','duplicate cursor page contains an uncommitted old event');
        const projected=project(event,()=>++id);
        this.history.append(projected,true);captures.push(...projected);
        this.addEvent.run(source,event.seq,hash,event.kind,canonical(event.payload),JSON.stringify(projected.map(c=>c.id)));inserted++;
      }
      if(!duplicate){for(const gap of page.gaps)this.addGap.run(source,gap.fromSeq,gap.toSeq,gap.reason);this.advance.run(page.nextSeq,page.headSeq,Date.now(),source);}
      beforeCommit?.();db.exec('COMMIT');return {cursor:duplicate?current:page.nextSeq,captures,inserted,duplicate};
    }catch(error){if(db.isTransaction)db.exec('ROLLBACK');throw error;}
  }
}
