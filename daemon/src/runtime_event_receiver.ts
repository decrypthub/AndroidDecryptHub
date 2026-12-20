import type {RuntimeAgentTarget} from './device_protocol.ts';
import {DeviceError} from './device_protocol.ts';
import {RuntimeEventStore,RUNTIME_EVENT_PAGE_MAX,type RuntimeEvent,type RuntimeEventPage} from './runtime_event_store.ts';
import {detached} from './execution_context.ts';

export interface RuntimeReceiverHealth {state:'idle'|'reading'|'committed'|'backpressure'|'failed'|'closed';cursor:string;inserted:number;queuedBytes:number;gaps:number;error?:string;code?:string}
// AgentBulk.MAX_WIRE_BYTES includes the whole native page. JSON reserialization may
// spell non-ASCII/control characters differently; allow bounded encoding headroom.
export class RuntimeEventReceiver<T extends {id:number}> {
  readonly target:RuntimeAgentTarget;readonly store:RuntimeEventStore;
  readonly health:RuntimeReceiverHealth;
  private read:(afterSeq:string)=>Promise<any>;private project:(event:RuntimeEvent,nextId:()=>number)=>T[];private publish:(rows:T[],page:RuntimeEventPage)=>void;
  private onClose?:()=>void;
  private inFlight:Promise<any>|undefined;private timer:ReturnType<typeof setTimeout>|undefined;private closed=false;private paused=false;private idleMs=200;
  constructor(options:{target:RuntimeAgentTarget;store:RuntimeEventStore;read:(afterSeq:string)=>Promise<any>;project:(event:RuntimeEvent,nextId:()=>number)=>T[];publish:(rows:T[],page:RuntimeEventPage)=>void;onClose?:()=>void}){
    Object.assign(this,options);this.health={state:'idle',cursor:options.store.cursor(options.target),inserted:0,queuedBytes:0,gaps:options.store.gapCount(options.target)};
  }
  poll():Promise<any>{
    if(this.closed)return Promise.reject(new DeviceError('RECEIVER_CLOSED','runtime event receiver is closed'));
    if(this.inFlight)return this.inFlight;
    if(this.paused)return Promise.resolve(null);
    const job=(async()=>{
      this.health.state='reading';const after=this.store.cursor(this.target);
      try{
        const envelope=await this.read(after);
        if(this.closed)throw new DeviceError('RECEIVER_CLOSED','receiver closed before data commit');
        if(!envelope?.target||Object.keys(this.target).some(k=>envelope.target[k]!==this.target[k]))throw new DeviceError('TARGET_CHANGED','bulk page source differs from the verified Agent generation');
        const page=envelope.response as RuntimeEventPage;
        if(!page||page.afterSeq!==after)throw new DeviceError('INVALID_EVENT_PAGE','bulk response does not match the requested durable cursor');
        const bytes=Buffer.byteLength(JSON.stringify(page));this.health.queuedBytes=bytes;
        if(bytes>RUNTIME_EVENT_PAGE_MAX){this.health.state='backpressure';throw new DeviceError('BULK_QUEUE_LIMIT','one bounded event page exceeds the Host queue budget');}
        const result=this.store.commit(this.target,page,this.project);
        this.health.cursor=result.cursor;this.health.inserted+=result.inserted;this.health.gaps=this.store.gapCount(this.target);this.health.state='committed';delete this.health.error;delete this.health.code;
        // No memory/UI confirmation can escape before the authoritative transaction COMMIT.
        this.publish(result.captures,page);this.idleMs=page.more||result.inserted?50:Math.min(2000,this.idleMs*2);
        return page;
      }catch(error){this.health.code=(error as {code?:string}).code;this.health.state=this.health.code==='BULK_QUEUE_LIMIT'?'backpressure':'failed';this.health.error=(error as Error).message;this.idleMs=2000;if(this.health.code==='TARGET_CHANGED'||this.health.code==='TARGET_NOT_FOUND')this.close();throw error;}
      finally{this.health.queuedBytes=0;}
    })();
    this.inFlight=job;job.finally(()=>{if(this.inFlight===job)this.inFlight=undefined;}).catch(()=>{});return job;
  }
  /** Pause new reads; an already in-flight page can commit and be awaited through poll(). */
  pause(){this.paused=true;}
  resume(){if(!this.closed)this.paused=false;}
  start(){
    if(this.timer||this.closed)return;
    const tick=async()=>{this.timer=undefined;if(this.closed)return;const started=Date.now();let more=false;
      for(let pages=0;pages<8&&!this.closed&&!this.paused;pages++){
        const page=await this.poll().catch(()=>null);more=page?.more===true;
        if(!more||Date.now()-started>=250)break;
      }
      // A backlog yields to control/IO after a bounded burst, never a 50ms/page ceiling.
      if(!this.closed){this.timer=setTimeout(tick,more?0:this.idleMs);this.timer.unref();}};
    // The durable read-only receiver outlives the discovery/apply operation that created it.
    // Keep its explicit target/connection guards, not that already-settled write deadline.
    // Foreground poll() still retains the caller's execution fence.
    this.timer=detached(()=>setTimeout(tick,0));this.timer.unref();
  }
  close(){if(this.closed)return;this.closed=true;if(this.timer)clearTimeout(this.timer);this.timer=undefined;this.health.state='closed';this.onClose?.();}
}
