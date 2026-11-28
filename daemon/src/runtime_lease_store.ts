/** A single durable metadata slot per acquired controller, never the business-operation ledger.
 * It contains no handle/token and cannot restore authority after a Host restart. */
import {createHash,randomUUID} from 'node:crypto';
import {mkdirSync,readFileSync,statSync,openSync,writeFileSync,fsyncSync,closeSync,renameSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {DeviceError,type RuntimeAgentTarget} from './device_protocol.ts';

export interface LeaseFence {hostEpoch:number;controlEpoch:number;role:'ai'|'operator'}
export interface LeaseIdentity extends LeaseFence {session:string;target:RuntimeAgentTarget;connectionId:string;daemonInstanceId:string;epoch:string}
export interface LeaseMetadata extends LeaseIdentity {
  schema:'adh.controller-lease/1';attemptId:string;renewalVersion:string;leaseMs:number;
  state:'reserved'|'acknowledged'|'rejected'|'unknown';createdAt:number;updatedAt:number;
  response?:{renewalVersion:string;expiresInMs:number};error?:{code:string;uncertain:boolean};
}
export class RuntimeLeaseStore {
  readonly root:string;
  constructor(root:string){this.root=root;}
  path(identity:LeaseIdentity){return join(this.root,createHash('sha256').update(JSON.stringify([identity.session,identity.connectionId,identity.epoch,identity.hostEpoch,identity.controlEpoch,identity.role])).digest('hex')+'.json');}
  read(identity:LeaseIdentity):LeaseMetadata|undefined {
    const path=this.path(identity);let raw:string;
    try{if(statSync(path).size>16384)throw new Error('lease metadata exceeds its fixed bound');raw=readFileSync(path,'utf8');}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
    const value=JSON.parse(raw);
    if(value?.schema!=='adh.controller-lease/1'||!['reserved','acknowledged','rejected','unknown'].includes(value.state)||typeof value.attemptId!=='string')throw new DeviceError('LEASE_METADATA_INVALID','lease maintenance evidence is invalid; it was not overwritten');
    return value;
  }
  reserve(identity:LeaseIdentity,renewalVersion:string,leaseMs:number):LeaseMetadata {
    const previous=this.read(identity);
    if(previous&&(previous.state==='reserved'||previous.state==='unknown'))throw new DeviceError('UNKNOWN_EXECUTION','prior lease renewal has no confirmed acknowledgement; evidence was not overwritten',true);
    // Explicitly copy only public identity fields. A private handle is never a durable capability.
    const t=identity.target,target:RuntimeAgentTarget={deviceId:t.deviceId,bootId:t.bootId,package:t.package,process:t.process,pid:t.pid,uid:t.uid,starttimeTicks:t.starttimeTicks,agentInstanceId:t.agentInstanceId};
    const value:LeaseMetadata={schema:'adh.controller-lease/1',session:identity.session,target,connectionId:identity.connectionId,daemonInstanceId:identity.daemonInstanceId,epoch:identity.epoch,hostEpoch:identity.hostEpoch,controlEpoch:identity.controlEpoch,role:identity.role,attemptId:randomUUID(),renewalVersion,leaseMs,state:'reserved',createdAt:Date.now(),updatedAt:Date.now()};
    this.write(value);return value;
  }
  settle(reserved:LeaseMetadata,state:'acknowledged'|'rejected'|'unknown',detail:{response?:LeaseMetadata['response'];error?:LeaseMetadata['error']}={}):LeaseMetadata {
    const current=this.read(reserved);
    if(!current||current.attemptId!==reserved.attemptId||current.state!=='reserved')throw new DeviceError('LEASE_METADATA_CONFLICT','lease evidence changed; no acknowledgement was substituted',true);
    const value:LeaseMetadata={...reserved,state,updatedAt:Date.now(),...detail};this.write(value);return value;
  }
  private write(value:LeaseMetadata){
    mkdirSync(this.root,{recursive:true});const path=this.path(value),tmp=path+'.'+randomUUID()+'.tmp';let fd:number|undefined;
    try{fd=openSync(tmp,'wx',0o600);writeFileSync(fd,JSON.stringify(value));fsyncSync(fd);closeSync(fd);fd=undefined;renameSync(tmp,path);}
    catch(error){if(fd!==undefined)closeSync(fd);try{unlinkSync(tmp);}catch{}throw error;}
  }
}
