import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {DATA_DIR} from "../src/host_environment.ts";
import {Operations} from '../src/operations.ts';
import {trackedEffect,OperationError} from '../src/execution_context.ts';
const ai={role:'ai' as const,id:'fixture-owner',source:'test'},operator={role:'operator' as const,id:'fixture-operator',source:'test'};
const resource='target:lease-fixture:42:10001:123';
const observed=(e:Operations)=>{const s=e.snapshot(resource);return{hostEpoch:s.hostEpoch,controlEpoch:s.epoch,role:'ai' as const};};
const meta=(e:Operations)=>{const s=e.snapshot(resource);return{hostEpoch:s.hostEpoch,controlEpoch:s.epoch,expectedRevision:s.revision};};
test('lease-only preflight cannot fill the business ledger or manufacture control',()=>{
 const engine=new Operations(join(DATA_DIR,'lease-no-business'),()=>resource);
 try{
  const proof=observed(engine);for(let i=0;i<10050;i++)engine.validateLeaseMaintenance(resource,proof);
  assert.equal(Object.keys(engine.store.read().operations).length,0);
  assert.throws(()=>engine.validateLeaseMaintenance(resource,{...proof,role:'operator'}),(e:any)=>e.code==='STALE_CONTROL');
  engine.control('takeover',resource,operator,meta(engine));
  assert.throws(()=>engine.validateLeaseMaintenance(resource,proof),(e:any)=>e.code==='STALE_CONTROL');
  const current=engine.snapshot(resource);
  assert.throws(()=>engine.validateLeaseMaintenance(resource,{hostEpoch:current.hostEpoch,controlEpoch:current.epoch,role:'operator'}),(e:any)=>e.code==='CONTROL_HELD');
 }finally{engine.close();}
});
test('inflight or unknown effects stop lease maintenance without clearing their evidence',async()=>{
 const engine=new Operations(join(DATA_DIR,'lease-inflight'),()=>resource);
 let finish!:()=>void,entered!:()=>void;
 const dispatched=new Promise<void>(resolve=>entered=resolve),effect=new Promise<void>(resolve=>finish=resolve);
 const pending=engine.execute({name:'fixture-effect',mode:'write',session:'fixture'},{},ai,meta(engine),()=>trackedEffect(async()=>{entered();await effect;return{ok:true};}));
 await dispatched;
 assert.throws(()=>engine.validateLeaseMaintenance(resource,observed(engine)),(e:any)=>e.code==='LEASE_MAINTENANCE_BUSY');
 finish();assert.equal((await pending).state,'succeeded');engine.validateLeaseMaintenance(resource,observed(engine));
 const unknown=await engine.execute({name:'fixture-unknown',mode:'write',session:'fixture'},{},ai,meta(engine),()=>trackedEffect(async()=>{throw new OperationError('ACK_LOST','not confirmed',true);}));
 assert.equal(unknown.state,'unknown');
 assert.throws(()=>engine.validateLeaseMaintenance(resource,observed(engine)),(e:any)=>e.code==='UNKNOWN_EXECUTION');
 assert.equal(engine.getOperation(unknown.id).state,'unknown');engine.close();
});
