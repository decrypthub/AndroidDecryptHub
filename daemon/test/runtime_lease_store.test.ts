import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,readdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {RuntimeLeaseStore,type LeaseIdentity} from '../src/runtime_lease_store.ts';
const identity:LeaseIdentity={session:'r_fixture',connectionId:'control',daemonInstanceId:'daemon',epoch:'1',hostEpoch:1,controlEpoch:0,role:'ai',target:{deviceId:'device',bootId:'boot',agentInstanceId:'a'.repeat(32),package:'com.fixture.test',process:'com.fixture.test',pid:1,uid:10001,starttimeTicks:'12'}};
test('renew-only metadata has one durable slot, no business rows or secrets, and unknown evidence cannot be overwritten',()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-lease-slot-')),store=new RuntimeLeaseStore(dir);
  try{
    for(let version=0;version<100;version++){
      const pending=store.reserve({...identity,...{handle:'not-to-be-stored',token:'nor-this'}},String(version),60000);
      assert.equal(store.read(identity)?.state,'reserved');
      store.settle(pending,'acknowledged',{response:{renewalVersion:String(version+1),expiresInMs:60000}});
    }
    assert.equal(readdirSync(dir).length,1);const raw=readFileSync(store.path(identity),'utf8');assert.doesNotMatch(raw,/handle|token|not-to-be-stored/);
    const pending=store.reserve(identity,'100',60000);store.settle(pending,'unknown',{error:{code:'DEVICE_RPC_TIMEOUT',uncertain:true}});
    const unknown=readFileSync(store.path(identity),'utf8');
    assert.throws(()=>store.reserve(identity,'100',60000),(e:any)=>e.code==='UNKNOWN_EXECUTION');assert.equal(readFileSync(store.path(identity),'utf8'),unknown);
    const restarted=new RuntimeLeaseStore(dir);assert.equal(restarted.read(identity)?.state,'unknown');assert.throws(()=>restarted.reserve(identity,'100',60000),(e:any)=>e.code==='UNKNOWN_EXECUTION');
    const next={...identity,epoch:'2',controlEpoch:1};assert.equal(restarted.reserve(next,'0',60000).state,'reserved');assert.equal(readFileSync(store.path(identity),'utf8'),unknown);
  }finally{rmSync(dir,{recursive:true,force:true});}
});
test('a crash-reserved or corrupt lease slot fails closed and a failed reserve cannot authorize I/O',()=>{
  const dir=mkdtempSync(join(tmpdir(),'adh-lease-crash-')),store=new RuntimeLeaseStore(dir);
  try{
    store.reserve(identity,'0',60000);assert.throws(()=>new RuntimeLeaseStore(dir).reserve(identity,'0',60000),(e:any)=>e.code==='UNKNOWN_EXECUTION');
    writeFileSync(store.path(identity),'{corrupt');assert.throws(()=>store.reserve(identity,'0',60000));assert.equal(readFileSync(store.path(identity),'utf8'),'{corrupt');
    const file=join(dir,'not-a-directory');writeFileSync(file,'baseline');assert.throws(()=>new RuntimeLeaseStore(file).reserve(identity,'0',60000));assert.equal(readFileSync(file,'utf8'),'baseline');
  }finally{rmSync(dir,{recursive:true,force:true});}
});
