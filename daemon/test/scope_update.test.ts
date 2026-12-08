import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {scopeWithPackages,writeScopePackages,readScopeFile} from '../src/scope_list.ts';
import {capabilityFixture} from './current_capability_fixture.ts';
import {Operations} from '../src/operations.ts';

test('current scope writer preserves full policy and uses the observed Device CAS inside a Host operation',async()=>{
 const original={version:2,mode:'allowlist',packages:['com.example.old'],policy:{keep:{enabled:false}},extension:{revision:19}};let doc:any=original;
 const f=capabilityFixture({'scope.get':()=>({document:doc,scopeRevision:'observed',stateRevision:7}),'scope.replace':p=>{assert.equal(p.scopeRevision,'observed');doc=p.document;return {state:'succeeded',result:{document:doc}};}});
 const root=mkdtempSync(join(tmpdir(),'adh-scope-write-')),engine=new Operations(join(root,'operations'));
 try{
  const snap=engine.snapshot('host');
  const result=await engine.execute({name:'scope.write',mode:'write',global:true},{},{role:'ai',id:'fixture',source:'test'},
   {hostEpoch:snap.hostEpoch,controlEpoch:snap.epoch,expectedRevision:snap.revision},async()=>f.run(async()=>{
    assert.equal((await readScopeFile()).error,null);
    assert.equal((await writeScopePackages(['com.example.new'])).ok,true);
   }));
  assert.equal(result.state,'succeeded');
  assert.deepEqual(doc,{...original,packages:['com.example.new']});
  assert.equal(f.calls.filter(c=>c.method==='scope.replace').length,1);
  assert.equal(scopeWithPackages(JSON.stringify(doc),[],{version:1}).version,2);
 }finally{engine.close();f.close();}
});

test('corrupt scope data refuses before dispatch instead of creating defaults',async()=>{const f=capabilityFixture({'scope.get':()=>({document:null})});try{await f.run(async()=>assert.equal((await writeScopePackages(['com.example.new'])).ok,false));assert.equal(f.calls.some(c=>c.method==='scope.replace'),false);}finally{f.close();}});
