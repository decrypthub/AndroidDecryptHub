import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),ts=require('typescript'),Vue=require('vue');
const deviceId='00000000-0000-4000-8000-000000000001',pkg='com.adh.connectionfixture';
function fixture(){
 let response;const calls=[],api={setApiScopeProvider(){},getDevices:async()=>{calls.push('list');return response;}};
 const source=fs.readFileSync(new URL('../src/store.ts',import.meta.url),'utf8'),module={exports:{}};
 const localStorage={getItem:()=>null,setItem(){},removeItem(){}};
 new Function('require','module','exports','localStorage',ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText)(name=>name==='vue'?{...Vue,watch(){}}:name==='./api'?api:{},module,module.exports,localStorage);
 return{...module.exports,calls,reply(value){response=value;}};
}
function reply(stdio=true,forward=true){return{devices:[{deviceId,lastKnown:{info:{info:{model:'Fixture'}}},connections:[{identityVerified:true,deviceId,connectionId:'stdio',serial:'one-phone',transport:'adb',usbMode:'stdio',online:stdio},{identityVerified:true,deviceId,connectionId:'forward',serial:'one-phone',transport:'adb',usbMode:'forward',online:forward}]}],transports:[{serial:'one-phone',model:'Fixture',state:'device',link:'usb'}]};}
test('real panel refresh keeps parallel authenticated stdio/forward identities and never silently rebinds a closed selected connection',async()=>{
 const f=fixture();f.store.selectedDeviceKey=deviceId+':stdio';f.store.chosenPkg=pkg;
 for(const state of [[true,true],[false,true],[false,false]]){
  f.reply(reply(...state));await f.refreshDevices();
  assert.equal(f.store.selectedDeviceKey,deviceId+':stdio');assert.equal(f.store.chosenPkg,pkg);
  assert.equal(f.store.devices.filter(d=>d.key===deviceId+':stdio').length,1);
  assert.equal(f.store.devices.find(d=>d.key===deviceId+':stdio').online,state[0]);
  assert.equal(f.store.devices.some(d=>d.serial==='one-phone'&&!d.deviceId),false,'known serial must not reappear as an unauthenticated bootstrap row');
  if(state[1])assert.equal(f.store.devices.some(d=>d.key===deviceId+':forward'),true);
 }
 for(const connectionId of ['stdio','forward'])f.store.sessions.set(connectionId,{sessionId:connectionId,package:pkg,process:pkg,online:true,pid:1,deviceBinding:{kind:'device-runtime',deviceId,connectionId,process:{starttimeTicks:'1'}}});
 assert.deepEqual(f.appSessions.value.map(s=>s.sessionId),['stdio'],'the board must not borrow a same-Agent session owned by the other CONTROL connection');
 assert.equal(f.liveSession.value,null,'a confirmed closed CONTROL cannot keep the old Agent snapshot live');
 assert.equal(f.appSessions.value[0].online,false,'retain the exact historical selection without claiming it can still capture');
 assert.equal(f.store.sessions.get('stdio').online,true,'connection liveness is a view, not a rewrite of retained Agent evidence');
 f.reply(reply(true,false));await f.refreshDevices();
 assert.equal(f.liveSession.value.sessionId,'stdio','only confirmed liveness of the same selected connection restores the view');
 assert.deepEqual(f.calls,['list','list','list','list'],'polling only lists; it never invokes reconnect, start, apply or takeover');
});
