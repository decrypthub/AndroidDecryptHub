import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {Vue,setupComponent,panel} from './support/setup-harness.mjs';

const require=createRequire(import.meta.url),ts=require('typescript');
const boards=await import(pathToFileURL(path.join(panel,'../shared/capture_boards.ts')));
const deviceId='00000000-0000-4000-8000-000000000001',pkg='com.adh.recoveryfixture';
const key=id=>deviceId+':'+id;
function storeFixture(){
  let response;const calls=[],api={setApiScopeProvider(){},async getDevices(){calls.push('list');if(response instanceof Error)throw response;return response;}};
  const module={exports:{}},source=fs.readFileSync(path.join(panel,'src/store.ts'),'utf8');
  new Function('require','module','exports','localStorage',ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText)(name=>name==='vue'?{...Vue,watch(){}}:name==='./api'?api:{},module,module.exports,{getItem:()=>null,setItem(){},removeItem(){}});
  const f={...module.exports,calls,reply(value){response=value;}};
  f.store.selectedDeviceKey=key('old-connection');f.store.chosenPkg=pkg;
  return f;
}
function deviceReply(oldOnline=true){return{devices:[{deviceId,lastKnown:{info:{model:'Test phone'}},connections:['old-connection','new-connection'].map((connectionId,i)=>({identityVerified:true,deviceId,connectionId,serial:'test-phone',transport:'adb',usbMode:'forward',online:i===0?oldOnline:true}))}],transports:[{serial:'test-phone',model:'Test phone',state:'device',link:'usb'}]};}
function session(id){return{sessionId:id,package:pkg,process:pkg,pid:1,online:true,deviceBinding:{kind:'device-runtime',deviceId,connectionId:id,process:{starttimeTicks:'1'}}};}
const settle=async()=>{await Vue.nextTick();await new Promise(r=>setImmediate(r));};

test('closed authenticated selection cannot keep a live Runtime or silently borrow its replacement',async()=>{
  const f=storeFixture();f.reply(deviceReply());await f.refreshDevices();
  for(const id of ['old-connection','new-connection'])f.store.sessions.set(id,session(id));
  f.store.capItems=[{id:7,package:pkg}];assert.equal(f.liveSession.value.sessionId,'old-connection');
  f.reply(deviceReply(false));await f.refreshDevices();
  assert.equal(f.liveSession.value,null,'explicitly closed CONTROL is no longer live, even with a stale Agent snapshot');
  assert.equal(f.appSessions.value[0].online,false);
  assert.equal(f.store.sessions.get('old-connection').online,true,'do not rewrite retained source snapshots');
  assert.equal(f.store.selectedDeviceKey,key('old-connection'));assert.equal(f.store.chosenPkg,pkg);
  assert.equal(f.store.capItems[0].id,7);assert.deepEqual(f.calls,['list','list']);
});

test('same-phone connection rows have distinct readable identities without hiding either live connection',async()=>{
  const f=storeFixture();f.reply(deviceReply());await f.refreshDevices();
  const labels=f.store.devices.map(f.deviceLabel);assert.equal(new Set(labels).size,2);
  assert.match(labels[0],/连接/);assert.match(labels[1],/连接/);
  f.reply(deviceReply(false));await f.refreshDevices();
  assert.match(f.deviceLabel(f.store.devices.find(d=>d.key===key('old-connection'))),/已断开连接/);
});

test('a failed device-list read preserves the last confirmed connection rather than claiming it died',async()=>{
  const f=storeFixture();f.reply(deviceReply());await f.refreshDevices();
  f.store.sessions.set('old-connection',session('old-connection'));f.reply(Error('temporary list failure'));await f.refreshDevices();
  assert.equal(f.store.devicesFailed,true);assert.equal(f.liveSession.value.sessionId,'old-connection');
  assert.equal(f.store.selectedDeviceKey,key('old-connection'));
});

function activeView(){return{observation:{freshness:'fresh',receivedAt:Date.now(),ageMs:0,authority:'owned',snapshot:{changing:false,switches:{native:{activeFamilies:0,uncertainFamilies:0},java:{activeFamilies:1,uncertainFamilies:0}}}},config:{features:Object.fromEntries(Object.values(boards.BOARD_FEATURES).flat().map(k=>[k,{enabled:k==='digest',methods:k==='digest'?['java.digest']:[]}]))},runtime:{methods:[{backend:'java',active:true,families:1}]}};}
test('board labels retained capture proof historical on confirmed connection close, with zero writes',async()=>{
  const store=Vue.reactive({chosenPkg:pkg,selectedDeviceKey:key('old-connection'),settingsOpen:false,wsState:'live',devices:[{key:key('old-connection'),deviceId,connectionId:'old-connection',serial:'test-phone',rpc:true,online:true}]}),sessions=Vue.ref([session('old-connection')]);let writes=0;
  const c=setupComponent('BoardCaptureControl.vue',{kind:'crypto'},{store,appSessions:sessions,selectedSerial:()=> 'test-phone',getCaptureControls:async()=>activeView(),setBoardCapture:async()=>{writes++;},...boards});
  try{await settle();assert.equal(c.state.value.checked,true);store.devices[0].online=false;store.devices[0].rpc=false;await settle();
    assert.equal(c.state.value.checked,true);assert.equal(c.state.value.historical,true);assert.match(c.state.value.label,/历史/);assert.equal(c.disabled.value,true);assert.match(c.hint.value,/连接已断开/);await c.toggle(true);assert.equal(writes,0);
  }finally{c.dispose();}
});

function fileModel(list,read=async()=>({text:'known bytes',b64:Buffer.from('known bytes').toString('base64')})){
  return setupComponent('FilesPanel.vue',{}, {store:Vue.reactive({chosenPkg:pkg,selectedDeviceKey:'phone'}),fsList:list,fsRead:read,perfMs:()=>1,fmtSize:n=>String(n)});
}
test('missing authoritative Runtime snapshot is unknown, never a false stopped state or enabled write switch',async()=>{
  const store=Vue.reactive({chosenPkg:pkg,selectedDeviceKey:key('new-connection'),settingsOpen:false,wsState:'live',devices:[{key:key('new-connection'),deviceId,connectionId:'new-connection',serial:'test-phone',rpc:true,online:true}]}),sessions=Vue.ref([session('new-connection')]);let writes=0;
  const c=setupComponent('BoardCaptureControl.vue',{kind:'crypto'},{store,appSessions:sessions,selectedSerial:()=> 'test-phone',getCaptureControls:async()=>({config:activeView().config,controller:{heldByThisHost:false}}),setBoardCapture:async()=>{writes++;},...boards});
  try{await settle();assert.equal(c.state.value.uncertain,true);assert.equal(c.disabled.value,true);assert.match(c.hint.value,/采集实况不可用/);await c.toggle(false);assert.equal(writes,0);}finally{c.dispose();}
});
for(const thrown of [false,true])test(`failed directory navigation restores the proven path and labels retained content (throw=${thrown})`,async()=>{
  const root=`/data/data/${pkg}/files`,missing=root+'/ADH_MISSING',calls=[];
  const c=fileModel(async(_pkg,p)=>{calls.push(p);if(p===missing){if(thrown)throw Error('fixed-FD file operation failed (2); no shell fallback');return{error:'fixed-FD file operation failed (2); no shell fallback'};}return{entries:[{name:'known.txt',type:'f'}]};});
  try{await c.load(root);await c.openEntry(c.entries.value[0]);c.pathInput.value=missing;await c.load(missing);
    assert.equal(c.state.value,'error');assert.equal(c.path.value,root);assert.equal(c.pathInput.value,root);
    assert.equal(c.preview.value.fullPath,root+'/known.txt');assert.equal(c.entries.value.length,1);
    assert.match(c.message.value,/目录不存在或已移除/);assert.ok(c.message.value.includes(missing));assert.match(c.message.value,/仍显示上次成功目录/);
    c.retryLoad();await settle();assert.equal(calls.at(-1),missing,'retry targets the failed request, not the restored address');
  }finally{c.dispose();}
});

test('a first directory failure has no invented successful directory or stale file preview',async()=>{
  const missing=`/data/data/${pkg}/missing`,c=fileModel(async()=>({error:'Permission denied'}));
  try{c.pathInput.value=missing;await c.load(missing);assert.equal(c.path.value,'');assert.equal(c.entries.value.length,0);assert.equal(c.preview.value,null);assert.equal(c.pathInput.value,missing);assert.doesNotMatch(c.message.value,/仍显示上次成功目录/);}finally{c.dispose();}
});

test('a late file read from the previous directory cannot repopulate a successfully changed directory',async()=>{
  let finish;const root=`/data/data/${pkg}/files`,c=fileModel(async()=>({entries:[{name:'known.txt',type:'f'}]}),()=>new Promise(resolve=>{finish=resolve;}));
  try{await c.load(root);const pending=c.openEntry(c.entries.value[0]);await c.load(root+'/new');finish({text:'old-directory bytes',b64:Buffer.from('old-directory bytes').toString('base64')});await pending;assert.equal(c.path.value,root+'/new');assert.equal(c.preview.value,null);}finally{c.dispose();}
});
