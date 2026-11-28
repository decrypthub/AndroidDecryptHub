import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import{pathToFileURL}from'node:url';
import{Vue,panel,setupComponent,viewModel}from'./support/setup-harness.mjs';
const{virtualWindow,clampScrollTop}=await import(pathToFileURL(path.join(panel,'src/log_timeline.ts')));
const deviceId='00000000-0000-4000-8000-000000000001',pkg='com.adh.loadingfixture';
const row=id=>({id,displayId:id,category:'crypto',source:'java',func:'MessageDigest.digest',algo:'SHA-256',op:'digest',inl:1,preview:'fixture',ts:1,package:pkg,deviceBinding:{kind:'device-runtime',deviceId,connectionId:'current-control'}});
const reply=(rows=[])=>({historyVersion:1,generation:'g1',scope:{serial:'FIXTURE',deviceId,connectionId:'current-control',package:pkg},captures:rows,hasMore:false,matched:rows.length});
const settle=async()=>{await Vue.nextTick();await new Promise(r=>setImmediate(r));};
function capture(bindings={},kind='crypto'){
 const store=Vue.reactive({chosenPkg:pkg,selectedDeviceKey:'fixture',devices:[{key:'fixture',deviceId,connectionId:'current-control',serial:'FIXTURE'}],capItems:[],wsState:'live'});
 let activate,deactivate;
 const v=setupComponent('CapturePanel.vue',{kind},{...viewModel(),store,belongsToApp:c=>c.package===pkg&&c.deviceBinding?.deviceId===deviceId,capDisplayCap:Vue.ref(300),DISPLAY_CAPS:[300],panelDisplay:{time:'time',density:'normal'},savePanelDisplay(){},toast(){},getCaptures:async()=>reply(),getExchanges:async()=>({...reply(),exchanges:[]}),getCaptureDetail:async()=>row(1),onActivated:fn=>activate=fn,onDeactivated:fn=>deactivate=fn,SearchOutline:{},FilterOutline:{},ArrowDownOutline:{},CapDetail:{},ExchangeDetail:{},...bindings});
 return{...v,store,activate:()=>activate(),deactivate:()=>deactivate()};
}
test('549 retained rows never produce an empty or inverted virtual window after a stale deep offset',()=>{
 const w=virtualWindow(549,800000,700,88);assert.ok(w.start<w.end);assert.ok(w.end<=549);assert.ok(w.end-w.start<40);assert.equal(w.top+(w.end-w.start)*88+w.bottom,549*88);
});
test('virtual bounds remain finite for empty/short lists, resized viewports and invalid old measurements',()=>{
 for(const count of[0,1,4,549,100000])for(const top of[-1,0,800000,NaN,Infinity])for(const height of[0,700,5000])for(const size of[64,88]){
  const w=virtualWindow(count,top,height,size);for(const n of Object.values(w))assert.ok(Number.isFinite(n)&&n>=0);assert.ok(w.start<=w.end&&w.end<=count);if(count)assert.ok(w.end>w.start);else assert.deepEqual(w,{start:0,end:0,top:0,bottom:0});
 }
});
test('actual SFC paints retained rows even when its remembered position exceeds the new dataset',async()=>{
 const v=capture();try{v.mergeRecords(Array.from({length:549},(_,i)=>row(i+1)));v.scrollTop.value=800000;assert.equal(v.allRows.value.length,549);assert.ok(v.renderedRows.value.length>0);assert.match(await v.html(),/class="row /);}finally{v.dispose();}
});
test('KeepAlive activation restores the DOM viewport while paused, without fetching or changing refresh preference',async()=>{
 let reads=0;const el={scrollTop:0,scrollHeight:549*88,clientHeight:700},v=capture({document:{getElementById:()=>el},getCaptures:async()=>{reads++;return reply();}});
 try{v.mergeRecords(Array.from({length:549},(_,i)=>row(i+1)));v.filter.paused=true;v.followBottom.value=false;v.scrollTop.value=800000;v.deactivate();v.activate();await settle();assert.equal(reads,0);assert.equal(el.scrollTop,clampScrollTop(549,800000,700,88));assert.equal(v.scrollTop.value,el.scrollTop);assert.ok(v.renderedRows.value.length>0);assert.equal(v.filter.paused,true);}finally{v.dispose();}
});
test('pending first read is visibly loading, never labelled as a completed empty result',async()=>{
 let finish;const v=capture({getCaptures:()=>new Promise(r=>finish=r)});try{const pending=v.loadServerPage(null,true);assert.equal(v.listLoading.value,true);assert.equal(v.pageLoading.value,true);assert.match(v.listFootLeft.value,/正在读取/);assert.doesNotMatch(v.emptyText.value,/还没有记录/);finish(reply([row(1)]));await pending;assert.equal(v.pageLoading.value,false);assert.equal(v.allRows.value.length,1);assert.match(v.listFootLeft.value,/已加载 1 条/);}finally{v.dispose();}
});
test('background refresh keeps the old rows readable and labels them as updating',async()=>{
 let finish;const v=capture({getCaptures:()=>new Promise(r=>finish=r)});try{v.mergeRecords([row(1)]);const pending=v.loadServerPage(null,true);assert.equal(v.listLoading.value,false);assert.equal(v.pageLoading.value,true);assert.equal(v.renderedRows.value.length,1);assert.match(v.listFootLeft.value,/更新中.*1 条/);finish(reply([row(2)]));await pending;assert.equal(v.allRows.value.length,2);}finally{v.dispose();}
});
test('read timeout is an actionable failure and an explicit retry can recover',async()=>{
 let reads=0;const v=capture({getCaptures:async()=>{if(++reads===1)throw new DOMException('deadline','TimeoutError');return reply([row(1)]);},cachedGeneration:async()=>''});try{await v.loadServerPage(null,true);assert.equal(v.pageLoading.value,false);assert.match(v.loadError.value,/超时.*重试/);assert.equal(v.allRows.value.length,0);await v.loadServerPage(null,true);assert.equal(reads,2);assert.equal(v.loadError.value,'');assert.equal(v.allRows.value.length,1);}finally{v.dispose();}
});
test('switching away fences pending read completion; returning does not inherit a forever-busy flag',async()=>{
 let finish;const v=capture({getCaptures:()=>new Promise(r=>finish=r)});try{const pending=v.loadServerPage(null,true);v.deactivate();assert.equal(v.pageLoading.value,false);finish(reply([row(1)]));await pending;assert.equal(v.allRows.value.length,0);assert.equal(v.pageLoading.value,false);}finally{v.dispose();}
});
test('network list uses the same bounded visible window',()=>{
 const v=capture({},'net');try{v.mergeRecords(Array.from({length:549},(_,i)=>({id:'e'+i,order:i,displayId:i+1,label:'GET /fixture',ts:1,request:{startLine:'GET /fixture'}})),true);v.scrollTop.value=800000;assert.ok(v.renderedExchanges.value.length>0);assert.ok(v.windowed.value.start<v.windowed.value.end);}finally{v.dispose();}
});
test('shared loader shows six skeleton rows, slow-read feedback and an inline variant without covering existing content',async()=>{
 const props=Vue.reactive({loading:true,label:'正在读取测试记录…',hasContent:false,rowHeight:88});let later;const v=setupComponent('PanelLoadState.vue',props,{setTimeout:fn=>{later=fn;return 1;},clearTimeout(){},onBeforeUnmount(){}});
 try{let html=await v.html();assert.match(html,/role="status"/);assert.equal((html.match(/class="load-skeleton-row"/g)||[]).length,6);assert.match(html,/正在读取测试记录/);later();html=await v.html();assert.match(html,/读取较慢/);props.hasContent=true;assert.doesNotMatch(await v.html(),/class="load-skeleton"/);props.loading=false;await settle();assert.doesNotMatch(await v.html(),/role="status"/);}finally{v.dispose();}
});
function dump(bindings={}){const store=Vue.reactive({chosenPkg:pkg,selectedDeviceKey:'fixture',devices:[{key:'fixture',deviceId,connectionId:'current-control',serial:'FIXTURE'}]}),liveSession=Vue.ref({sessionId:'s1'});return{...setupComponent('DumpPanel.vue',{}, {store,liveSession,fmtSize:String,fmtTime:String,unpackFeedback:()=>({}),unpackInventory:async()=>({loaded:[],packaged:[]}),unpackHistory:async()=>({runs:[]}),getDumpEvents:async()=>({events:[]}),moduleWatch:async()=>({}),...bindings}),store,liveSession};}
test('SO inventory has a read busy state and deduplicates refreshes for the same process',async()=>{
 let finish,reads=0;const v=dump({unpackInventory:()=>{reads++;return new Promise(r=>finish=r);}});try{const pending=v.refreshInventory();assert.equal(v.invLoading.value,true);await v.refreshInventory();assert.equal(reads,1);finish({loaded:[{name:'fixture.so',base:'0x1000'}],packaged:[]});await pending;assert.equal(v.invLoading.value,false);assert.equal(v.loaded.value.length,1);}finally{v.dispose();}
});
test('SO process switch rejects the stale inventory instead of painting it under the new process',async()=>{
 const done=[];const v=dump({unpackInventory:()=>new Promise(r=>done.push(r))});try{const old=v.refreshInventory();v.liveSession.value={sessionId:'s2'};await settle();assert.equal(done.length,2);done[0]({loaded:[{name:'old.so'}]});await old;assert.equal(v.loaded.value.length,0);assert.equal(v.invLoading.value,true);done[1]({loaded:[{name:'new.so'}]});await settle();assert.equal(v.loaded.value[0].name,'new.so');assert.equal(v.invLoading.value,false);}finally{v.dispose();}
});
test('export history failures are visible without discarding the previous same-target rows',async()=>{
 const v=dump({getDumpEvents:async()=>{throw new Error('offline fixture');}});try{v.records.value=[{name:'keep.dex'}];await v.refreshRecords();assert.equal(v.recordsLoading.value,false);assert.match(v.recordsError.value,/offline fixture/);assert.equal(v.records.value.length,1);}finally{v.dispose();}
});
test('losing the maps session settles the loader and rejects the old process reply',async()=>{
 let finish;const props=Vue.reactive({session:'s1'}),v=setupComponent('MemoryMaps.vue',props,{mapBaseline:{current:null},fmtSize:String,memoryMaps:()=>new Promise(r=>finish=r)});
 try{const pending=v.load();assert.equal(v.loading.value,true);props.session='';await settle();assert.equal(v.loading.value,false);assert.match(v.error.value,/没有在线会话/);finish({regions:[{start:'0x1000',path:'old.so',size:4096}],ok:true});await pending;assert.equal(v.regions.value.length,0);assert.equal(v.loading.value,false);}finally{v.dispose();}
});
test('all primary list surfaces wire the shared load state and offer explicit retry rather than empty-on-error',()=>{
 for(const file of['CapturePanel.vue','FilesPanel.vue','DumpPanel.vue','MemoryMaps.vue'])assert.match(fs.readFileSync(path.join(panel,'src/components',file),'utf8'),/<PanelLoadState/);
 for(const file of['CapturePanel.vue','DumpPanel.vue','MemoryMaps.vue'])assert.match(fs.readFileSync(path.join(panel,'src/components',file),'utf8'),/重试读取/);
 const css=fs.readFileSync(path.join(panel,'src/components/PanelLoadState.vue'),'utf8');assert.match(css,/prefers-reduced-motion:reduce/);assert.doesNotMatch(css,/position:fixed/);
});
