import test from 'node:test';
import assert from 'node:assert/strict';
import {Vue,viewModel,setupComponent} from './support/setup-harness.mjs';
const deviceId='00000000-0000-4000-8000-000000000001',pkg='com.adh.archivefixture';
function setup(patch={}){
 const store=Vue.reactive({chosenPkg:pkg,selectedDeviceKey:'runtime',devices:[{key:'runtime',deviceId,connectionId:'current-control',serial:'aa165071'}],capItems:[],capTotal:{crypto:0,net:0,system:0},capHasOlder:{crypto:false,net:false,system:false},wsState:'live'});
 const cap={id:1,displayId:1,category:'crypto',ts:1,package:pkg,source:'java',func:'MessageDigest.digest',algo:'SHA-256',op:'digest',inl:1,hex:'41',deviceBinding:{kind:'device-runtime',deviceId,connectionId:'previous-captured-connection',serial:'aa165071'}};
 const body={historyVersion:1,generation:'g1',scope:{serial:'aa165071',deviceId,connectionId:'current-control',package:pkg,...patch},captures:[cap],hasMore:false,matched:1};
 const component=setupComponent('CapturePanel.vue',{kind:'crypto'},{...viewModel(),store,belongsToApp:c=>c.package===pkg&&c.deviceBinding?.deviceId===deviceId,capDisplayCap:Vue.ref(300),DISPLAY_CAPS:[300],panelDisplay:{time:'time'},savePanelDisplay(){},toast(){},getCaptures:async()=>body,getExchanges:async()=>({}),getCaptureDetail:async()=>cap,SearchOutline:{},CapDetail:{},ExchangeDetail:{}});
 return{...component,store};
}
test('actual CapturePanel accepts the real Host UUID scope while serial remains the physical USB serial',async()=>{
 const v=setup();try{assert.equal(v.scope().serial,deviceId);assert.equal(v.archiveTarget().serial,'aa165071');await v.loadServerPage(null,true);assert.equal(v.loadError.value,'');assert.equal(v.generation.value,'g1');assert.equal(v.loaded.value.length,1);}finally{v.dispose();}
});
test('actual CapturePanel rejects same-serial foreign installations and stale connection replies',async()=>{
 for(const patch of [{deviceId:'00000000-0000-4000-8000-000000000009'},{connectionId:'foreign-control'},{deviceId:undefined}]){
  const v=setup(patch);try{await v.loadServerPage(null,true);assert.match(v.loadError.value,/设备、连接或应用不一致/);assert.equal(v.loaded.value.length,0);assert.equal(v.generation.value,'');}finally{v.dispose();}
 }
});
