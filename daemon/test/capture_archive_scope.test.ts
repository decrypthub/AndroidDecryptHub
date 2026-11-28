import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createRequire} from 'node:module';
import {webcrypto} from 'node:crypto';
import {withDeviceScope} from '../src/agent_scope.ts';
import {captureHistory} from "../src/capture_store.ts";
import {systemRoutes} from '../src/http/routes_system.ts';
const ts=createRequire(import.meta.url)('typescript');
function panel(name:string,globals:Record<string,unknown>={}){
 const source=fs.readFileSync(new URL('../../panel/src/'+name+'.ts',import.meta.url),'utf8'),module={exports:{}};
 vm.runInNewContext(ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText,{module,exports:module.exports,console,TextEncoder,Headers,URLSearchParams,AbortSignal,performance,crypto:webcrypto,...globals});return module.exports as any;
}
const cache=panel('log_cache'),pkg='com.adh.archivefixture',deviceA='00000000-0000-4000-8000-000000000001',deviceB='00000000-0000-4000-8000-000000000002';
function binding(deviceId:string){return{kind:'device-runtime',deviceId,connectionId:'captured-old-connection',serial:'aa165071',package:pkg,target:{deviceId,bootId:'00000000-0000-4000-8000-000000000003',agentInstanceId:'a'.repeat(32)},process:{pid:1,uid:10001,starttimeTicks:'1',name:pkg}};}
async function reply(path:string,target:any){let out:any;await withDeviceScope(target,async()=>{const url=new URL('http://isolated.invalid'+path),route=systemRoutes({req:{method:'GET',headers:{}}as any,res:{}as any,url,send:(status,body)=>out={status,body}}).find(r=>r.path===url.pathname);assert.ok(route);await route.handler();});assert.equal(out.status,200);return out.body;}

test('real Host archive replies accept deviceId + current connection, never confuse the cache UUID with USB serial',async()=>{
 captureHistory.append([{id:980001,package:pkg,sessionId:'archive',category:'crypto',func:'fixture',aadHex:'deadbeef',aadl:4,ts:1,deviceBinding:binding(deviceA)},{id:980002,package:pkg,sessionId:'other',category:'crypto',func:'other',ts:1,deviceBinding:binding(deviceB)}]);
 const target={serial:'aa165071',deviceId:deviceA,connectionId:'current-control',package:pkg};
 try{
  const crypto=await reply('/api/captures?history=1&package='+pkg+'&category=crypto',target);
  assert.equal(crypto.scope.serial,'aa165071');assert.equal(crypto.scope.deviceId,deviceA);assert.equal(crypto.scope.connectionId,'current-control');assert.equal(crypto.scope.serial===deviceA,false,'old CapturePanel compared unrelated serial and storage UUID');assert.equal(cache.archiveReplyMatches(crypto,target),true);assert.deepEqual(crypto.captures.map((c:any)=>c.id),[980001]);assert.equal(crypto.captures[0].aadHex,undefined);assert.equal(crypto.captures[0].aadl,4);
  const net=await reply('/api/http/exchanges?history=1&package='+pkg,target);assert.equal(cache.archiveReplyMatches(net,target),true);
  const lan={deviceId:deviceA,connectionId:'paired-lan',package:pkg};assert.equal(cache.archiveReplyMatches(await reply('/api/captures?history=1&package='+pkg,lan),lan),true);
  for(const patch of [{deviceId:deviceB},{connectionId:'another-control'},{connectionId:undefined},{deviceId:undefined},{serial:'another-phone'},{package:'com.adh.other'}])assert.equal(cache.archiveReplyMatches({...crypto,scope:{...crypto.scope,...patch}},target),false,'foreign/missing proof: '+JSON.stringify(patch));
  const legacy={serial:'old-serial-only',package:pkg};const old=await reply('/api/captures?history=1&package='+pkg,legacy);assert.equal(cache.archiveReplyMatches(old,legacy),true);assert.equal(cache.archiveReplyMatches(crypto,{serial:'aa165071',package:pkg}),false,'a legacy serial must not adopt an unselected authenticated installation');
 }finally{captureHistory.clear(deviceA,pkg,'crypto');captureHistory.clear(deviceB,pkg,'crypto');captureHistory.close();}
});

test('frozen detail/export targets use installation identity, not the cache UUID as a fabricated serial',async()=>{
 const requests:any[]=[],api=panel('api',{fetch:async(path:any,init:any)=>{requests.push({path,headers:new Headers(init.headers)});return{ok:true,json:async()=>({id:7})};}});
 api.setApiScopeProvider(()=>({deviceId:deviceB,connectionId:'other-control',serial:'other-phone',package:'com.adh.other'}));
 await api.getCaptureDetail(7,pkg,{deviceId:deviceA,connectionId:'frozen-control'});
 assert.equal(requests[0].headers.get('x-adh-device-id'),deviceA);assert.equal(requests[0].headers.get('x-adh-connection-id'),'frozen-control');assert.equal(requests[0].headers.get('x-adh-device-serial'),null,'do not inherit the newly selected other phone serial');
 const exporter=panel('capture_export'),record={id:7,package:pkg,source:'native',deviceBinding:binding(deviceA),hex:'41',inl:1,aadHex:'abcd',aadl:2};
 const value=await exporter.createCaptureExport({serial:'',deviceId:deviceA,connectionId:'frozen-control',package:pkg,kind:'crypto',ids:[7]},async()=>record,()=>{});
 assert.equal(value.records[0].aadHex,'abcd');assert.equal(value.records[0].byteEvidence.aadHex.capturedBytes,2);assert.equal(exporter.metadataExport({serial:'',deviceId:deviceA,package:pkg,kind:'crypto'},[record]).records[0].aadHex,undefined);assert.equal(value.deviceId,deviceA);assert.equal(value.records[0].deviceBinding.connectionId,'captured-old-connection','historical source proof stays immutable across a reconnect');
 await assert.rejects(()=>exporter.createCaptureExport({serial:'aa165071',deviceId:deviceA,connectionId:'frozen-control',package:pkg,kind:'crypto',ids:[7]},async()=>({...record,deviceBinding:binding(deviceB)}),()=>{}),/设备或应用不一致/);
});
