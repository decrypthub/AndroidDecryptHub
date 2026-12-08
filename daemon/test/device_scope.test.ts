import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import net from 'node:net';
import {pathToFileURL,fileURLToPath} from 'node:url';
const root=process.env.ADH_DEVICE_SCOPE_ROOT?pathToFileURL(process.env.ADH_DEVICE_SCOPE_ROOT.replace(/\/$/,'')+'/'):new URL('../../',import.meta.url);
const load=(name:string)=>import(new URL(`daemon/src/${name}.ts`,root).href);
let scope:any;try{scope=await load('agent_scope');}catch(e){if((e as any).code!=='ERR_MODULE_NOT_FOUND')throw e;}
const withScope=(s:any,fn:()=>any)=>scope?scope.withDeviceScope(s,fn):fn();
const state=({sessions:(await load("session_store") ).sessions,captures:(await load("capture_store") ).captures,captureTimers:(await load("capture_store") ).captureTimers,pushCapture:(await load("capture_store") ).pushCapture,filterLiveCaptures:(await load("capture_store") ).filterLiveCaptures,knownApps:(await load("capture_store") ).knownApps,recentJavaIn:(await load("capture_store") ).recentJavaIn}),service=({pickSid:(await load("runtime_commands") ).pickSid,sessionForPackage:(await load("runtime_commands") ).sessionForPackage,sendCmd:(await load("runtime_commands") ).sendCmd,onlineSessionsForPackage:(await load("unpack_service") ).onlineSessionsForPackage,protectCaptureArmAfterUnpack:(await load("capture_service") ).protectCaptureArmAfterUnpack,isCaptureArmProtected:(await load("capture_service") ).isCaptureArmProtected,clearCaptureArmProtect:(await load("capture_service") ).clearCaptureArmProtect,projectCaptureRecords:(await load("capture_service") ).projectCaptureRecords}),persist=await load('capture_persist');
const pkg='com.adh.scopefixture';
function binding(serial:string){return {kind:'usb-route',package:pkg,serial,transportId:serial==='phoneA'?'1':'2',leaseId:serial,bootId:'12345678-1234-1234-1234-123456789abc',deviceAgentPort:20761,hostAgentPort:30000,verifiedAt:1,assurance:'explicit-usb-route',process:{pid:123,uid:10123,starttimeTicks:'555',name:pkg}};}
function session(serial:string,id=serial){return {sessionId:id,package:pkg,process:pkg,pid:123,uid:10123,starttimeTicks:'555',online:true,connectedAt:serial==='phoneA'?1:2,deviceBinding:binding(serial)};}
function cap(id:number,serial?:string){return {id,sessionId:serial??'gone',package:pkg,source:'native',func:'SSL_write',algo:'tls',op:'write',category:'net',inl:1,tid:1,tsNs:id,ts:id,hex:'41',preview:'A',...(serial?{deviceBinding:binding(serial)}:{})};}
function clean(){state.sessions.clear();state.captures.length=0;}
test.after(()=>{clean();for(const t of state.captureTimers.values())clearInterval(t);state.captureTimers.clear();});

test('default same-package session refuses ambiguous two-phone routing',()=>{clean();state.sessions.set('a',session('phoneA','a'));state.sessions.set('b',session('phoneB','b'));assert.throws(()=>service.pickSid(),/设备|device/i);});
test('concurrent async request scopes retain separate serials across awaits',async()=>{clean();state.sessions.set('a',session('phoneA','a'));state.sessions.set('b',session('phoneB','b'));const out=await Promise.all(['phoneA','phoneB'].map(serial=>withScope({serial,package:pkg},async()=>{await new Promise(r=>setTimeout(r,serial==='phoneA'?15:1));return service.sessionForPackage(pkg);})));assert.deepEqual(out,['a','b']);});
test('explicit other-phone session is rejected before a Runtime command',async()=>{clean();state.sessions.set('b',session('phoneB','b'));await assert.rejects(withScope({serial:'phoneA',package:pkg},()=>service.sendCmd('b','ping',{},15)),(e:any)=>e.code==='DEVICE_SESSION_UNVERIFIED');});
test('package fanout cannot quietly combine same-package two-device generations',()=>{clean();state.sessions.set('a',session('phoneA','a'));state.sessions.set('b',session('phoneB','b'));assert.throws(()=>service.onlineSessionsForPackage(pkg),/设备|device/i);});
test('scoped package fanout includes only the selected phone',()=>{clean();state.sessions.set('a',session('phoneA','a'));state.sessions.set('b',session('phoneB','b'));assert.deepEqual(withScope({serial:'phoneA'},()=>service.onlineSessionsForPackage(pkg).map((s:any)=>s.sessionId)),['a']);});
test('same PID with changed starttime cannot pass immutable session proof',()=>{const s=session('phoneA');s.starttimeTicks='556';assert.ok(scope,'identity guard required');assert.throws(()=>scope.assertSessionScope(s),/身份|进程/);});
test('nested target contradictions are rejected instead of retargeting an in-flight action',()=>{assert.throws(()=>withScope({serial:'phoneA'},()=>withScope({serial:'phoneB'},()=>1)),/一致|scope/i);});
test('unpack protection on phoneA does not suppress phoneB',()=>{withScope({serial:'phoneA'},()=>service.protectCaptureArmAfterUnpack(pkg));try{assert.equal(withScope({serial:'phoneB'},()=>service.isCaptureArmProtected(pkg)),false);assert.equal(withScope({serial:'phoneA'},()=>service.isCaptureArmProtected(pkg)),true);}finally{withScope({serial:'phoneA'},()=>service.clearCaptureArmProtect(pkg));}});
test('new live capture stamps the session proof, without stamping unrelated history',()=>{clean();state.sessions.set('phoneA',session('phoneA'));const entry=cap(9901);entry.sessionId='phoneA';delete (entry as any).deviceBinding;state.pushCapture(entry);assert.equal(state.captures.at(-1).deviceBinding?.serial,'phoneA');assert.equal(withScope({serial:'phoneA'},()=>state.filterLiveCaptures([cap(9900)],{})).length,0);});
test('same-package memory retention budgets each phone independently',()=>{const list=[cap(1,'phoneA'),cap(2,'phoneA'),cap(3,'phoneB'),cap(4,'phoneB')];persist.evictPackageFromMemory(list,pkg,2);assert.deepEqual(list.map(c=>c.id),[1,2,3,4]);});
test('known-app summary is not borrowed from another phone or unknown history',()=>{clean();state.captures.push(cap(1,'phoneB'));assert.deepEqual(withScope({serial:'phoneA'},()=>state.knownApps()),[]);});
test('identical bytes on another phone are not discarded as a Java/native echo',()=>{clean();state.sessions.set('a',session('phoneA','a'));state.sessions.set('b',session('phoneB','b'));state.recentJavaIn.clear();service.projectCaptureRecords('a',{jcaptures:[{in:'41',out:'42',inl:1,outl:1,op:'digest',algo:'SHA-256',tid:1}],captures:[]});service.projectCaptureRecords('b',{jcaptures:[],captures:[{hex:'41',inl:1,func:'EVP_DigestUpdate',tid:1,tsNs:1}]});assert.equal(state.captures.filter((c:any)=>c.sessionId==='b').length,1);state.recentJavaIn.clear();});
test('scope headers validate serial and reject multi-value headers',()=>{assert.ok(scope);assert.throws(()=>scope.withDeviceScope({serial:'a\n'},()=>1));assert.throws(()=>scope.httpDeviceScope({'x-adh-device-serial':['a','b']}));});

for(const scenario of ['paging','detail','export','clear','load-retain','disk-retain'] as const)test(`persisted ${scenario} preserves device provenance and unknown history`,()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'adh-scope-test-'));
 try{
  for(const c of [cap(1,'phoneA'),cap(2,'phoneA'),cap(3,'phoneB'),cap(4,'phoneB'),cap(5)])persist.appendCaptureLine(dir,c);
  withScope({serial:'phoneA',package:pkg},()=>{
   if(scenario==='paging')assert.deepEqual(persist.queryPersistedCapturesPage(dir,{package:pkg,limit:10}).items.map((c:any)=>c.id),[1,2]);
   if(scenario==='detail')assert.equal(persist.findPersistedCaptureById(dir,3,pkg),null);
   if(scenario==='export')assert.deepEqual(persist.readPackageCapturesJsonl(dir,pkg).split('\n').filter(Boolean).map((l:string)=>JSON.parse(l).id),[1,2]);
   if(scenario==='clear')assert.deepEqual(persist.clearPackagePersistedCaptures(dir,pkg),[]);
  });
  if(scenario==='clear')assert.deepEqual(persist.queryPersistedCapturesPage(dir,{package:pkg,limit:10}).items.map((c:any)=>c.id),[3,4,5]);
  if(scenario==='load-retain')assert.deepEqual(persist.loadCapturesFromDisk(dir,1).map((c:any)=>c.id),[2,4,5]);
  if(scenario==='disk-retain'){persist.trimPackageCapturesFile(dir,pkg,1);assert.deepEqual(persist.loadCapturesFromDisk(dir,0).map((c:any)=>c.id),[2,4,5]);}
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('real ADB wire sends identity queries to host transport namespace, not device adbd',async()=>{
 const requests:string[]=[];const server=net.createServer(sock=>sock.on('data',chunk=>{const name=chunk.subarray(4).toString();requests.push(name);const text='phoneA';if(name.startsWith('host-transport-id:1:')){sock.end(Buffer.concat([Buffer.from('OKAY'),Buffer.from(text.length.toString(16).padStart(4,'0')),Buffer.from(text)]));}else sock.end('FAIL0005wrong');}));
 await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const port=(server.address() as net.AddressInfo).port,prior=process.env.ADH_ADB_SERVER_PORT;process.env.ADH_ADB_SERVER_PORT=String(port);
 try{const wire=await import(new URL(`daemon/src/adb_wire.ts?scope-identity=${port}`,root).href);for(const query of ['get-serialno','get-state','get-devpath'])assert.equal((await wire.adbExec(['-t','1',query],{timeout:300})).stdout,'phoneA');assert.deepEqual(requests,['host-transport-id:1:get-serialno','host-transport-id:1:get-state','host-transport-id:1:get-devpath']);}
 finally{if(prior===undefined)delete process.env.ADH_ADB_SERVER_PORT;else process.env.ADH_ADB_SERVER_PORT=prior;await new Promise<void>(r=>server.close(()=>r()));}
});
test('real ADB wire preserves --no-rebind in reverse service',async()=>{
 const requests:string[]=[];const server=net.createServer(sock=>sock.on('data',chunk=>{const name=chunk.subarray(4).toString();requests.push(name);if(name==='host:transport-id:1')sock.write('OKAY');else sock.end('OKAY');}));
 await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const port=(server.address() as net.AddressInfo).port,prior=process.env.ADH_ADB_SERVER_PORT;process.env.ADH_ADB_SERVER_PORT=String(port);
 try{const wire=await import(new URL(`daemon/src/adb_wire.ts?scope-norebind=${port}`,root).href);await wire.adbExec(['-t','1','reverse','--no-rebind','tcp:20761','tcp:30000'],{timeout:300});assert.deepEqual(requests,['host:transport-id:1','reverse:forward:norebind:tcp:20761;tcp:30000']);}
 finally{if(prior===undefined)delete process.env.ADH_ADB_SERVER_PORT;else process.env.ADH_ADB_SERVER_PORT=prior;await new Promise<void>(r=>server.close(()=>r()));}
});
test('unpack connection enumeration includes only the explicitly pinned Runtime link',()=>{
 clean();const deviceId='00000000-0000-4000-8000-000000000001';
 for(const connectionId of ['link-a','link-b']){
  const row:any=session('phoneA',connectionId);
  row.deviceBinding={...row.deviceBinding,kind:'device-runtime',deviceId,connectionId};
  state.sessions.set(connectionId,row);
 }
 withScope({serial:'phoneA',deviceId,connectionId:'link-a',package:pkg},()=>{
  assert.deepEqual(service.onlineSessionsForPackage(pkg).map((s:any)=>s.sessionId),['link-a']);
 });
 clean();
});
test('an unpinned runtime link is never substituted for a missing pinned unpack connection',()=>{
 clean();const deviceId='00000000-0000-4000-8000-000000000001',row:any=session('phoneA','link-b');
 row.deviceBinding={...row.deviceBinding,kind:'device-runtime',deviceId,connectionId:'link-b'};
 state.sessions.set('link-b',row);
 withScope({serial:'phoneA',deviceId,connectionId:'missing',package:pkg},()=>assert.deepEqual(service.onlineSessionsForPackage(pkg),[]));
 clean();
});
