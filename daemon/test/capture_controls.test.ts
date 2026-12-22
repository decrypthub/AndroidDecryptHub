import test from'node:test';import assert from'node:assert/strict';import fs from'node:fs';import os from'node:os';import path from'node:path';import{pathToFileURL}from'node:url';
const root=process.env.ADH_HOOK_UI_ROOT?pathToFileURL(process.env.ADH_HOOK_UI_ROOT.replace(/\/$/,'')+'/'):new URL('../../',import.meta.url);let mod:any;try{mod=await import(new URL('daemon/src/capture_controls.ts',root).href);}catch(e){if((e as any).code!=='ERR_MODULE_NOT_FOUND')throw e;}
const pkg='com.adh.controls',scope={serial:'fixturePhone',package:pkg,session:'s_fixture'};
async function fixture(options:any={}){
 assert.ok(mod,'actual shared capture controller must exist');const dir=fs.mkdtempSync(path.join(os.tmpdir(),'adh-control-test-'));const calls:any[]=[];
 const n={supported:true,ok:true,catalog:'native/fixture',revision:'1',on:false,authorized:true,methods:[{id:'native.shared',symbol:'shared',families:3,requested:false,requires:['native.init'],ownedSlots:0,active:false,state:'not-armed'},{id:'native.init',symbol:'init',families:3,requested:false,requires:[],ownedSlots:0,active:false,state:'not-armed'}]};
 const j={supported:true,ok:true,catalog:'java/fixture',revision:'1',on:false,settling:false,discovered:true,truncated:false,methods:[{id:'java.digest([B)',class:'java.security.MessageDigest',method:'digest',params:'[B',families:1,requires:[],requested:false,active:false,patched:false,state:'not-installed'}]};
 let policy='d=0,h=0,s=0,a=0,t=0,e=0,y=0',held=false,online=true;const target:any={sessionId:scope.session,package:pkg,process:pkg,online:true,pid:1,uid:10001,starttimeTicks:'1',deviceBinding:{serial:scope.serial,package:pkg,process:{pid:1,uid:10001,starttimeTicks:'1',name:pkg}},caps:{ops:['capture_methods','java_capture','capture_policy','capture_stop','capture_start']}};
 const clone=(x:any)=>structuredClone(x);const command=async(sid:string,op:string,args:any={})=>{
  calls.push({op,args:clone(args)});if(options.fail===op&&args.action!=='status')throw Object.assign(new Error('fixture timeout'),{uncertain:true,code:'COMMAND_TIMEOUT'});
  if(op==='capture_methods'||op==='java_capture'){const d=op==='capture_methods'?n:j;
   if(args.action==='set'){assert.equal(d.on,false);assert.equal(args.catalog,d.catalog);assert.equal(args.revision,d.revision);const bits=d.methods.map((m:any)=>m.requested?'1':'0').join('');if(bits!==args.selection){for(let i=0;i<d.methods.length;i++)d.methods[i].requested=args.selection[i]==='1';d.revision=String(Number(d.revision)+1);}}
   if(args.action==='discover')j.discovered=true;
   if(args.action==='start'){j.on=true;for(const m of j.methods){m.active=m.requested&&!options.javaNoInstall;m.patched||=m.active;m.state=m.active?'installed':m.patched?'soft-disabled':'failed';}}
   const result=clone(d);return op==='capture_methods'&&options.nativeAuthMissing?{...result,authorized:undefined,methods:result.methods.map(({active,...method}:any)=>method)}:result;
  }
  if(op==='capture_policy'){if(args.action!=='status'&&policy!==args.families){policy=args.families;n.revision=String(Number(n.revision)+1);j.revision=String(Number(j.revision)+1);}return {ok:true,policy};}
  if(op==='capture_stop'){n.on=false;j.on=false;for(const m of n.methods){m.ownedSlots=0;m.active=false;m.state='not-armed';}for(const m of j.methods){m.active=false;m.state=m.patched?'soft-disabled':'not-installed';}return {ok:true,on:false,pendingSlots:0,javaPending:0};}
  if(op==='capture_start'){n.on=true;if(options.nativeLeaseLost)n.authorized=false;const wanted=n.methods[0].requested||n.methods[1].requested;for(const m of n.methods){m.ownedSlots=wanted&&!options.nativeNoInstall?1:0;m.active=m.ownedSlots>0&&n.authorized;m.state=m.ownedSlots?(m.active?'installed':'inactive-retained'):'not-armed';}return {ok:true,on:true};}
  throw Error('unexpected '+op);
 };
 const c=new mod.CaptureControls(dir,{target:()=>online?target:null,command,verify:async()=>{if(!online)throw Error('offline');},held:()=>held,drain:async()=>{calls.push({op:'host-drain'});return options.drainFail?{ok:false,error:'drain failed'}:{ok:true};},pause:()=>calls.push({op:'pause'}),resume:()=>calls.push({op:'resume'}),ensureDrain:()=>calls.push({op:'ensure-drain'})});
 const view=()=>c.status(scope),input=async(config:any)=>{const v=await view();return {...scope,expectedRevision:v.revision,runtimeToken:v.runtime.token,config,confirmRisk:true};};
 return {c,calls,n,j,target,view,input,hold:()=>held=true,offline:()=>online=false,clean:()=>fs.rmSync(dir,{recursive:true,force:true})};
}
const config=(type='java')=>{const c=mod.emptyCaptureConfig();c.features.digest={enabled:true,methods:[type==='java'?'java.digest([B)':'native.shared']};return c;};
test('authenticated UUID owns the stored configuration; USB/LAN serial metadata cannot corrupt a read',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'adh-capture-identity-'));let commands=0;
 const c=new mod.CaptureControls(dir,{target:()=>null,command:async()=>{commands++;throw Error('no runtime command from an offline draft/read');},verify:async()=>{},held:()=>false,drain:async()=>{},pause:()=>{},resume:()=>{},ensureDrain:()=>{}});
 const a={deviceId:'00000000-0000-4000-8000-000000000009',serial:'fixtureUsb',package:'com.adh.identity'};
 try{await c.change({...a,expectedRevision:0,config:mod.emptyCaptureConfig()},false);const file=path.join(dir,fs.readdirSync(dir)[0]),before=fs.readFileSync(file);
  for(const serial of [undefined,'newUsbTransport']){const v=await c.status({...a,serial});assert.equal(v.deviceId,a.deviceId);assert.equal(v.revision,1);assert.equal(v.runtime,null);assert.deepEqual(fs.readFileSync(file),before);}
  assert.equal((await c.status({...a,deviceId:'00000000-0000-4000-8000-000000000008'})).revision,0);assert.equal(commands,0);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('new configuration is all-off and never automatically applies',()=>{assert.ok(mod);const c=mod.emptyCaptureConfig();assert.ok(Object.values(c.features).every((f:any)=>!f.enabled&&f.methods.length===0));});
test('parent gate preserves child choices and dependency/shared-method union',async()=>{const f=await fixture();try{const c=config('native');c.features.digest.enabled=false;c.features.hmac={enabled:true,methods:['native.shared']};const d=mod.desiredCaptureMethods(c,[...f.n.methods,...f.j.methods]);assert.deepEqual([...d.chosen],['native.shared']);assert.deepEqual([...d.effective],['native.shared','native.init']);assert.deepEqual(c.features.digest.methods,['native.shared']);}finally{f.clean();}});
test('Java exact-method apply drains, stops, sets versions, starts and reads actual state',async()=>{const f=await fixture();try{const r=await f.c.change(await f.input(config()),true);assert.equal(r.ok,true);assert.equal(r.state,'applied');const writes=f.calls.filter((x:any)=>!['status'].includes(x.args?.action)).map((x:any)=>x.op);assert.ok(writes.indexOf('host-drain')<writes.indexOf('capture_stop'));assert.ok(writes.indexOf('capture_stop')<writes.indexOf('java_capture'));assert.equal(f.j.methods[0].active,true);assert.equal(f.n.methods[0].ownedSlots,0);assert.equal((await f.view()).pending,false);}finally{f.clean();}});
test('closing a parent soft-disables Java and preserves its exact child selection',async()=>{const f=await fixture();try{assert.equal((await f.c.change(await f.input(config()),true)).ok,true);const c=config();c.features.digest.enabled=false;const r=await f.c.change(await f.input(c),true);assert.equal(r.ok,true);assert.equal(f.j.methods[0].active,false);assert.equal(f.j.methods[0].patched,true);assert.deepEqual((await f.view()).config.features.digest.methods,['java.digest([B)']);}finally{f.clean();}});
test('native selection includes required helper readback and actual ownership',async()=>{const f=await fixture();try{const r=await f.c.change(await f.input(config('native')),true);assert.equal(r.ok,true);assert.equal(r.results.find((x:any)=>x.id==='native.init').dependency,true);assert.equal(f.n.methods[1].ownedSlots,1);}finally{f.clean();}});
for(const [name,mutate,code]of [
 ['stale saved revision',(a:any)=>a.expectedRevision=99,'STALE_CAPTURE_CONFIG'],
 ['stale runtime token',(a:any)=>a.runtimeToken='old','STALE_CAPTURE_RUNTIME'],
 ['unconfirmed native risk',(a:any)=>{a.config=config('native');a.confirmRisk=false;},'CAPTURE_CONFIRM_REQUIRED'],
 ['wrong device',(a:any)=>a.serial='otherPhone','TARGET_SCOPE_CONFLICT'],
 ['unknown method',(a:any)=>a.config.features.digest.methods=['java.unknown'],'INVALID_CAPTURE_SELECTION'],
 ['unknown field',(a:any)=>a.config.secret=true,'INVALID_CAPTURE_CONFIG'],
 ['wrong family',(a:any)=>a.config.features.tls={enabled:true,methods:['java.digest([B)']},'INVALID_CAPTURE_SELECTION'],
]as const)test(`${name} rejects before storing or sending mutations`,async()=>{const f=await fixture();try{const a=await f.input(config());mutate(a);const count=f.calls.length;await assert.rejects(f.c.change(a,true),(e:any)=>e.code===code);assert.equal(f.calls.slice(count).filter((x:any)=>x.args?.action!=='status').length,0);assert.equal((await f.view()).revision,0);}finally{f.clean();}});
test('held Hook plan ownership is not overwritten',async()=>{const f=await fixture();try{f.hold();await assert.rejects(f.c.change(await f.input(config()),true),(e:any)=>e.code==='CAPTURE_OWNER_CONFLICT');assert.equal(f.calls.some((x:any)=>x.op==='capture_stop'),false);}finally{f.clean();}});
test('missing Java discovery is not presented as an installed catalog',async()=>{const f=await fixture();try{f.j.discovered=false;await assert.rejects(f.c.change(await f.input(config()),true),(e:any)=>e.code==='JAVA_CATALOG_REQUIRED');}finally{f.clean();}});
test('offline save uses historical catalog and remains pending without runtime commands',async()=>{const f=await fixture();try{const a=await f.input(config());assert.equal((await f.c.change(a,false)).state,'saved-pending');f.offline();const count=f.calls.length;const c=config();c.features.digest.enabled=false;const r=await f.c.change({...scope,session:undefined,expectedRevision:1,config:c},false);assert.equal(r.state,'saved-pending');assert.equal(f.calls.length,count);const view=await f.c.status({...scope,session:undefined});assert.equal(view.pending,true);assert.equal(view.catalogs.historical,true);assert.equal(view.automaticApply,false);assert.deepEqual(view.config.features.digest.methods,['java.digest([B)']);}finally{f.clean();}});
test('drain failure does not stop or change the Agent',async()=>{const f=await fixture({drainFail:true});try{const r=await f.c.change(await f.input(config()),true);assert.equal(r.ok,false);assert.equal(r.stage,'drain');assert.equal(r.persisted,true);assert.equal(f.calls.some((x:any)=>x.op==='capture_stop'),false);assert.equal(f.calls.at(-1).op,'resume');}finally{f.clean();}});
test('timeout after dispatch is unknown, retained, and never retried or auto-rolled back',async()=>{const f=await fixture({fail:'capture_stop'});try{const r=await f.c.change(await f.input(config()),true);assert.equal(r.state,'unknown');assert.equal(r.automaticRetry,false);assert.equal(f.calls.filter((x:any)=>x.op==='capture_stop').length,1);assert.equal(f.calls.filter((x:any)=>x.args?.action==='set').length,0);assert.equal((await f.view()).lastIntent.state,'unknown');}finally{f.clean();}});
for(const backend of ['java','native'])test(`${backend} install without a real active receipt reports partial, not success`,async()=>{const f=await fixture({javaNoInstall:backend==='java',nativeNoInstall:backend==='native'});try{const r=await f.c.change(await f.input(config(backend)),true);assert.equal(r.ok,false);assert.equal(r.state,'partial');assert.equal((await f.view()).pending,true);assert.equal((await f.view()).lastApplied,null);}finally{f.clean();}});
test('a manual runtime change invalidates last applied status without auto-applying',async()=>{const f=await fixture();try{assert.equal((await f.c.change(await f.input(config()),true)).ok,true);f.j.methods[0].active=false;assert.equal((await f.view()).pending,true);const count=f.calls.filter((x:any)=>x.args?.action==='start').length;await f.view();assert.equal(f.calls.filter((x:any)=>x.args?.action==='start').length,count);}finally{f.clean();}});
test('a restarted process cannot reuse the prior runtime token',async()=>{const f=await fixture();try{const a=await f.input(config());f.target.starttimeTicks='2';await assert.rejects(f.c.change(a,true),(e:any)=>['STALE_CAPTURE_RUNTIME','PROCESS_GENERATION_CHANGED'].includes(e.code));assert.equal(f.calls.some((x:any)=>x.op==='capture_stop'),false);}finally{f.clean();}});
test('get remains read-only; discovery requires a separate explicit action',async()=>{const f=await fixture();try{f.j.discovered=false;await f.view();assert.equal(f.calls.some((x:any)=>x.args?.action==='discover'),false);const r=await f.c.discover(scope);assert.equal(r.catalogs.java.discovered,true);assert.equal(f.j.methods[0].active,false);}finally{f.clean();}});

for(const mode of ['nativeLeaseLost','nativeAuthMissing'])test(`Native ${mode} with retained owned slots is never a successful active readback or automatic replay`,async()=>{
 const f=await fixture({[mode]:true});try{
  const r=await f.c.change(await f.input(config('native')),true);assert.equal(r.ok,false);assert.equal(r.state,'partial');assert.equal(r.applied,false);
  const owned=r.results.filter((m:any)=>m.retainedPatch);assert.ok(owned.length>0);assert.ok(owned.every((m:any)=>m.active===false&&m.ok===false));
  if(mode==='nativeLeaseLost'){assert.ok(owned.every((m:any)=>m.authorized===false&&m.activationKnown===true&&m.state==='inactive-retained'));}else assert.ok(owned.every((m:any)=>m.activationKnown===false));
  const writes=f.calls.filter((c:any)=>c.op==='capture_start').length;assert.equal((await f.view()).pending,true);assert.equal(f.calls.filter((c:any)=>c.op==='capture_start').length,writes);assert.equal(writes,1);
 }finally{f.clean();}
});
test('a changed Native authorization invalidates a previously observed apply token before another write',async()=>{
 const f=await fixture();try{const a=await f.input(config('native'));f.n.authorized=false;await assert.rejects(()=>f.c.change(a,true),(e:any)=>e.code==='STALE_CAPTURE_RUNTIME');assert.equal(f.calls.some((c:any)=>c.op==='capture_stop'||c.op==='capture_start'),false);}finally{f.clean();}
});

 test('retired native AEAD selections are projected out without mutating saved config or Java GCM/TLS',()=>{const config=mod.emptyCaptureConfig();config.features.aead={enabled:true,methods:['native.EVP_AEAD_CTX_seal','native.EVP_AEAD_CTX_open','java.javax.crypto.Cipher#doFinal([B)']};config.features.tls={enabled:true,methods:['native.SSL_read']};const before=JSON.stringify(config),next=mod.pruneRetiredNativeMethods(config);assert.deepEqual(next.features.aead.methods,['java.javax.crypto.Cipher#doFinal([B)']);assert.deepEqual(next.features.tls.methods,['native.SSL_read']);assert.equal(JSON.stringify(config),before);});

test('all retired native crypto selections are removed without changing Java, file or TLS selections',()=>{const c=mod.emptyCaptureConfig();for(const k of ['digest','hmac','symmetric','asymmetric'])c.features[k]={enabled:true,methods:['native.EVP_DigestUpdate','native.EVP_CipherInit_ex','native.HMAC_Update','native.ECDSA_sign','native.EVP_DigestSignFinal','java.keep']};c.features.file.methods=['native.open'];c.features.tls.methods=['native.SSL_write'];const before=JSON.stringify(c),next=mod.pruneRetiredNativeMethods(c);for(const k of ['digest','hmac','symmetric','asymmetric'])assert.deepEqual(next.features[k].methods,['java.keep']);assert.deepEqual(next.features.file.methods,['native.open']);assert.deepEqual(next.features.tls.methods,['native.SSL_write']);assert.equal(JSON.stringify(c),before);});

test('#5 & #6: named sysModule degrades unimported not-found symbols to notApplicable, records captureHooks for detect_summary, and reports CAPTURE_PARTIAL_METHODS + pendingReason on real failure',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'adh-control-sys-'));const hooksRecorded:any[]=[];
 const n:any={supported:true,ok:true,catalog:'native/sys',revision:'1',on:false,authorized:true,methods:[
  {id:'native.ptrace',symbol:'ptrace',families:64,requested:false,requires:[],ownedSlots:0,active:false,state:'not-armed'},
  {id:'native.access',symbol:'access',families:64,requested:false,requires:[],ownedSlots:0,active:false,state:'not-armed'},
  {id:'native.faccessat',symbol:'faccessat',families:64,requested:false,requires:[],ownedSlots:0,active:false,state:'not-armed'},
 ]};
 const j:any={supported:true,ok:true,catalog:'java/sys',revision:'1',on:false,settling:false,discovered:true,truncated:false,methods:[]};
 let policy='d=0,h=0,s=0,a=0,t=0,e=0,y=0',failAll=false;
 const target:any={sessionId:scope.session,package:pkg,process:pkg,online:true,pid:2,uid:10001,starttimeTicks:'2',deviceBinding:{serial:scope.serial,package:pkg,process:{pid:2,uid:10001,starttimeTicks:'2',name:pkg}},caps:{ops:['capture_methods','java_capture','capture_policy','capture_stop','capture_start']}};
 const command=async(_sid:string,op:string,args:any={})=>{
  if(op==='capture_methods'){
   if(args.action==='set'){const bits=String(args.selection||'');n.methods.forEach((m:any,i:number)=>{m.requested=bits[i]==='1';});n.revision=String(Number(n.revision)+1);}
   return structuredClone(n);
  }
  if(op==='java_capture')return structuredClone(j);
  if(op==='capture_policy'){if(args.action!=='status'&&policy!==args.families){policy=args.families;n.revision=String(Number(n.revision)+1);j.revision=String(Number(j.revision)+1);}return {ok:true,policy};}
  if(op==='capture_stop'){n.on=false;n.methods.forEach((m:any)=>{m.ownedSlots=0;m.active=false;m.state='not-armed';});return {op:'capture_stop',ok:true,on:false,pendingSlots:0,javaPending:0};}
  if(op==='capture_start'){
   n.on=true;
   n.methods.forEach((m:any)=>{
    if(!m.requested){m.ownedSlots=0;m.active=false;m.state='not-armed';return;}
    if(failAll||m.id==='native.faccessat'){m.ownedSlots=0;m.active=false;m.state='not-found';}
    else{m.ownedSlots=1;m.active=true;m.state='installed';}
   });
   return {op:'capture_start',ok:true,on:true,sysModule:args.sysModule,sys:{ptrace:failAll?0:1,access:failAll?0:1,faccessat:0}};
  }
  throw Error('unexpected '+op);
 };
 const c=new mod.CaptureControls(dir,{target:()=>target,command,verify:async()=>{},held:()=>false,drain:async()=>({ok:true}),pause:()=>{},resume:()=>{},ensureDrain:()=>{},recordHooks:(_sid:string,r:any)=>hooksRecorded.push(r)});
 try{
  const {sysHooksArmed}=await import(new URL('daemon/src/detect.ts',root).href);
  const v0=await c.status(scope);assert.equal(v0.pending,true);assert.equal(v0.pendingReason,'draft-unapplied');
  const cfg=mod.emptyCaptureConfig();
  cfg.modules.system='libtarget.so';
  cfg.features.system={enabled:true,methods:['native.ptrace','native.access','native.faccessat']};
  // 1. Named module with 2 active + 1 unimported (not-found) -> ok:true, notApplicable:['native.faccessat'], detect_summary sees armed:true
  const okRes=await c.change({...scope,expectedRevision:v0.revision,runtimeToken:v0.runtime.token,config:cfg,confirmRisk:true},true);
  assert.equal(okRes.ok,true);assert.equal(okRes.state,'applied');assert.deepEqual(okRes.notApplicable,['native.faccessat']);
  assert.equal(typeof okRes.timingsMs?.total,'number');assert.equal(typeof okRes.timingsMs?.start,'number');assert.equal(typeof okRes.timingsMs?.readback,'number');
  assert.equal(hooksRecorded.at(-1)?.op,'capture_start');
  assert.equal(sysHooksArmed(hooksRecorded.at(-1)),true);
  const v1=await c.status(scope);assert.equal(v1.pending,false);assert.equal(v1.pendingReason,null);
  // 2. When ALL requested system methods return not-found -> ok:false, code:'CAPTURE_PARTIAL_METHODS', pendingReason:'partial-apply'
  failAll=true;
  const badRes=await c.change({...scope,expectedRevision:v1.revision,runtimeToken:v1.runtime.token,config:cfg,confirmRisk:true},true);
  assert.equal(badRes.ok,false);assert.equal(badRes.state,'partial');assert.equal(badRes.code,'CAPTURE_PARTIAL_METHODS');
  const v2=await c.status(scope);assert.equal(v2.pending,true);assert.equal(v2.pendingReason,'partial-apply');
  // 3. Stale revision and stale runtimeToken surface currentRevision / currentRuntimeToken for single-round retry
  const {Operations,operationFailure}=await import(new URL('daemon/src/operations.ts',root).href);
  const {responseForOperation}=await import(new URL('daemon/src/operation_host.ts',root).href);
  let staleCfgErr:any=null;
  try{await c.change({...scope,expectedRevision:999,runtimeToken:v2.runtime.token,config:cfg,confirmRisk:true},true);}catch(e){staleCfgErr=e;}
  assert.equal(staleCfgErr?.code,'STALE_CAPTURE_CONFIG');
  assert.equal(operationFailure(staleCfgErr).currentRevision,v2.revision);
  let staleRtErr:any=null;
  try{await c.change({...scope,expectedRevision:v2.revision,runtimeToken:'bad-token',config:cfg,confirmRisk:true},true);}catch(e){staleRtErr=e;}
  assert.equal(staleRtErr?.code,'STALE_CAPTURE_RUNTIME');
  const rtFailure=operationFailure(staleRtErr);
  assert.equal(rtFailure.currentRevision,v2.revision);
  assert.equal(rtFailure.currentRuntimeToken,v2.runtime.token);
  // 4. Managed Operations.execute + responseForOperation preserves currentRevision / currentRuntimeToken through MCP/HTTP
  const opsDir=path.join(dir,'ops');
  const ops=new Operations(opsDir,s=>`target:${s}`);
  try{
   const snap=ops.snapshot('target:s1');
   const opCfg=await ops.execute({name:'capture_controls',mode:'write',session:'s1'},{action:'apply'},{role:'ai',id:'test',source:'mcp'},
    {expectedRevision:snap.revision,controlEpoch:snap.epoch,hostEpoch:snap.hostEpoch},
    ()=>c.change({...scope,expectedRevision:999,runtimeToken:v2.runtime.token,config:cfg,confirmRisk:true},true));
   const mcpCfg=responseForOperation(opCfg);
   assert.equal(mcpCfg.code,'STALE_CAPTURE_CONFIG');
   assert.equal((mcpCfg as any).currentRevision,v2.revision);
   const snap2=ops.snapshot('target:s1');
   const opRt=await ops.execute({name:'capture_controls',mode:'write',session:'s1'},{action:'apply'},{role:'ai',id:'test',source:'mcp'},
    {expectedRevision:snap2.revision,controlEpoch:snap2.epoch,hostEpoch:snap2.hostEpoch},
    ()=>c.change({...scope,expectedRevision:v2.revision,runtimeToken:'bad-token',config:cfg,confirmRisk:true},true));
   const mcpRt=responseForOperation(opRt);
   assert.equal(mcpRt.code,'STALE_CAPTURE_RUNTIME');
   assert.equal((mcpRt as any).currentRevision,v2.revision);
   assert.equal((mcpRt as any).currentRuntimeToken,v2.runtime.token);
  }finally{ops.close();}
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
