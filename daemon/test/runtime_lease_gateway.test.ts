import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readdirSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient,deviceFrame,type RuntimeAgentTarget} from '../src/device_protocol.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {refreshRuntimeSessions,forgetRuntimeController,maintainRuntimeController,releaseRuntimeControllers,runtimeControllerView} from '../src/runtime_gateway.ts';
import {sendCmd} from "../src/runtime_commands.ts";
import {sessions} from "../src/session_store.ts";
import {DATA_DIR} from "../src/host_environment.ts";
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';

test('actual controller renewals use one durable metadata slot, retry busy before 60s expiry, and shutdown releases only known exact owners',async t=>{
  t.mock.timers.enable({apis:['setTimeout']});
  const dir=mkdtempSync(join(tmpdir(),'adh-lease-gateway-')),frames:any[]=[],now=Date.now;let offset=0,revision=0;
  const targets:RuntimeAgentTarget[]=Array.from({length:3},(_,n)=>({deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:String(n+1).repeat(32),package:'com.adh.leasefixture'+n,process:'com.adh.leasefixture'+n+':p'+n,pid:101+n,uid:10001,starttimeTicks:String(300+n)}));
  const methods={'agent.routes':'read','device.state':'read','agent.request.read':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.controller.renew':'write','agent.controller.release':'write','agent.request.write':'write'};
  const versions=new Map<string,number>();let held:(()=>void)|undefined,holdNext=false,unknownEffect=false,unknownRenew=false;
  let stream:Duplex;
  stream=new Duplex({read(){},write(buffer,_encoding,done){
    const f=JSON.parse(buffer.subarray(4).toString());frames.push(f);done();const target=f.params.target;
    const response=(value:any)=>({target,response:{t:'cmdResult',id:'fixture',ok:true,...value}});
    const emit=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
    const fail=()=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:false,error:{code:'UNKNOWN_EXECUTION',message:'fixture acknowledgement lost',uncertain:true}})));
    if(f.method==='agent.routes')emit({routes:targets.filter(target=>target.package===f.params.package).map(target=>({target,readOps:['ping'],controller:{protocol:'adh.controller/1',controlledOps:['native_hook']}}))});
    else if(f.method==='device.state')emit({stateRevision:revision});
    else if(f.method==='agent.controller.status')emit(response({controller:{epoch:'1',controllerVersion:'1',resourceVersion:'0'}}));
    else if(f.method==='agent.controller.claim'){versions.set(target.agentInstanceId,0);emit({state:'succeeded',stateRevision:++revision,result:response({controller:{handle:'a'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})});}
    else if(f.method==='agent.controller.renew'){
      assert.equal(f.meta.expectedRevision,revision);assert.equal(f.params.expectedRenewalVersion,String(versions.get(target.agentInstanceId)));
      versions.set(target.agentInstanceId,versions.get(target.agentInstanceId)!+1);
      if(unknownRenew){unknownRenew=false;fail();return;}
      emit({state:'succeeded',stateRevision:revision,leaseMetadataOnly:true,result:response({controller:{renewalVersion:String(versions.get(target.agentInstanceId)),expiresInMs:60000}})});
    }else if(f.method==='agent.controller.release'){assert.equal(f.params.cleanup,'owned-only');assert.equal(f.params.expectedControllerVersion,'1');emit({state:'succeeded',stateRevision:++revision,result:response({controller:{state:'unowned',released:true}})});}
    else if(f.method==='agent.request.write'){
      if(unknownEffect){unknownEffect=false;fail();return;}
      const ack=()=>emit({state:'succeeded',stateRevision:++revision,result:response({operation:{state:'succeeded',response:{ok:true,hookId:21}}})});
      if(holdNext){holdNext=false;held=ack;}else ack();
    }else throw Error('unexpected fixture RPC '+f.method);
  }});
  const rpc=new DeviceRpcClient(stream),base:AdbConnection={id:'lease-control',transport:'adb',serial:'fixture-lease-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...targets[0],daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  const adapter=new AdbDeviceTransport(async()=>{throw Error('no ADB in lease fixture');});adapter.connect=async()=>base;
  const devices=new Devices(join(dir,'devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);
  let ids:string[]=[];
  Date.now=()=>now()+offset;
  try{
    const discovered=(await Promise.all(targets.map(t=>refreshRuntimeSessions(t.package,base)))).flat();ids=discovered.map(s=>s.sessionId);const [first,clean,lostRenew]=ids;
    const execute=async(sid:string)=>{const s=getOperations().snapshot(targetResource(sid));return executeManaged({name:'native_hook',mode:'write',session:sid},{session:sid,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch}},{role:'ai',id:'lease-fixture',source:'test'},()=>sendCmd(sid,'native_hook',{action:'add'},15000));};
    assert.equal((await execute(first)).ok,true);const count=getOperations().list().totalOperations,startFrames=frames.length;
    for(let n=0;n<10050;n++)assert.equal(await maintainRuntimeController(first),false);
    assert.equal(frames.length,startFrames);assert.equal(getOperations().list().totalOperations,count,'no-work heartbeat creates no Host business rows');
    for(let n=0;n<3;n++){offset+=47000;assert.equal(await maintainRuntimeController(first),true);}
    assert.equal(getOperations().list().totalOperations,count,'actual renewals also create no Host business rows');
    assert.equal(readdirSync(join(DATA_DIR,'controller-leases')).length,1,'all renewals share a single slot');
    offset+=39000;holdNext=true;const running=execute(first);while(!held)await new Promise<void>(r=>setImmediate(r));offset+=11000;
    await assert.rejects(()=>maintainRuntimeController(first),(e:any)=>e.code==='LEASE_MAINTENANCE_BUSY');held();assert.equal((await running).ok,true);
    const beforeRetry=frames.filter(f=>f.method==='agent.controller.renew').length;
    offset+=2000;t.mock.timers.tick(2000);
    for(let n=0;n<50&&frames.filter(f=>f.method==='agent.controller.renew').length===beforeRetry;n++)await new Promise<void>(r=>setImmediate(r));
    assert.equal(frames.filter(f=>f.method==='agent.controller.renew').length,beforeRetry+1,'a t=50s foreground write gets an automatic bounded retry at t=52s');
    for(let n=0;n<10;n++)await new Promise<void>(r=>setImmediate(r));
    assert.ok(runtimeControllerView(first).expiresAt!>Date.now()+50000);
    assert.equal((await execute(clean)).ok,true);assert.equal((await execute(lostRenew)).ok,true);
    unknownEffect=true;assert.equal((await execute(first))._operation.state,'unknown');
    offset+=47000;unknownRenew=true;await assert.rejects(()=>maintainRuntimeController(lostRenew),(e:any)=>e.code==='UNKNOWN_EXECUTION');
    const renews=frames.filter(f=>f.method==='agent.controller.renew').length;
    await assert.rejects(()=>maintainRuntimeController(lostRenew),(e:any)=>e.code==='UNKNOWN_EXECUTION');assert.equal(frames.filter(f=>f.method==='agent.controller.renew').length,renews);
    assert.equal(runtimeControllerView(lostRenew).unknown,true);
    const records=readdirSync(join(DATA_DIR,'controller-leases')).map(name=>readFileSync(join(DATA_DIR,'controller-leases',name),'utf8'));
    assert.ok(records.some(raw=>JSON.parse(raw).session===lostRenew&&JSON.parse(raw).state==='unknown'));assert.ok(records.every(raw=>!raw.includes('handle')&&!raw.includes('a'.repeat(64))));
    const cleanup=await releaseRuntimeControllers();assert.equal(cleanup.find(r=>r.session===clean)?.released,true);assert.equal(cleanup.find(r=>r.session===first)?.released,false);assert.equal(cleanup.find(r=>r.session===lostRenew)?.released,false);
    assert.equal(frames.filter(f=>f.method==='agent.controller.release').length,1);assert.equal(frames.filter(f=>f.method==='agent.controller.claim').length,3);
    assert.equal(runtimeControllerView(clean).heldByThisHost,false);assert.equal(getOperations().list().operations.find(op=>op.state==='unknown')?.state,'unknown');
  }finally{Date.now=now;for(const sid of ids){forgetRuntimeController(sid);sessions.delete(sid);}await devices.closeAll();devices.close();getOperations().close();rmSync(dir,{recursive:true,force:true});}
});
