import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID,randomBytes,sign} from 'node:crypto';
import tls from 'node:tls';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {Operations,type Principal} from '../src/operations.ts';
import {describeTool} from '../src/operation_registry.ts';
import {DeviceRpcClient,DEVICE_PROTOCOL} from '../src/device_protocol.ts';
import {startDeviceFixture,FakeAdb,jvmManifest,pause} from './device_fixture.ts';
import {canonical,digest,FAMILY_KEYS} from '../src/hook_plans.ts';

const ai:Principal={role:'ai',id:'lan-fixture',source:'test'},human:Principal={role:'operator',id:'human',source:'test'};
const skip=existsSync(jvmManifest)?false:'offline Kotlin fixture unavailable; never use a real device';

const meta=(engine:Operations,resource:string)=>{const s=engine.snapshot(resource);return {expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch};};
async function fixture(){
  const phone=await startDeviceFixture(),adb=new FakeAdb();adb.add('usb-TLS','1',phone);
  const root=mkdtempSync(join(tmpdir(),'adh-p4-lan-'));let adbEnabled=true,forbiddenAdb=0;
  const hosts:{devices:Devices;engine:Operations}[]=[];
  function host(name='one'){
    const engine=new Operations(join(root,name,'operations'));
    const devices=new Devices(join(root,name,'devices.json'),new AdbDeviceTransport(async(args,o)=>{if(!adbEnabled){forbiddenAdb++;throw Error('ADB REMOVED');}return adb.run(args,o);}),id=>engine.invalidateResource('device:'+id));
    hosts.push({devices,engine});
    const read=(peer:any,method:string,params:any={})=>devices.call({deviceId:peer.deviceId,connectionId:peer.connectionId,method,params});
    async function execute(args:any,principal=ai,extra:any={}){const spec=describeTool('devices',args);return engine.execute(spec,args,principal,{...meta(engine,engine.resource(spec)),...extra},async()=>{
      if(args.action==='connect')return args.transport==='lan'?devices.connectLan(args.deviceId,args.address,args.port):devices.connect('usb-TLS','1');
      if(args.action==='disconnect')return devices.disconnect(args.deviceId,args.connectionId);
      return devices.call(args);
    });}
    async function connect(deviceId?:string,port?:number){const op=await execute(deviceId?{action:'connect',transport:'lan',deviceId,address:'127.0.0.1',port}:{action:'connect',transport:'adb',serial:'usb-TLS',transportId:'1'});assert.equal(op.state,'succeeded',JSON.stringify(op.error));return op.result;}
    async function write(peer:any,method:string,params:any={},options:any={},principal=ai){const state=await read(peer,'device.state');return execute({action:'call',deviceId:peer.deviceId,connectionId:peer.connectionId,bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:state.result.stateRevision,method,params,...options},principal);}
    return {devices,engine,read,write,connect,execute};
  }
  const one=host();
  async function setup(){const usb=await one.connect();const configured=await one.write(usb,'lan.configure',{enabled:true,address:'127.0.0.1',port:0});assert.equal(configured.state,'succeeded',JSON.stringify(configured));const port=configured.result.result.result.port;const lan=await one.connect(usb.deviceId,port);return {usb,lan,port};}
  async function restart(){await phone.stop();await pause(50);const next=await startDeviceFixture(phone.root);Object.assign(phone,next);return next;}
  return {root,phone,adb,one,host,setup,restart,disableAdb(){adbEnabled=false;},get forbiddenAdb(){return forbiddenAdb;},async close(){for(const h of hosts){h.devices.close();h.engine.close();}await adb.close();await phone.close();assert.ok(root.startsWith(join(tmpdir(),'adh-p4-lan-')));rmSync(root,{recursive:true,force:true});}};
}

test('real Kotlin TLS and USB share identity, capabilities, scope/process/certificate/host methods without ADB fallback',{skip},async()=>{
  const f=await fixture();try{
    const {usb,lan}=await f.setup();assert.equal(lan.deviceId,usb.deviceId);assert.equal(lan.bootId,usb.bootId);assert.match(lan.tlsVersion,/^TLSv1\.[23]$/);
    assert.deepEqual(lan.identity.capabilities.methods,usb.identity.capabilities.methods);assert.equal(f.one.devices.list().devices.length,1);
    await assert.rejects(()=>f.one.devices.call({deviceId:usb.deviceId,method:'scope.get'}),(e:any)=>e.code==='CONNECTION_AMBIGUOUS');
    assert.equal((await f.one.execute({action:'disconnect',deviceId:usb.deviceId,connectionId:usb.connectionId})).state,'succeeded');
    f.disableAdb();
    for(const method of ['device.info','device.capabilities','module.status','applications.list','applications.icon','processes.list','certificates.list','lan.status'])assert.equal((await f.one.read(lan,method)).ok,true);
    const scope=await f.one.read(lan,'scope.get');assert.equal((await f.one.write(lan,'scope.patch',{scopeRevision:scope.result.scopeRevision,add:['com.fixture.lan']})).state,'succeeded');
    assert.equal((await f.one.write(lan,'certificates.put',{base64:'fixture'})).state,'succeeded');assert.equal((await f.one.read(lan,'certificates.list')).result.certificates.length,1);
    assert.equal((await f.one.write(lan,'certificates.delete',{fileName:'00000000.0'})).state,'succeeded');
    assert.equal((await f.one.write(lan,'process.control',{delayMs:0})).state,'succeeded');assert.equal((await f.one.read(lan,'module.status')).result.calls,1);
    for(const method of ['agent.hook','fs.read','diagnostics','root.helper','bulk.read'])await assert.rejects(()=>f.one.devices.call({deviceId:lan.deviceId,connectionId:lan.connectionId,method}),(e:any)=>e.code==='UNSUPPORTED_METHOD');
    assert.equal(f.forbiddenAdb,0);assert.ok(!JSON.stringify(f.one.devices.list()).includes('privateKey'));
    const restored=f.host('one');assert.equal(restored.devices.list().devices[0].online,false);assert.ok(restored.devices.list().devices[0].lanEndpoint);assert.equal(existsSync(join(f.root,'one','device-client.json')),false);
    assert.equal((await restored.connect(lan.deviceId)).deviceId,lan.deviceId);assert.equal(f.forbiddenAdb,0);
  }finally{await f.close();}
});

test('lost TLS response is reconciled on a new channel, remains unknown and never executes twice',{skip},async()=>{
  const f=await fixture();try{
    const {usb,lan,port}=await f.setup();await f.one.execute({action:'disconnect',deviceId:usb.deviceId,connectionId:usb.connectionId});f.disableAdb();
    const state=await f.one.read(lan,'device.state');
    const running=f.one.execute({action:'call',deviceId:lan.deviceId,connectionId:lan.connectionId,bootId:lan.bootId,daemonInstanceId:lan.daemonInstanceId,expectedDeviceRevision:state.result.stateRevision,method:'process.control',params:{delayMs:900}});
    for(let n=0;n<200&&!existsSync(join(f.phone.root,'dispatch-count.txt'));n++)await pause(5);assert.ok(existsSync(join(f.phone.root,'dispatch-count.txt')));
    (f.one.devices as any).connections.get(lan.connectionId).rpc.stream.destroy();const unknown=await running;assert.equal(unknown.state,'unknown');
    const next=await f.one.connect(lan.deviceId,port); // recovery is allowed while this device is quarantined
    // Wave 4A lets a new channel read receipts while the original worker is still running.
    // Poll only read-only evidence; never replay the write or resolve Host unknown.
    let observed=await f.one.devices.reconcile(next.deviceId,[unknown.id,'not-recorded'],next.connectionId);
    for(let n=0;n<400&&observed.result.operations[0].state==='running';n++){
      await pause(10);observed=await f.one.devices.reconcile(next.deviceId,[unknown.id,'not-recorded'],next.connectionId);
    }
    assert.equal(observed.result.operations[0].state,'succeeded');assert.equal(observed.result.operations[0].result.calls,1);assert.equal(observed.result.operations[1].found,false);assert.equal(observed.result.notFoundDoesNotProveUnsent,true);
    const updated=f.one.engine.recordDeviceReconciliation(unknown.id,next.deviceId,observed.result.operations[0]);assert.equal(updated.state,'unknown');assert.equal(updated.reconciliations.length,1);assert.ok(f.one.engine.snapshot('device:'+next.deviceId).uncertain);
    const blocked=await f.one.write(next,'process.control',{delayMs:0});assert.equal(blocked.error.code,'UNKNOWN_EXECUTION');assert.equal(readFileSync(join(f.phone.root,'dispatch-count.txt'),'utf8'),'1');
    assert.equal(f.forbiddenAdb,0);
  }finally{await f.close();}
});


test('a fresh Host needs only numeric IP and port; no key, registry, approval or ADB',{skip},async()=>{
  const f=await fixture();try{
    const {port}=await f.setup();f.disableAdb();const fresh=f.host('new-computer');
    assert.equal(fresh.devices.list().devices.length,0);
    const op=await fresh.execute({action:'connect',transport:'lan',address:'127.0.0.1',port});
    assert.equal(op.state,'succeeded',JSON.stringify(op));const lan=op.result;
    assert.equal((await fresh.read(lan,'scope.get')).ok,true);
    assert.equal((await fresh.write(lan,'process.control',{})).state,'succeeded');
    assert.equal(existsSync(join(f.root,'new-computer','device-client.json')),false);
    assert.equal(existsSync(join(f.phone.root,'pairings.json')),false);
    assert.equal(f.forbiddenAdb,0);
  }finally{await f.close();}
});

test('phone LAN switch closes existing control and DATA sockets; reconnection cannot bypass it',{skip},async()=>{
  const f=await fixture();try{
    const {usb,lan,port}=await f.setup();const data=await f.one.devices.openDataConnection({deviceId:lan.deviceId,connectionId:lan.connectionId});
    assert.equal((await f.one.read(lan,'applications.list')).ok,true);
    assert.equal((await f.one.write(usb,'lan.configure',{enabled:false,address:'127.0.0.1',port:0})).state,'succeeded');
    await pause(100);assert.equal(data.rpc.stream.destroyed,true);
    await assert.rejects(()=>f.one.read(lan,'device.state'));
    f.disableAdb();const next=await f.one.execute({action:'connect',transport:'lan',address:'127.0.0.1',port});assert.equal(next.state,'failed');assert.equal(f.forbiddenAdb,0);
  }finally{await f.close();}
});

test('explicit known installation rejects another phone and plaintext; old pairing methods are absent',{skip},async()=>{
  const f=await fixture(),other=await fixture();try{
    const {usb}=await f.setup(),second=await other.setup();
    const wrong=await f.one.execute({action:'connect',transport:'lan',deviceId:usb.deviceId,address:'127.0.0.1',port:second.port});assert.equal(wrong.error.code,'TLS_IDENTITY_MISMATCH');
    const plain=await f.one.execute({action:'connect',transport:'lan',deviceId:usb.deviceId,address:'127.0.0.1',port:f.phone.port});assert.equal(plain.error.code,'TLS_FAILED');
    for(const method of ['pairings.list','pairings.grant','pairings.revoke'])await assert.rejects(()=>f.one.read(usb,method),(e:any)=>e.code==='UNSUPPORTED_METHOD');
    assert.equal(usb.identity.capabilities.deniedMethods.includes('agent.request.write'),false);
  }finally{await f.close();await other.close();}
});
test('LAN early cache retains explicit binding, expiry and revocation without computer grants',{skip},async()=>{
  const f=await fixture();try{const {usb,lan}=await f.setup(),pkg='com.fixture.early';
    const scope=await f.one.read(usb,'scope.get');assert.equal((await f.one.write(usb,'scope.patch',{scopeRevision:scope.result.scopeRevision,add:[pkg]})).state,'succeeded');
    const plan={schemaVersion:1,id:'lan-early',title:'LAN early fixture',package:pkg,families:Object.fromEntries(FAMILY_KEYS.map(k=>[k,k==='digest'])),steps:[{id:'got',tool:'native_hook',arguments:{action:'hook',mode:'got',module:'libfixture.so',symbol:'read'}}]};
    const preview=await f.one.read(usb,'hooks.migration.preview',{package:pkg});const migration=await f.one.write(usb,'hooks.migration.apply',{package:pkg,scopeRevision:preview.result.scopeRevision,planDigest:digest(plan)});assert.equal(migration.state,'succeeded');
    const prepared=(await f.one.read(lan,'early.prepare',{package:pkg})).result;
    const staged=await f.one.write(lan,'early.stage',{plan,canonicalPlan:canonical(plan),digest:digest(plan),binding:prepared.binding,expectedCacheRevision:prepared.cacheRevision,expiresAt:Math.floor(Date.now()/1000)+3600,offline:'keep-until-expiry'});assert.equal(staged.state,'succeeded',JSON.stringify(staged));
    assert.equal(staged.result.result.result.entry.sourceGrant,undefined);
    const eligible=async()=>(await f.one.read(usb,'module.status',{package:pkg,uid:prepared.binding.uid})).result.earlyEligible;assert.equal(await eligible(),true);
    const status=(await f.one.read(lan,'early.status',{package:pkg})).result;
    assert.equal((await f.one.write(lan,'early.revoke',{package:pkg,deploymentId:status.entry.deploymentId,expectedCacheRevision:status.cacheRevision})).state,'succeeded');assert.equal(await eligible(),false);
    assert.equal((await f.one.read(usb,'early.status',{package:pkg})).result.entry.state,'revoked','historical staging state must not claim runtime installation or renewed authorization');
  }finally{await f.close();}
});


test('direct connection ignores business pause but its context cannot dispatch a Device write',{skip},async()=>{
 const f=await fixture();try{
  const {port}=await f.setup();f.one.engine.control('takeover','host',human,meta(f.one.engine,'host'));const before=f.one.engine.snapshot('host');
  f.disableAdb();const args={action:'connect',transport:'lan',address:'127.0.0.1',port};const connected=await f.one.execute(args);assert.equal(connected.state,'succeeded');
  const peer=connected.result,spec=describeTool('devices',args),state=await f.one.read(peer,'device.state');
  const attempted=await f.one.engine.execute(spec,args,ai,{},()=>f.one.devices.call({deviceId:peer.deviceId,connectionId:peer.connectionId,method:'process.control',params:{},bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:state.result.stateRevision}));
  assert.equal(attempted.state,'failed');assert.equal(attempted.error.code,'OPERATION_REQUIRED');
  assert.equal((await f.one.read(peer,'device.state')).result.stateRevision,state.result.stateRevision);assert.deepEqual(f.one.engine.snapshot('host'),before);assert.equal(f.forbiddenAdb,0);
 }finally{await f.close();}
});
