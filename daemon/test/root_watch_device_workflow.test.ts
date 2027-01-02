import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient,deviceFrame,type RuntimeAgentTarget} from '../src/device_protocol.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {refreshRuntimeSessions,forgetRuntimeController} from '../src/runtime_gateway.ts';
import {sessions} from "../src/session_store.ts";
import {DATA_DIR} from "../src/host_environment.ts";
import {executeManaged,getOperations} from '../src/operation_host.ts';
import {describeTool} from '../src/operation_registry.ts';
import {prepareRootWatch,startRootWatch,readRootWatch,stopRootWatch,rootWatchStatus} from '../src/root_watch.ts';

const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:'c'.repeat(32),package:'com.adh.rootwatchfixture',process:'com.adh.rootwatchfixture',pid:71,uid:10001,starttimeTicks:'765'};

test('real RootWatch Host workflow shares its controller, fsyncs independent DATA before advancing, renews only tickets and never generation-fails over',async()=>{
  const root=fs.mkdtempSync(join(tmpdir(),'adh-rootwatch-host-')),frames:{plane:string;frame:any}[]=[],ids=['11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222'];
  const states=new Map<string,{stopped:boolean}>(),synced=new Map<string,number>(),fds=new Map<number,string>();
  const methods={'agent.routes':'read','device.state':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.controller.renew':'write','rootWatch.prepare':'write','rootWatch.start':'write','rootWatch.stop':'write','rootWatch.authorize':'read','rootWatch.read':'read'};
  const original={openSync:fs.openSync,closeSync:fs.closeSync,fsyncSync:fs.fsyncSync};
  fs.openSync=function(path,...args){const fd=original.openSync.call(fs,path,...args);fds.set(fd,String(path));return fd;} as typeof fs.openSync;
  fs.closeSync=function(fd){fds.delete(fd);return original.closeSync.call(fs,fd);};
  fs.fsyncSync=function(fd){original.fsyncSync.call(fs,fd);const path=fds.get(fd);if(path?.endsWith('.jsonl')){const lines=fs.readFileSync(path,'utf8').trim().split('\n').filter(Boolean);synced.set(path,lines.length?JSON.parse(lines.at(-1)!).seq:0);}};syncBuiltinESMExports();
  let revision=0,startCount=0,tickets=0,expireOnce=true,connections=0,adb=0,heldSecondData=false;
  const raw=(seq:number)=>({seq,ip:'0x'+(0x2000+seq*4).toString(16),tid:71,regs:['0x1001','0x0'],chain:['0x3000'],stack:{addr:'0x1000',requested:8,got:8,hex:'0065660000000000'},mem:[{spec:'x0:2',addr:'0x1001',hex:'2020'}]});
  function connection(plane:'control'|'data'|'replacement'):AdbConnection{
    let stream:Duplex;
    stream=new Duplex({read(){},write(buffer,_encoding,done){
      const f=JSON.parse(buffer.subarray(4).toString());frames.push({plane,frame:f});done();
      const emit=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
      const runtime=(value:any)=>({target,response:{t:'cmdResult',id:'rootwatch-runtime',ok:true,...value}});
      const write=(value:any)=>emit({state:'succeeded',stateRevision:++revision,result:value});
      if(plane==='replacement')throw Error('a pinned RootWatch must never use a replacement authenticated generation');
      if(plane==='data'){
        assert.equal(f.method,'rootWatch.read');assert.equal(f.meta,undefined);const p=f.params,id=p.id;
        assert.ok(['e'.repeat(64),'f'.repeat(64)].includes(p.ticket));assert.equal(p.dataTicket,undefined);assert.ok(p.limit<=8);
        const file=join(root,'root-watch',id+'.jsonl');assert.ok((synced.get(file)??0)>=p.afterSeq,'DATA cursor can advance only after the raw PC artifact fsync');
        if(id===ids[1]){heldSecondData=true;return;}
        if(expireOnce){expireOnce=false;queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:false,error:{code:'DATA_TICKET_EXPIRED',message:'fixture expired read ticket'}})));return;}
        const events=p.afterSeq<2?[raw(p.afterSeq+1)]:[],nextSeq=events.at(-1)?.seq??p.afterSeq,stopped=states.get(id)!.stopped;
        emit({id,events,nextSeq,hasMore:nextSeq<2,running:!stopped,complete:stopped&&nextSeq===2});return;
      }
      if(f.method==='agent.routes')emit({routes:[{target,readOps:[],controller:{protocol:'adh.controller/1',controlledOps:[]}}]});
      else if(f.method==='device.state')emit({stateRevision:revision});
      else if(f.method==='agent.controller.status')emit(runtime({controller:{controllerVersion:'0',resourceVersion:'0'}}));
      else if(f.method==='agent.controller.claim')write(runtime({controller:{handle:'a'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}}));
      else if(f.method==='rootWatch.prepare')write({ready:true,sha256:'d'.repeat(64),selfTest:{complete:true,samples:2}});
      else if(f.method==='rootWatch.start'){
        assert.equal(f.params.handle,'a'.repeat(64));assert.deepEqual(f.params.target,target);assert.equal(f.params.spec.tid,71);assert.equal(f.params.spec.addr,'0x1000');
        const id=ids[startCount++];states.set(id,{stopped:false});write({id,target,running:true,complete:false});
      }else if(f.method==='rootWatch.authorize'){tickets++;emit({dataTicket:(tickets===1?'e':'f').repeat(64),expiresInMs:30000,maxBytes:16777216});}
      else if(f.method==='rootWatch.stop'){assert.deepEqual(Object.keys(f.params),['id']);states.get(f.params.id)!.stopped=true;write({id:f.params.id,running:false});}
      else throw Error('unexpected RootWatch CONTROL method '+f.method);
    }});
    const rpc=new DeviceRpcClient(stream);
    return{id:'rootwatch-'+plane,transport:'adb',serial:'rootwatch-fixture-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,...(plane==='replacement'?{bootId:'00000000-0000-4000-8000-000000000009'}:{}),daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'b'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  }
  const base=connection('control'),adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('forbidden RootWatch ADB fallback');});
  adapter.connect=async()=>++connections===1?base:connection(connections===2?'data':'replacement');
  const devices=new Devices(join(root,'devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);let sid='';
  try{
    const [session]=await refreshRuntimeSessions(target.package,base);sid=session.sessionId;
    const execute=(args:Record<string,any>,fn:()=>Promise<any>)=>{const spec=describeTool('root_watch',args),resource=getOperations().resource(spec),s=getOperations().snapshot(resource);return executeManaged(spec,{...args,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch}},{role:'ai',id:'rootwatch-fixture',source:'test'},fn);};
    const prepared=await execute({action:'prepare'},()=>prepareRootWatch(base.serial));assert.equal(prepared.ready,true);
    const args={action:'start',session:sid,tid:71,addr:'0x1000',width:8,durationMs:1000,maxEvents:8,stackBytes:8};
    const started=await execute(args,()=>startRootWatch(session,args,root));assert.equal(started.id,ids[0]);assert.equal(started.via,'device');
    const first=await readRootWatch(started.id,{afterSeq:0,limit:1,registers:true,stackSize:4});assert.equal(first.events[0].seq,1);assert.deepEqual(first.events[0].regs,['0x1001','0x0']);assert.equal(first.events[0].mem[0].hex,'6566');assert.equal(first.events[0].mem[0].source,'kernel-stack-sample');assert.equal(first.events[0].mem[0].snapshotConsistent,true);
    // Wave-7C: limit > 32 clamps cleanly to 32 with limitClamped metadata instead of throwing INVALID_ARGUMENT
    const clamped:any=await readRootWatch(started.id,{afterSeq:0,limit:96});assert.equal(clamped.limitClamped,true);assert.equal(clamped.requestedLimit,96);assert.equal(clamped.appliedLimit,32);assert.match(String(clamped.hint),/clamped requested limit=96 to 32/);
    await assert.rejects(()=>readRootWatch(started.id,{afterSeq:0,limit:0}),(e:any)=>e?.code==='INVALID_ARGUMENT');
    await readRootWatch(started.id,{afterSeq:1,limit:1});assert.equal(synced.get(started.output),2);
    assert.equal(frames.filter(row=>row.frame.method==='rootWatch.start').length,1);assert.equal(frames.filter(row=>row.frame.method==='rootWatch.prepare').length,1);assert.equal(tickets,2,'expired ticket renews only the READ authorization');
    const stopped=await execute({action:'stop',id:started.id},()=>stopRootWatch(started.id));assert.equal(stopped.running,false);assert.equal(stopped.complete,true);assert.equal(stopped.committedSeq,2);
    const rawBytes=fs.readFileSync(started.output),rawEvents=rawBytes.toString('utf8').trim().split('\n').map(line=>JSON.parse(line));assert.equal(rawEvents.length,2);assert.equal(rawEvents[0].mem[0].hex,'2020','Host projection never rewrites raw kernel evidence');
    assert.equal(createHash('sha256').update(rawBytes).digest('hex'),stopped.sha256);const provenance=JSON.parse(fs.readFileSync(started.output+'.provenance.json','utf8'));assert.equal(provenance.sha256,stopped.sha256);assert.equal(provenance.complete,true);assert.equal(provenance.committedSeq,2);
    const second=await execute(args,()=>startRootWatch(session,args,root));while(!heldSecondData)await new Promise(r=>setTimeout(r,1));
    base.rpc.close();await new Promise(r=>setTimeout(r,5));await devices.connect(base.serial);const replacement=devices.connectionFor({deviceId:target.deviceId});assert.equal(replacement.id,'rootwatch-replacement');
    const incomplete=await rootWatchStatus(second.id);assert.equal(incomplete.complete,false);assert.equal(incomplete.committedSeq,0);assert.ok(incomplete.archiveError);assert.equal(fs.readFileSync(second.output,'utf8'),'');
    const deniedStop=await execute({action:'stop',id:second.id},()=>stopRootWatch(second.id));assert.equal(deniedStop.ok,false);assert.equal(deniedStop.code,'DEVICE_OFFLINE');assert.equal(deniedStop._operation.mayHaveExecuted,false);
    assert.equal(frames.filter(row=>row.plane==='replacement').length,0);assert.equal(frames.filter(row=>row.frame.method==='agent.controller.claim').length,1);assert.equal(frames.filter(row=>row.frame.method==='rootWatch.start').length,2);assert.equal(frames.filter(row=>row.frame.method==='rootWatch.stop').length,1);assert.equal(adb,0);
    const operation=getOperations().getOperation(started._operation.id);assert.ok(operation.effects.some(effect=>effect.action==='rootWatch.start'&&effect.runtimeTarget?.agentInstanceId===target.agentInstanceId&&effect.deviceOperationId?.startsWith(operation.id+'-d')),'owned root collector uses the same recorded Host child effect provenance');
  }finally{forgetRuntimeController(sid);sessions.delete(sid);await devices.closeAll();devices.close();getOperations().close();Object.assign(fs,original);syncBuiltinESMExports();fs.rmSync(root,{recursive:true,force:true});}
});
