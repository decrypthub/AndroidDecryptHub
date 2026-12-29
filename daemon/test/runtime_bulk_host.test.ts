import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Duplex} from 'node:stream';
import http from 'node:http';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport,type AdbConnection} from '../src/transport/adb_device.ts';
import {DEVICE_PROTOCOL,DeviceRpcClient,deviceFrame,type RuntimeAgentTarget} from '../src/device_protocol.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {refreshRuntimeSessions,forgetRuntimeController,readRuntimeOwnedBulk} from '../src/runtime_gateway.ts';
import {sendCmd, recordRuntimeTrace} from "../src/runtime_commands.ts";
import {dumpRegion, downloadRuntimeFile} from "../src/artifact_service.ts";
import {inventoryUnpack} from "../src/dump_service.ts";
import {runUnpackBundle} from "../src/unpack_service.ts";
import {handleHttp} from '../src/http/router.ts';
import {sessions} from "../src/session_store.ts";
import {dumps} from "../src/artifact_store.ts";
import {DATA_DIR} from "../src/host_environment.ts";
import {executeManaged,getOperations,targetResource} from '../src/operation_host.ts';
import {describeHttp} from '../src/operation_registry.ts';
import {queryTrace} from '../src/trace_store.ts';
import {readDeviceFile} from '../src/fs_browse.ts';
import {describeTool} from '../src/operation_registry.ts';

const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:'d'.repeat(32),package:'com.adh.bulkfixture',process:'com.adh.bulkfixture',pid:31,uid:10001,starttimeTicks:'555'};

test('production memory/file/trace workflows stream independent bulk to verified Host artifacts without replaying effects',async()=>{
  const root=mkdtempSync(join(tmpdir(),'adh-bulk-host-')),controlFrames:any[]=[],dataFrames:any[]=[];
  const bytes=Buffer.alloc(160001);for(let n=0;n<bytes.length;n++)bytes[n]=(n*17+31)%251;
  const expectedHash=createHash('sha256').update(bytes).digest('hex'),transferId='b'.repeat(64);
  const insns=Array.from({length:300},(_,seq)=>({seq,addr:(0x1000+seq*4).toString(16),text:'add x0, x0, #1'}));
  const methods={'agent.routes':'read','device.state':'read','agent.request.read':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.controller.renew':'write','agent.request.write':'write','agent.bulk.authorize':'read','agent.bulk.read':'read'};
  const controller={protocol:'adh.controller/1',controlledOps:['bulk_prepare','bulk_release','qbdi_trace','qbdi_read','art_dexfiles'],controlledReadPredicates:{qbdi_read:{release:false}}};
  let revision=0,connections=0,adb=0,expireOnce=true,corruptFile=false,held:(()=>void)|undefined,holdMemory=false;
  const response=(value:any)=>({target,response:{t:'cmdResult',id:'runtime-fixture-id',ok:true,...value}});
  function makeConnection(data:boolean):AdbConnection{
    let stream:Duplex;
    stream=new Duplex({read(){},write(buffer,_encoding,done){
      const f=JSON.parse(buffer.subarray(4).toString());(data?dataFrames:controlFrames).push(f);done();
      const reply=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
      if(!data){
        if(f.method==='agent.routes')reply({routes:[{target,readOps:['ping','read','maps','list_dir','read_file'],controller,bulk:{protocol:'adh.bulk/1',sources:['memory','file','trace']},limits:{maxRequestBytes:65536}}]});
        else if(f.method==='device.state')reply({stateRevision:revision});
        else if(f.method==='agent.request.read')reply(response(f.params.op==='maps'?{op:'maps',regions:[{start:'1000',end:'2000',perms:'r-xp',offset:'0',dev:'00:00',inode:1,path:'/data/app/'+target.package+'-fixture/lib/arm64/libfixture.so'}]}:{op:f.params.op,pong:true}));
        else if(f.method==='agent.controller.status')reply(response({controller:{controllerVersion:'0',resourceVersion:'0',state:'unowned'}}));
        else if(f.method==='agent.controller.claim')reply({state:'succeeded',stateRevision:++revision,result:response({controller:{handle:'a'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})});
        else if(f.method==='agent.bulk.authorize')reply({target,dataTicket:'e'.repeat(64),expiresInMs:30000,maxBytes:16777216});
        else if(f.method==='agent.request.write'){
          let result:any;
          if(f.params.op==='bulk_prepare')result={op:'bulk_prepare',source:'file',transferId,size:String(bytes.length),inode:'17',device:'23',expiresInMs:120000,maxChunkBytes:65536};
          else if(f.params.op==='bulk_release')result={op:'bulk_release',released:true};
          else if(f.params.op==='qbdi_trace'){assert.equal(f.params.args.paged,'true');result={op:'qbdi_trace',traceId:7,count:insns.length,complete:true};}
          else if(f.params.op==='qbdi_read'){assert.equal(f.params.args.release,'true');result={op:'qbdi_read',released:true};}
          else if(f.params.op==='art_dexfiles')result={op:'art_dexfiles',dexfiles:[]};
          else throw Error('unexpected controlled operation '+f.params.op);
          reply({state:'succeeded',stateRevision:++revision,result:response({operation:{state:'succeeded',response:{ok:true,...result}}})});
        }else throw Error('unexpected CONTROL method '+f.method);
      }else{
        assert.equal(f.method,'agent.bulk.read');assert.equal(f.meta,undefined);
        const p=f.params;assert.deepEqual(p.target,target);
        if(p.source==='memory'){
          const start=Number(BigInt('0x'+p.addr))-0x1000,body=bytes.subarray(start,start+p.size);
          const emit=()=>reply(response({op:'bulk_read',source:'memory',b64:body.toString('base64'),read:body.length,complete:body.length===p.size,consistency:'live-nonatomic'}));
          if(holdMemory){holdMemory=false;held=emit;}else emit();
        }else if(p.source==='file'){
          assert.equal(p.dataTicket,'e'.repeat(64));assert.equal(p.transferId,transferId);
          if(expireOnce&&p.offset==='65536'){expireOnce=false;queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:false,error:{code:'DATA_BUDGET_EXHAUSTED',message:'fixture ticket byte budget'}})));return;}
          const offset=Number(p.offset),body=bytes.subarray(offset,offset+p.size);
          reply(response({op:'bulk_read',source:'file',transferId,offset:p.offset,nextOffset:String(offset+body.length),totalBytes:String(bytes.length+(corruptFile?1:0)),read:body.length,b64:body.toString('base64'),complete:true,eof:offset+body.length===bytes.length}));
        }else if(p.source==='trace'){
          const offset=Number(p.offset),page=insns.slice(offset,offset+p.limit);
          reply(response({op:'bulk_read',source:'trace',traceId:'7',offset:p.offset,nextOffset:String(offset+page.length),total:String(insns.length),insns:page,complete:offset+page.length===insns.length}));
        }else throw Error('unexpected DATA source '+p.source);
      }
    }});
    const rpc=new DeviceRpcClient(stream);
    return{id:data?'bulk-data':'bulk-control',transport:'adb',serial:'fixture-bulk-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000003',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  }
  const base=makeConnection(false),adapter=new AdbDeviceTransport(async()=>{adb++;throw Error('forbidden ADB business fallback');});
  adapter.connect=async()=>++connections===1?base:makeConnection(true);
  const devices=new Devices(join(root,'devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);
  let sid='';
  try{
    const [session]=await refreshRuntimeSessions(target.package,base);sid=session.sessionId;
    const execute=async<T>(name:string,fn:()=>Promise<T>)=>{const s=getOperations().snapshot(targetResource(sid));return executeManaged({name,mode:'write',session:sid},{session:sid,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch}},{role:'ai',id:'bulk-fixture-ai',source:'test'},fn);};
    const memory=await dumpRegion(sid,'1000',bytes.length,'fixture-memory');
    assert.equal(memory.meta.sha256,expectedHash);assert.equal(memory.meta.size,bytes.length);assert.equal(memory.meta.complete,true);assert.match(memory.meta.note,/live-nonatomic/);assert.deepEqual(readFileSync(memory.meta.path),bytes);
    assert.equal(dataFrames.filter(f=>f.params.source==='memory').length,3);assert.ok(dataFrames.every(f=>f.params.size===undefined||f.params.size<=65536));
    holdMemory=true;const pending=sendCmd(sid,'read',{addr:'1000',size:1});
    while(!held)await new Promise(resolve=>setTimeout(resolve,1));
    const pong=await Promise.race([sendCmd(sid,'ping'),new Promise<never>((_r,reject)=>setTimeout(()=>reject(Error('slow DATA blocked CONTROL')),250))]);
    assert.equal(pong.pong,true);held();assert.equal((await pending).read,1);
    const server=http.createServer((req,res)=>{handleHttp(req,res).catch(error=>{res.writeHead(500);res.end(JSON.stringify({error:String(error)}));});});await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
    try{
      const result=await fetch('http://127.0.0.1:'+(server.address()as import('node:net').AddressInfo).port+'/api/unpack/inventory?session='+sid,{headers:{'x-adh-device-id':target.deviceId,'x-adh-connection-id':base.id,'x-adh-package':target.package}}),body=await result.json()as any;
      assert.equal(result.status,200);assert.equal(body.loaded[0].name,'libfixture.so');assert.equal(body.dexProbe.state,'not-requested');assert.equal(body.dexProbe.requiresWrite,true);assert.equal(body.dexes.length,0);
      assert.equal(controlFrames.filter(f=>f.method==='agent.controller.claim'||f.method==='agent.request.write').length,0,'readonly SO GET cannot claim a controller or invoke ART');
      await assert.rejects(()=>inventoryUnpack(sid,{probeDex:true}),(error:any)=>error.code==='OPERATION_REQUIRED');
    }finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
    assert.equal(describeTool('fs_read',{session:sid}).mode,'read');assert.equal(describeTool('fs_read',{session:sid,mode:'artifact'}).mode,'write');
    const file=await execute('fs_read',()=>readDeviceFile(sid,'/data/user/0/'+target.package+'/files/sample.bin',{mode:'artifact',includeText:true,includeBase64:true}));
    assert.equal(file.artifact.sha256,expectedHash);assert.equal(file.artifact.released,true);assert.equal(file.artifact.complete,true);assert.equal(file.size,bytes.length);assert.equal(file.lineCountComplete,false);assert.equal(file.b64,undefined);assert.match(file.base64Omitted,/Host artifact/);assert.ok(JSON.stringify(file).length<8192);
    assert.equal(controlFrames.filter(f=>f.method==='agent.request.write'&&f.params.op==='bulk_prepare').length,1);
    assert.equal(controlFrames.filter(f=>f.method==='agent.request.write'&&f.params.op==='bulk_release').length,1);
    assert.equal(controlFrames.filter(f=>f.method==='agent.bulk.authorize').length,2,'budget expiry renews only the read ticket, not prepare');
    assert.equal(dataFrames.filter(f=>f.params.source==='file'&&f.params.offset==='65536').length,2);
    const receipt=await execute('trace_session',()=>recordRuntimeTrace(sid,{addr:'0x1000',capacity:1000,timeMs:1000}));
    assert.equal(receipt.recorded,300);assert.equal(receipt.transportComplete,true);assert.equal(receipt.released,true);assert.equal(receipt.insns,undefined);assert.ok(JSON.stringify(receipt).length<8192);
    const trace=await queryTrace(DATA_DIR,receipt.id,{afterSeq:127,limit:2});assert.equal(trace.rows[0].seq,128);assert.equal(trace.rows[1].seq,129);
    const traceBytes=readFileSync(join(DATA_DIR,'traces',receipt.id+'.jsonl'));assert.equal(createHash('sha256').update(traceBytes).digest('hex'),receipt.sha256);
    assert.equal(dataFrames.filter(f=>f.params.source==='trace').length,3);assert.equal(controlFrames.filter(f=>f.method==='agent.request.write'&&f.params.op==='qbdi_trace').length,1);
    assert.equal(controlFrames.filter(f=>f.method==='agent.request.write'&&f.params.op==='qbdi_read').length,1,'trace release remains one controlled effect');
    const unpack=await execute('unpack_package',()=>runUnpackBundle({package:target.package,session:sid,launch:false}));
    assert.equal(controlFrames.filter(f=>f.method==='agent.request.write'&&f.params.op==='art_dexfiles').length,1,'the existing explicit one-click WRITE still reaches the real controller DEX probe once');
    assert.equal(unpack.ok,false);assert.ok(unpack.processes.some((p:any)=>String(p.error).includes('no loaded DexFile')),'empty synthetic DEX fixture is reported honestly, not rejected as missing Host operation ownership');
    assert.equal(describeHttp('/api/trace/qbdi','GET',{session:sid}).mode,'write','GET does not disguise an active trace invocation');
    corruptFile=true;const broken=await execute('fs-bulk-corrupt',()=>downloadRuntimeFile(sid,'/changed.bin'));
    assert.equal(broken.ok,false);assert.equal(controlFrames.filter(f=>f.method==='agent.request.write'&&f.params.op==='bulk_release').length,2,'read validation failure still releases its exact prepared resource');
    assert.equal(readdirSync(join(memory.meta.path,'..')).some(name=>name.endsWith('.partial')),false);
    assert.equal(adb,0);assert.equal(connections,2);assert.equal(devices.connectionFor({deviceId:target.deviceId}),base);
    await assert.rejects(()=>readRuntimeOwnedBulk(sid,'trace','7',{offset:'0',limit:129}),(e:any)=>e.code==='INVALID_ARGUMENT');
  }finally{forgetRuntimeController(sid);sessions.delete(sid);dumps.delete(expectedHash);await devices.closeAll();devices.close();rmSync(root,{recursive:true,force:true});}
});

test('device-runtime trace bulk natively streams format:"bin" edge/compact pages at high page limits',async()=>{
  const root=mkdtempSync(join(tmpdir(),'adh-bulk-trace-bin-')),dataFrames:any[]=[];
  const totalEdges=2000;
  const methods={'agent.routes':'read','device.state':'read','agent.request.read':'read','agent.controller.status':'read','agent.controller.claim':'write','agent.controller.renew':'write','agent.request.write':'write','agent.bulk.authorize':'read','agent.bulk.read':'read'};
  const controller={protocol:'adh.controller/1',controlledOps:['qbdi_trace','qbdi_read'],controlledReadPredicates:{qbdi_read:{release:false}}};
  let revision=0,connections=0;
  const response=(value:any)=>({target,response:{t:'cmdResult',id:'runtime-bin-fixture',ok:true,...value}});
  function makeConnection(data:boolean):AdbConnection{
    let stream:Duplex;
    stream=new Duplex({read(){},write(buffer,_encoding,done){
      const f=JSON.parse(buffer.subarray(4).toString());if(data)dataFrames.push(f);done();
      const reply=(result:any)=>queueMicrotask(()=>stream.push(deviceFrame({protocol:DEVICE_PROTOCOL,id:f.id,ok:true,result})));
      if(!data){
        if(f.method==='agent.routes')reply({routes:[{target,readOps:['ping'],controller,bulk:{protocol:'adh.bulk/1',sources:['memory','file','trace']},limits:{maxRequestBytes:65536}}]});
        else if(f.method==='device.state')reply({stateRevision:revision});
        else if(f.method==='agent.controller.status')reply(response({controller:{controllerVersion:'0',resourceVersion:'0',state:'unowned'}}));
        else if(f.method==='agent.controller.claim')reply({state:'succeeded',stateRevision:++revision,result:response({controller:{handle:'a'.repeat(64),epoch:'1',controllerVersion:'1',renewalVersion:'0',expiresInMs:60000}})});
        else if(f.method==='agent.bulk.authorize')reply({target,dataTicket:'c'.repeat(64),expiresInMs:30000,maxBytes:16777216});
        else if(f.method==='agent.request.write'){
          const op=f.params.op;
          const result=op==='qbdi_trace'
            ? {op:'qbdi_trace',traceId:11,mode:'edge',binaryRead:true,count:totalEdges,complete:true}
            : {op:'qbdi_read',released:true};
          reply({state:'succeeded',stateRevision:++revision,result:response({operation:{state:'succeeded',response:{ok:true,...result}}})});
        }else throw Error('unexpected CONTROL '+f.method);
      }else{
        const p=f.params;assert.equal(p.source,'trace');assert.equal(p.format,'bin');assert.equal(p.limit,1536);
        const off=Number(p.offset),cnt=Math.min(p.limit,totalEdges-off);
        const raw=Buffer.alloc(cnt*24);
        for(let i=0;i<cnt;i++){
          const idx=off+i;
          raw.writeBigUInt64LE(BigInt(idx*10),i*24);
          raw.writeBigUInt64LE(0x700029b44n,i*24+8);
          raw.writeBigUInt64LE(0x700029c40n+BigInt((idx%4)*0x40),i*24+16);
        }
        reply(response({op:'bulk_read',source:'trace',traceId:'11',mode:'edge',format:'bin',recordBytes:24,offset:String(off),nextOffset:String(off+cnt),total:String(totalEdges),count:cnt,dataB64:raw.toString('base64')}));
      }
    }});
    const rpc=new DeviceRpcClient(stream);
    return{id:data?'bin-data':'bin-control',transport:'adb',serial:'fixture-bin-phone',port:0,peer:{protocol:DEVICE_PROTOCOL,...target,daemonInstanceId:'00000000-0000-4000-8000-000000000004',identityFingerprint:'f'.repeat(64),info:{},capabilities:{methods}},rpc,close:async()=>{rpc.close();return{removed:true,confirmed:true};}};
  }
  const base=makeConnection(false),adapter=new AdbDeviceTransport(async()=>{throw Error('no adb fallback');});
  adapter.connect=async()=>++connections===1?base:makeConnection(true);
  const devices=new Devices(join(root,'devices.json'),adapter);await devices.connect(base.serial);setDevicesForTests(devices);
  let sid='';
  try{
    const [session]=await refreshRuntimeSessions(target.package,base);sid=session.sessionId;
    const s=getOperations().snapshot(targetResource(sid));
    const receipt=await executeManaged({name:'trace_session',mode:'write',session:sid},{session:sid,_operation:{expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch}},{role:'ai',id:'bin-fixture-ai',source:'test'},()=>recordRuntimeTrace(sid,{addr:'0x1000',mode:'edge',capacity:5000,timeMs:1000}));
    assert.equal(receipt.binaryDrained,true);
    assert.equal(receipt.complete,true);
    assert.equal(receipt.recorded,totalEdges);
    assert.equal(dataFrames.length,2,'2000 edges drain in just 2 binary bulk RPCs (1536 + 464)');
    const q=await queryTrace(DATA_DIR,receipt.id,{afterSeq:19980,limit:5});
    assert.equal(q.rows.length,1);
    assert.equal(q.rows[0].from,'0x700029b44');
    assert.equal(q.rows[0].to,'0x700029d00');
    await assert.rejects(()=>readRuntimeOwnedBulk(sid,'trace','11',{offset:'0',limit:4097,format:'bin'}),(e:any)=>e.code==='INVALID_ARGUMENT');
    await assert.rejects(()=>readRuntimeOwnedBulk(sid,'trace','11',{offset:'0',limit:16,format:'xml'}),(e:any)=>e.code==='INVALID_ARGUMENT');
  }finally{forgetRuntimeController(sid);sessions.delete(sid);await devices.closeAll();devices.close();rmSync(root,{recursive:true,force:true});}
});

after(()=>{getOperations().close();});
