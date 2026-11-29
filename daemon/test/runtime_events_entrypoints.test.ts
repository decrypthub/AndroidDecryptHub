import {describeTool} from '../src/operation_registry.ts';
import {applicationResource} from '../src/operation_scope.ts';
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import cp from 'node:child_process';
import {promisify} from 'node:util';
import {existsSync,readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {getOperations,operationsRoot} from '../src/operation_host.ts';
import {initializeOperatorAccess} from '../src/access_context.ts';
import {handleHttp} from '../src/http/router.ts';
import {DATA_DIR} from "../src/host_environment.ts";
import {startDeviceFixture,FakeAdb,jvmManifest,pause} from './device_fixture.ts';

const pkg='com.adh.runtime.fixture';
test('M1E dedicated cursor reads cross production Kotlin RPC, Host HTTP and unchanged CLI without consuming shared events',async t=>{
  if(!existsSync(jvmManifest)){t.skip('build the offline Kotlin fixture; no real device fallback');return;}
  const phone=await startDeviceFixture(),adb=new FakeAdb();adb.add('event-fixture-usb','51',phone);
  const engine=getOperations();initializeOperatorAccess(operationsRoot);
  const devices=new Devices(join(DATA_DIR,'event-devices.json'),new AdbDeviceTransport(adb.run),id=>engine.invalidateResource('device:'+id));setDevicesForTests(devices);
  const server=http.createServer((req,res)=>{handleHttp(req,res).catch(()=>{res.writeHead(500);res.end('{}');});});
  await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+(server.address() as any).port;
  const meta=(resource='host')=>{const s=engine.snapshot(resource);return {expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch};};
  async function rpc(name:string,args:any,consumer='event-reader-a'){
    const response=await fetch(base+'/mcp',{method:'POST',headers:{'Content-Type':'application/json','X-Adh-Client-Id':consumer},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});
    const json=await response.json() as any;return {body:JSON.parse(json.result.content[0].text),isError:json.result.isError===true};
  }
  let peer:any,target:any,withoutEvents:any,resource:string;
  const call=(method:string,params:any,connectionId=peer.connectionId)=>({action:'call',deviceId:peer.deviceId,connectionId,method,params});
  const eventArgs=(afterSeq:any='0',limit:any=1,eventTarget=target,connectionId=peer.connectionId)=>call('agent.events.read',{target:eventTarget,afterSeq,limit},connectionId);
  const intent=async(method:string,params:any,connectionId=peer.connectionId)=>{
    const state=(await rpc('devices',call('device.state',{},connectionId))).body.result;
    return {...call(method,params,connectionId),bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:state.stateRevision,_operation:meta(engine.resource(describeTool('devices',call(method,params,connectionId))))};
  };
  const scopeChange=async(add:boolean)=>{
    const scope=(await rpc('devices',call('scope.get',{}))).body.result;
    const result=(await rpc('devices',await intent('scope.patch',{scopeRevision:scope.scopeRevision,[add?'add':'remove']:[pkg]}))).body;
    assert.equal(result._operation.state,'succeeded');
  };
  try{
    peer=(await rpc('devices',{action:'connect',serial:'event-fixture-usb',transportId:'51',_operation:meta()})).body;assert.equal(peer._operation.state,'succeeded');resource='device:'+peer.deviceId;
    const capabilities=(await rpc('devices',call('device.capabilities',{}))).body.result;
    assert.equal(capabilities.methods['agent.events.read'],'read');assert.equal(capabilities.methods['agent.request.write'],'write','the current Device broker advertises M2 independently of M1 event routes');
    await scopeChange(true);
    const routes=(await rpc('devices',call('agent.routes',{package:pkg}))).body.result.routes;
    assert.equal(routes.length,2);target=routes[0].target;withoutEvents=routes[1].target;
    assert.deepEqual(routes[0].events,{protocol:'adh.events/1',mode:'stateless-cursor',capacity:16,maxPage:8,op:'events_read'});
    assert.equal(routes[1].events,undefined);assert.ok(routes.every((route:any)=>route.writeSupported===false&&route.controller===undefined),'the synthetic M1 Agents do not acquire controller support from the Device broker');
    const adbAfterConnect=adb.commands.length;
    await t.test('two independent MCP consumers and REST reread the same retained native/java records',async()=>{
      const a=(await rpc('devices',eventArgs(),'event-reader-a')).body,b=(await rpc('devices',eventArgs(),'event-reader-b')).body;
      assert.equal(a.ok,true);assert.equal(b.ok,true);assert.deepEqual(a.result.target,target);assert.equal(a.result.readOnly,true);assert.equal(a.result.writeSupported,false);
      const page=a.result.response;assert.equal(page.synthetic,true,'JVM endpoints are explicitly synthetic, not Android/native proof');
      assert.equal(page.schema,'adh.events/1');assert.equal(page.afterSeq,'0');assert.equal(page.nextSeq,'1');assert.equal(page.headSeq,'2');assert.equal(page.oldestSeq,'1');assert.equal(page.more,true);
      assert.deepEqual(page.records,b.result.response.records);assert.deepEqual(page.records.map((row:any)=>[row.seq,row.kind]),[['1','native']]);assert.equal(page.records[0].payload.synthetic,true);
      const next=(await rpc('devices',eventArgs(page.nextSeq,1),'event-reader-a')).body.result.response;assert.equal(next.nextSeq,'2');assert.equal(next.more,false);assert.equal(next.records[0].kind,'java');
      const again=(await rpc('devices',eventArgs(),'event-reader-b')).body.result.response;assert.deepEqual(again.records,page.records,'reader A advancing must not consume reader B history');
      const empty=(await rpc('devices',eventArgs('2',8))).body.result.response;assert.deepEqual(empty.records,[]);assert.equal(empty.nextSeq,'2');
      const response=await fetch(base+'/api/devices',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(eventArgs('0',2))});
      const all=await response.json() as any;assert.equal(response.status,200);assert.deepEqual(all.result.response.records.map((row:any)=>row.seq),['1','2']);assert.deepEqual(all.result.response.gaps,[]);assert.deepEqual(all.result.response.dropped,{busy:'0',overwritten:'0'});
      assert.equal(adb.commands.length,adbAfterConnect);
    });
    await t.test('cursor shape, process generation and extension negotiation fail closed without generic-read fallback',async()=>{
      for(const afterSeq of [0,'00','-1','18446744073709551616'])assert.equal((await rpc('devices',eventArgs(afterSeq))).body.code,'INVALID_ARGUMENT');
      for(const limit of [0,9,1.1,'1'])assert.equal((await rpc('devices',eventArgs('0',limit))).body.code,'INVALID_ARGUMENT');
      const extra=eventArgs();extra.params.release=true;assert.equal((await rpc('devices',extra)).body.code,'INVALID_ARGUMENT');
      assert.equal((await rpc('devices',eventArgs('0',1,{...target,pid:target.pid+3}))).body.code,'TARGET_NOT_FOUND');
      for(const patch of [{deviceId:'00000000-0000-4000-8000-000000000099'},{bootId:'00000000-0000-4000-8000-000000000099'},{uid:target.uid+1},{starttimeTicks:'999'},{process:pkg+':wrong'},{agentInstanceId:'0'.repeat(32)}])assert.equal((await rpc('devices',eventArgs('0',1,{...target,...patch}))).body.code,'TARGET_CHANGED');
      assert.equal((await rpc('devices',eventArgs('0',1,withoutEvents))).body.code,'UNSUPPORTED_AGENT_OPERATION');
      assert.equal((await rpc('devices',call('agent.request.read',{target,op:'events_read',args:{afterSeq:'0',limit:1}}))).body.code,'UNSUPPORTED_AGENT_OPERATION');
      for(const afterSeq of ['3','18446744073709551615']){
        const future=await rpc('devices',eventArgs(afterSeq));assert.equal(future.isError,true);assert.equal(future.body.ok,false);assert.equal(future.body.code,'FUTURE_CURSOR');assert.equal(future.body.result.response.ok,false);assert.equal(future.body.result.response.error,'FUTURE_CURSOR');assert.equal(Object.hasOwn(future.body.result.response,'schema'),false);
      }
      assert.equal(adb.commands.length,adbAfterConnect);
    });
    await t.test('original Python CLI clients reread independently, persist pages and return nonzero for future cursors',async cliTest=>{
      const cliSource=process.env.ADH_CLI_SOURCE||resolve('../..','adh-cli','src');
      if(!existsSync(join(cliSource,'adh','__init__.py'))){cliTest.skip('set ADH_CLI_SOURCE to test the actual unchanged CLI');return;}
      const execute=promisify(cp.execFile),env={...process.env,PYTHONPATH:cliSource,PYTHONIOENCODING:'utf-8'};
      try{await execute('python',['--version'],{windowsHide:true,timeout:5000});}catch(error){if((error as any).code==='ENOENT'){cliTest.skip('Python unavailable');return;}throw error;}
      const cli=async(command:string,args:string[],consumer:string)=>execute('python',['-m','adh',command,...args,'--endpoint',base],{env:{...env,ADH_CONFIG_PATH:join(DATA_DIR,'event-cli-'+consumer+'.json')},timeout:15000,windowsHide:true});
      const argument=JSON.stringify(eventArgs());
      const a=await cli('call',['devices','--arguments',argument,'--json'],'a'),b=await cli('call',['devices','--arguments',argument,'--json'],'b');
      const decode=(stdout:any)=>JSON.parse(JSON.parse(String(stdout)).result.content[0].text);
      assert.deepEqual(decode(a.stdout).result.response.records,decode(b.stdout).result.response.records);assert.equal(decode(a.stdout).result.response.synthetic,true);
      const run=await cli('run',['devices','--arguments',argument,'--idempotency-key','m1e-event-page-fixture','--json'],'a');const operation=JSON.parse(String(run.stdout)).operation;
      for(let n=0;n<200&&!engine.getOperation(operation.id).settled;n++)await pause(5);
      const persisted=engine.getOperation(operation.id,true);assert.equal(persisted.state,'succeeded');assert.equal(persisted.mode,'read');assert.equal(persisted.resource,applicationResource(peer.deviceId,pkg));assert.deepEqual(JSON.parse(readFileSync(persisted.resultFile,'utf8')),persisted.result);
      const retrieved=await cli('tasks',['get',operation.id,'--include-result','--json'],'b');assert.deepEqual(JSON.parse(String(retrieved.stdout)).operation.result.result.response.records,decode(a.stdout).result.response.records);
      let rejected:any;try{await cli('call',['devices','--arguments',JSON.stringify(eventArgs('3')),'--json'],'b');assert.fail('CLI must not report a future cursor as success');}catch(error){rejected=error;}
      assert.equal(rejected.code,1);assert.equal(decode(rejected.stdout).code,'FUTURE_CURSOR');assert.equal(decode(rejected.stdout).result.response.error,'FUTURE_CURSOR');
      assert.equal(adb.commands.length,adbAfterConnect);cliTest.diagnostic('CLI A/B call/run/tasks get exited 0; future cursor call exited 1 with FUTURE_CURSOR; synthetic JVM event page persisted and reopened');
    });
    await t.test('each event read rechecks target scope; LAN read-only grants use the same dedicated method',async()=>{
      await scopeChange(false);assert.equal((await rpc('devices',eventArgs())).body.code,'TARGET_DENIED');await scopeChange(true);
      const configured=(await rpc('devices',await intent('lan.configure',{enabled:true,address:'127.0.0.1',port:0}))).body;assert.equal(configured._operation.state,'succeeded');
      const state=(await rpc('devices',call('device.state',{}))).body.result;
      assert.equal((await rpc('devices',{action:'pair',deviceId:peer.deviceId,connectionId:peer.connectionId,bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:state.stateRevision,permissions:['read'],_operation:meta(resource)})).body._operation.state,'succeeded');
      const lan=(await rpc('devices',{action:'connect',transport:'lan',deviceId:peer.deviceId,address:'127.0.0.1',port:configured.result.result.port,_operation:meta(resource)})).body;assert.equal(lan._operation.state,'succeeded');
      const read=(await rpc('devices',eventArgs('0',1,target,lan.connectionId))).body;assert.equal(read.ok,true);assert.equal(read.result.response.records[0].seq,'1');
      assert.equal((await rpc('devices',call('agent.request.write',{target,op:'events_read',args:{}},lan.connectionId))).body.code,'CONTROL_REQUIRED');
      const write=(await rpc('devices',await intent('agent.request.write',{target,handle:'a'.repeat(64),op:'write',args:{addr:'1000',hex:'41'}},lan.connectionId))).body;
      assert.ok(devices.connectionFor({deviceId:peer.deviceId,connectionId:lan.connectionId}).peer.capabilities.deniedMethods.includes('agent.request.write'),'read-only LAN explicitly denies the Device broker M2 method');
      assert.equal(write.code,'PERMISSION_DENIED');assert.equal(write._operation.state,'failed');assert.equal(write._operation.mayHaveExecuted,false,'grant denial precedes Agent/handle negotiation');assert.equal(adb.commands.length,adbAfterConnect);
    });
    const tools=await (await fetch(base+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/list'})})).json() as any;
    const schema=tools.result.tools.find((row:any)=>row.name==='devices').inputSchema;
    assert.equal(schema.properties.params.properties.limit,undefined,'event limit must not cap other device methods such as applications.list');
    const eventSchema=schema.allOf.find((row:any)=>row.if.properties.method.const==='agent.events.read').then.properties.params;
    assert.equal(eventSchema.additionalProperties,false);assert.equal(eventSchema.properties.limit.maximum,8);assert.deepEqual(eventSchema.required,['target','afterSeq','limit']);
  }finally{devices.close();await new Promise<void>(r=>server.close(()=>r()));engine.close();await adb.close();await phone.close();}
});
