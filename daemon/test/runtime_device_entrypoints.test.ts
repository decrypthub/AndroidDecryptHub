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
test('M1 runtime reads are reachable through production Kotlin codec, Host MCP/REST and the unchanged Python CLI',async t=>{
  if(!existsSync(jvmManifest)){t.skip('build the offline Kotlin fixture; never use a real device fallback');return;}
  const phone=await startDeviceFixture(),adb=new FakeAdb();adb.add('runtime-usb','41',phone);
  const engine=getOperations();initializeOperatorAccess(operationsRoot);
  const devices=new Devices(join(DATA_DIR,'runtime-devices.json'),new AdbDeviceTransport(adb.run),id=>engine.invalidateResource('device:'+id));setDevicesForTests(devices);
  // Deliberately do not start index.ts: its USB bootstrap/reverse workers are not an isolated HTTP fixture.
  const server=http.createServer((req,res)=>{handleHttp(req,res).catch(()=>{res.writeHead(500);res.end('{}');});});
  await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+(server.address() as any).port;
  const meta=(resource='host')=>{const s=engine.snapshot(resource);return {expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch};};
  async function rpc(name:string,args:any){
    const response=await fetch(base+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});
    const json=await response.json() as any;return {body:JSON.parse(json.result.content[0].text),isError:json.result.isError===true};
  }
  let peer:any,target:any,resource:string;
  const call=(method:string,params:any,connectionId=peer.connectionId)=>({action:'call',deviceId:peer.deviceId,connectionId,method,params});
  const intent=async(method:string,params:any,connectionId=peer.connectionId)=>{
    const state=(await rpc('devices',call('device.state',{},connectionId))).body.result;
    return {...call(method,params,connectionId),bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:state.stateRevision,_operation:meta(engine.resource(describeTool('devices',call(method,params,connectionId))))};
  };
  try{
    peer=(await rpc('devices',{action:'connect',serial:'runtime-usb',transportId:'41',_operation:meta()})).body;assert.equal(peer._operation.state,'succeeded');resource='device:'+peer.deviceId;
    const caps=(await rpc('devices',call('device.capabilities',{}))).body.result;
    assert.equal(caps.methods['agent.routes'],'read');assert.equal(caps.methods['agent.request.read'],'read');assert.equal(caps.methods['agent.request.write'],'write','the current Device broker supports M2 even when this selected Agent only supports M1');
    assert.equal((await rpc('devices',call('agent.routes',{package:pkg}))).body.code,'TARGET_DENIED');
    const scope=(await rpc('devices',call('scope.get',{}))).body.result;
    assert.equal((await rpc('devices',await intent('scope.patch',{scopeRevision:scope.scopeRevision,add:[pkg]}))).body._operation.state,'succeeded');
    const adbAfterConnect=adb.commands.length;
    const routes=(await rpc('devices',call('agent.routes',{package:pkg}))).body;
    assert.equal(routes.ok,true);assert.equal(routes.result.readOnly,true);assert.equal(routes.result.writeSupported,false);assert.equal(routes.result.controllerProtocol,'adh.controller/1');
    assert.ok(routes.result.routes.every((route:any)=>route.writeSupported===false&&route.controller===undefined),'M1-only Agent routes must not inherit the Device broker M2 capability');
    assert.ok(routes.result.routes.length>0);target=routes.result.routes[0].target;
    assert.equal(target.deviceId,peer.deviceId);assert.equal(target.bootId,peer.bootId);assert.equal(target.package,pkg);
    assert.ok(target.process);assert.ok(Number.isInteger(target.pid));assert.match(target.agentInstanceId,/^[a-f0-9]{32}$/);
    const read={target,op:'ping',args:{}};
    await t.test('MCP and REST reach the same bounded runtime capability without a legacy session or ADB dispatch',async()=>{
      const ping=(await rpc('devices',call('agent.request.read',read))).body;
      assert.equal(ping.ok,true);assert.equal(ping.result.response.ok,true);assert.deepEqual(ping.result.target,target);assert.equal(ping.result.writeSupported,false);
      const response=await fetch(base+'/api/devices',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(call('agent.request.read',{...read,op:'maps'}))});
      const maps=await response.json() as any;assert.equal(response.status,200);assert.equal(maps.result.response.ok,true);assert.ok(Object.hasOwn(maps.result.response,'maps'),'preserve the Agent maps response, without a Host-side interpretation');
      assert.equal(adb.commands.length,adbAfterConnect,'runtime reads must use the already authenticated RPC stream');
    });
    await t.test('Host and Device reject wrong generations, envelope replacement and unsafe pseudo-reads',async()=>{
      for(const patch of [{pid:target.pid+1},{agentInstanceId:'0'.repeat(32)}])assert.equal((await rpc('devices',call('agent.request.read',{...read,target:{...target,...patch}}))).body.code,'TARGET_CHANGED');
      for(const patch of [{deviceId:'00000000-0000-4000-8000-000000000099'},{bootId:'00000000-0000-4000-8000-000000000099'}])assert.equal((await rpc('devices',call('agent.request.read',{...read,target:{...target,...patch}}))).body.code,'TARGET_CHANGED');
      for(const key of ['t','id','op','target'])assert.equal((await rpc('devices',call('agent.request.read',{...read,args:{[key]:'override'}}))).body.code,'INVALID_ARGUMENT');
      for(const op of ['write','capture_drain','compat_probe','got_enum','search','scan_magic','art_dexfiles','events_read'])assert.equal((await rpc('devices',call('agent.request.read',{...read,op}))).body.code,'UNSUPPORTED_AGENT_OPERATION');
      assert.equal((await rpc('devices',call('agent.request.write',read))).body.code,'CONTROL_REQUIRED','Host now knows M2 and requires write CAS even when the selected M1 Agent cannot write');
      assert.equal((await rpc('devices',call('agent.controller.status',{target}))).body.code,'UNSUPPORTED_AGENT_OPERATION','the Device checks this exact Agent controller manifest instead of falling back');
      const writeIntent=await intent('agent.request.write',{target,handle:'a'.repeat(64),op:'write',args:{addr:'1000',hex:'41'}});
      const unsupported=(await rpc('devices',writeIntent)).body;
      assert.equal(unsupported.code,'CONTROLLER_HANDLE_INVALID');assert.equal(unsupported._operation.state,'failed','a versioned intent cannot forge an owner for an M1-only Agent');
      assert.equal((await rpc('devices',call('device.state',{}))).body.result.stateRevision,writeIntent.expectedDeviceRevision,'rejected handle never reserves a Device effect or advances its ledger');
      assert.equal(adb.commands.length,adbAfterConnect);
    });
    await t.test('published CLI call, persistent run and stdio MCP proxy consume the same runtime result',async cliTest=>{
      const cliSource=process.env.ADH_CLI_SOURCE||resolve('../..','adh-cli','src');
      if(!existsSync(join(cliSource,'adh','__init__.py'))){cliTest.skip('Python CLI source unavailable; set ADH_CLI_SOURCE for the real proxy path');return;}
      const execute=promisify(cp.execFile),env={...process.env,PYTHONPATH:cliSource,ADH_CONFIG_PATH:join(DATA_DIR,'runtime-cli.json'),PYTHONIOENCODING:'utf-8'};
      try{await execute('python',['--version'],{windowsHide:true,timeout:5000});}catch(error){if((error as any).code==='ENOENT'){cliTest.skip('Python unavailable');return;}throw error;}
      const cli=async(command:string,args:string[])=>execute('python',['-m','adh',command,...args,'--endpoint',base],{env,timeout:15000,windowsHide:true});
      const argument=JSON.stringify(call('agent.request.read',read));
      const output=await cli('call',['devices','--arguments',argument,'--json']);
      const envelope=JSON.parse(String(output.stdout)),body=JSON.parse(envelope.result.content[0].text);
      assert.equal(envelope.result.isError,undefined);assert.equal(body.result.response.ok,true);assert.deepEqual(body.result.target,target);
      const task=(await rpc('operations',{action:'create',title:'M1 runtime read result fixture'})).body.task;
      const submitted=await cli('run',['devices','--arguments',argument,'--task-id',task.id,'--idempotency-key','m1-runtime-read-fixture','--json']);
      const operation=JSON.parse(String(submitted.stdout)).operation;
      for(let n=0;n<200&&!engine.getOperation(operation.id).settled;n++)await pause(5);
      const persisted=engine.getOperation(operation.id,true);assert.equal(persisted.state,'succeeded');assert.equal(persisted.mode,'read');assert.equal(persisted.owner,'ai');assert.equal(persisted.resource,applicationResource(peer.deviceId,pkg));
      assert.ok(existsSync(persisted.resultFile));assert.deepEqual(JSON.parse(readFileSync(persisted.resultFile,'utf8')),persisted.result);assert.equal(persisted.result.result.response.ok,true);
      const retrieved=await cli('tasks',['get',operation.id,'--include-result','--json']);assert.equal(JSON.parse(String(retrieved.stdout)).operation.result.result.response.ok,true);
      const messages=[{jsonrpc:'2.0',id:'init',method:'initialize',params:{}},{jsonrpc:'2.0',id:'runtime',method:'tools/call',params:{name:'devices',arguments:JSON.parse(argument)}}];
      const stdio=await new Promise<{stdout:string;stderr:string;code:number}>((resolve,reject)=>{
        const child=cp.spawn('python',['-m','adh','mcp','--endpoint',base],{env,windowsHide:true,stdio:['pipe','pipe','pipe']});let stdout='',stderr='';
        const timer=setTimeout(()=>{child.kill();reject(Error('CLI stdio deadline expired'));},15000);
        child.stdout.on('data',chunk=>stdout+=chunk);child.stderr.on('data',chunk=>stderr+=chunk);child.on('error',error=>{clearTimeout(timer);reject(error);});child.on('close',code=>{clearTimeout(timer);resolve({stdout,stderr,code:code??-1});});
        child.stdin.end(messages.map(value=>JSON.stringify(value)).join('\n')+'\n');
      });
      assert.equal(stdio.code,0,stdio.stderr);const replies=stdio.stdout.trim().split(/\r?\n/).map(line=>JSON.parse(line));
      const runtimeReply=replies.find(row=>row.id==='runtime');assert.ok(runtimeReply);assert.equal(JSON.parse(runtimeReply.result.content[0].text).result.response.ok,true);
      assert.equal(adb.commands.length,adbAfterConnect);cliTest.diagnostic('CLI call/run/tasks get/stdio MCP all exited 0; persisted runtime response reopened from resultFile');
    });
    await t.test('read-only LAN authorization permits runtime reads but rejects device writes without ADB fallback',async()=>{
      const configured=(await rpc('devices',await intent('lan.configure',{enabled:true,address:'127.0.0.1',port:0}))).body;assert.equal(configured._operation.state,'succeeded');
      const state=(await rpc('devices',call('device.state',{}))).body.result;
      assert.equal((await rpc('devices',{action:'pair',deviceId:peer.deviceId,connectionId:peer.connectionId,bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:state.stateRevision,permissions:['read'],_operation:meta(resource)})).body._operation.state,'succeeded');
      const lan=(await rpc('devices',{action:'connect',transport:'lan',deviceId:peer.deviceId,address:'127.0.0.1',port:configured.result.result.port,_operation:meta(resource)})).body;assert.equal(lan._operation.state,'succeeded');
      const ping=(await rpc('devices',call('agent.request.read',read,lan.connectionId))).body;assert.equal(ping.result.response.ok,true);
      const denied=(await rpc('devices',await intent('certificates.put',{base64:'AA=='},lan.connectionId))).body;assert.equal(denied.code,'PERMISSION_DENIED');assert.equal(denied._operation.state,'failed');
      assert.equal((await rpc('devices',call('agent.request.write',read,lan.connectionId))).body.code,'CONTROL_REQUIRED');
      const runtimeWrite=(await rpc('devices',await intent('agent.request.write',{target,handle:'a'.repeat(64),op:'write',args:{addr:'1000',hex:'41'}},lan.connectionId))).body;
      assert.ok(devices.connectionFor({deviceId:peer.deviceId,connectionId:lan.connectionId}).peer.capabilities.deniedMethods.includes('agent.request.write'),'the authenticated read-only grant denies the broker M2 method');
      assert.equal(runtimeWrite.code,'PERMISSION_DENIED');assert.equal(runtimeWrite._operation.state,'failed');assert.equal(runtimeWrite._operation.mayHaveExecuted,false,'grant denial precedes Agent-manifest/handle checks and never dispatches a controller effect');
      assert.equal(adb.commands.length,adbAfterConnect);
    });
    const tools=await (await fetch(base+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/list'})})).json() as any;
    const tool=tools.result.tools.find((row:any)=>row.name==='devices');
    // The selected synthetic Agent remains M1-only (asserted above), but the public broker
    // contract must describe negotiated M2/M3, not deny every Agent's current write support.
    assert.doesNotMatch(tool.description,/M1 writeSupported=false|agent\.request\.write is unsupported/);
    assert.match(tool.description,/M1 agent\.request\.read remains restricted to advertised safe read ops/);
    const writeSchema=tool.inputSchema.allOf.find((rule:any)=>rule.if.properties.method.const==='agent.request.write').then.properties.params;
    assert.deepEqual(writeSchema.required,['target','handle','op','args']);assert.equal(writeSchema.additionalProperties,false);
    assert.deepEqual([...tool.inputSchema.properties.params.properties.target.required].sort(),Object.keys(target).sort());
  }finally{devices.close();await new Promise<void>(r=>server.close(()=>r()));engine.close();await adb.close();await phone.close();}
});
