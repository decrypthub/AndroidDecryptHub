import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import cp from 'node:child_process';
import {promisify} from 'node:util';
import {existsSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {Devices} from '../src/devices.ts';
import {AdbDeviceTransport} from '../src/transport/adb_device.ts';
import {setDevicesForTests} from '../src/device_host.ts';
import {getOperations,operationsRoot} from '../src/operation_host.ts';
import {initializeOperatorAccess} from '../src/access_context.ts';
import {handleHttp} from '../src/http/router.ts';
import {DATA_DIR} from "../src/host_environment.ts";
import {startDeviceFixture,FakeAdb,jvmManifest,pause} from './device_fixture.ts';

test('public CLI direct connection, MCP LAN recovery and REST shutdown share durable reconciliation and control fences',async t=>{
  if(!existsSync(jvmManifest)){t.skip('build the offline Kotlin fixture; no real ADB fallback');return;}
  const phone=await startDeviceFixture(),adb=new FakeAdb();adb.add('p4-fixture','1',phone);let available=true,forbidden=0;
  const engine=getOperations(),key=initializeOperatorAccess(operationsRoot);
  const devices=new Devices(join(DATA_DIR,'devices.json'),new AdbDeviceTransport(async(args,o)=>{if(!available){forbidden++;throw Error('ADB removed');}return adb.run(args,o);}),id=>engine.invalidateResource('device:'+id));setDevicesForTests(devices);
  const server=http.createServer((req,res)=>{handleHttp(req,res).catch(()=>{res.writeHead(500);res.end('{}');});});await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+(server.address() as any).port;
  const meta=(resource='host')=>{const s=engine.snapshot(resource);return {expectedRevision:s.revision,controlEpoch:s.epoch,hostEpoch:s.hostEpoch};};
  async function rpc(name:string,args:any,operator=false){const response=await fetch(base+'/mcp',{method:'POST',headers:{'Content-Type':'application/json',...(operator?{'X-Adh-Operator-Key':key}:{})},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});const json=await response.json() as any;return JSON.parse(json.result.content[0].text);}
  async function rest(args:any,resource:string){const response=await fetch(base+'/api/devices',{method:'POST',headers:{'Content-Type':'application/json','X-Adh-Operation':JSON.stringify(meta(resource))},body:JSON.stringify(args)});return {status:response.status,body:await response.json() as any};}
  async function state(peer:any){return (await rpc('devices',{action:'call',deviceId:peer.deviceId,connectionId:peer.connectionId,method:'device.state'})).result;}
  async function intent(peer:any,method:string,params:any={}){const observed=await state(peer);return {action:'call',deviceId:peer.deviceId,connectionId:peer.connectionId,bootId:peer.bootId,daemonInstanceId:peer.daemonInstanceId,expectedDeviceRevision:observed.stateRevision,method,params};}
  try{
    const usb=await rpc('devices',{action:'connect',serial:'p4-fixture',transportId:'1',_operation:meta()}),resource='device:'+usb.deviceId;assert.equal(usb._operation.state,'succeeded');
    const configured=await rest(await intent(usb,'lan.configure',{enabled:true,address:'127.0.0.1',port:0}),resource);assert.equal(configured.status,200);const port=configured.body.result.result.port;
    const connecting={action:'connect',transport:'lan',address:'127.0.0.1',port};
    const direct=await rpc('devices',connecting);assert.equal(direct._operation.state,'succeeded');await devices.disconnect(usb.deviceId,direct.connectionId);
    const cliSource=process.env.ADH_CLI_SOURCE||resolve('..','cli','src');
    if(existsSync(join(cliSource,'adh','__init__.py'))){
      const output=await promisify(cp.execFile)('python',['-m','adh','run','devices','--arguments',JSON.stringify(connecting),'--endpoint',base,'--json'],{env:{...process.env,PYTHONPATH:cliSource,ADH_CONFIG_PATH:join(DATA_DIR,'direct-cli.json'),PYTHONIOENCODING:'utf-8'},timeout:15000,windowsHide:true});
      const op=JSON.parse(String(output.stdout)).operation;for(let n=0;n<200&&!engine.getOperation(op.id).settled;n++)await pause(5);assert.equal(engine.getOperation(op.id).state,'succeeded');assert.equal(engine.getOperation(op.id).owner,'ai');
      const temporary=devices.list().devices.find(d=>d.deviceId===usb.deviceId)!.connections.find(c=>c.transport==='lan')!;await devices.disconnect(usb.deviceId,temporary.connectionId);
    }
    const lan=await rpc('devices',{action:'connect',transport:'lan',deviceId:usb.deviceId,address:'127.0.0.1',port,_operation:meta(resource)});assert.equal(lan._operation.state,'succeeded');
    assert.equal((await rest({action:'disconnect',deviceId:usb.deviceId,connectionId:usb.connectionId},resource)).status,200);available=false;
    // Lose the response only after the durable reservation entered the effect.
    // A 50ms wall-clock budget can now correctly expire during reservation fsync
    // (definitely unsent), which is not the ambiguous-effect case tested here.
    const working=rpc('devices',{...await intent(lan,'process.control',{delayMs:500}),budgetMs:5000,_operation:meta(resource)});
    for(let n=0;n<400&&!existsSync(join(phone.root,'dispatch-count.txt'));n++)await pause(5);
    assert.ok(existsSync(join(phone.root,'dispatch-count.txt')));
    (devices as any).connections.get(lan.connectionId).rpc.stream.destroy();
    const work=await working;assert.equal(work._operation.state,'unknown');
    const recovered=await rpc('devices',{action:'connect',transport:'lan',deviceId:usb.deviceId,address:'127.0.0.1',port,_operation:meta(resource)});assert.equal(recovered._operation.state,'succeeded');
    // A separate read channel is no longer blocked behind the delayed Device worker.
    // Await its durable receipt without retrying the side effect or resolving Host unknown.
    const observe=()=>devices.reconcile(usb.deviceId,engine.deviceSubOperations(work._operation.id,usb.deviceId),recovered.connectionId);
    let receipt=await observe();
    for(let n=0;n<400&&receipt.result.operations[0].state==='running';n++){await pause(10);receipt=await observe();}
    const audit=await rpc('devices',{action:'reconcile',deviceId:usb.deviceId,connectionId:recovered.connectionId,operationIds:[work._operation.id]});
    assert.equal(audit.replayed,false);assert.equal(audit.hostStateUnchanged,true);
    const evidence=audit.reconciled[0].deviceEvidence;assert.equal(evidence.replayed,false);assert.equal(evidence.notFoundDoesNotProveUnsent,true);
    assert.deepEqual(evidence.operations.map((row:any)=>row.operationId),engine.deviceSubOperations(work._operation.id,usb.deviceId),'reconcile only the recorded direct/child Device ids, never a guessed parent-dN');assert.equal(evidence.operations.length,1);assert.equal(evidence.operations[0].state,'succeeded');assert.equal(audit.reconciled[0].hostState,'unknown');
    const record=await rpc('operations',{action:'get',id:work._operation.id,includeResult:true});assert.equal(record.operation.state,'unknown');assert.equal(record.operation.reconciliations.length,1);assert.equal(record.operation.reconciliations[0].evidence.operations[0].result.calls,1,'read-only reconciliation did not execute the timed-out side effect again');
    assert.equal((await rpc('runtime_diagnostics',{deviceId:usb.deviceId,transport:'lan',session:'unverified-legacy'})).code,'UNSUPPORTED_DEVICE_ROUTING');
    assert.equal((await (await fetch(base+'/api/agents?deviceId='+usb.deviceId)).json() as any).code,'UNSUPPORTED_DEVICE_ROUTING');
    const mismatch=await rpc('devices',{action:'reconcile',deviceId:'00000000-0000-4000-8000-000000000009',operationIds:[work._operation.id]});assert.equal(mismatch.code,'RECONCILIATION_UNAVAILABLE','an unrecorded Device child mapping must not be guessed');
    assert.equal(engine.getOperation(work._operation.id).state,'unknown');assert.equal(engine.getOperation(work._operation.id).reconciliations.length,1,'foreign-device query attaches no substituted evidence');
    await rpc('operations',{action:'resolve',resource,acknowledge:true,_operation:meta(resource)},true);
    await rpc('operations',{action:'takeover',resource,_operation:meta(resource)},true);
    const blocked=await rpc('devices',{...await intent(recovered,'certificates.put',{base64:'AA=='}),_operation:meta(resource)});assert.equal(blocked.code,'CONTROL_HELD');
    await rpc('operations',{action:'release',resource,_operation:meta(resource)},true);
    const disabled=await rest(await intent(recovered,'lan.configure',{enabled:false,address:'127.0.0.1',port:0}),resource);assert.equal(disabled.status,504);assert.equal(disabled.body._operation.state,'unknown');
    const denied=await rpc('devices',{action:'connect',transport:'lan',deviceId:usb.deviceId,address:'127.0.0.1',port,_operation:meta(resource)});assert.equal(denied._operation.state,'failed');assert.equal(forbidden,0);

  }finally{devices.close();await new Promise<void>(r=>server.close(()=>r()));engine.close();await adb.close();await phone.close();}
});
