import test from 'node:test';
import assert from 'node:assert/strict';
import {withDeviceScope} from '../src/agent_scope.ts';
import {captureHistory} from "../src/capture_store.ts";
import {systemRoutes} from '../src/http/routes_system.ts';

const pkg='com.adh.archivefixture',deviceA='00000000-0000-4000-8000-000000000001',deviceB='00000000-0000-4000-8000-000000000002';
function binding(deviceId:string){return{kind:'device-runtime',deviceId,connectionId:'captured-old-connection',serial:'aa165071',package:pkg,target:{deviceId,bootId:'00000000-0000-4000-8000-000000000003',agentInstanceId:'a'.repeat(32)},process:{pid:1,uid:10001,starttimeTicks:'1',name:pkg}};}
async function reply(path:string,target:any){let out:any;await withDeviceScope(target,async()=>{const url=new URL('http://isolated.invalid'+path),route=systemRoutes({req:{method:'GET',headers:{}}as any,res:{}as any,url,send:(status,body)=>out={status,body}}).find(r=>r.path===url.pathname);assert.ok(route);await route.handler();});assert.equal(out.status,200);return out.body;}

test('real Host archive replies keep deviceId, connection and package provenance separated',async()=>{
 captureHistory.append([{id:980001,package:pkg,sessionId:'archive',category:'crypto',func:'fixture',aadHex:'deadbeef',aadl:4,ts:1,deviceBinding:binding(deviceA)},{id:980002,package:pkg,sessionId:'other',category:'crypto',func:'other',ts:1,deviceBinding:binding(deviceB)}]);
 try{
  const target={serial:'aa165071',deviceId:deviceA,connectionId:'current-control',package:pkg};
  const crypto=await reply('/api/captures?history=1&package='+pkg+'&category=crypto',target);
  assert.equal(crypto.scope.serial,'aa165071');assert.equal(crypto.scope.deviceId,deviceA);assert.equal(crypto.scope.connectionId,'current-control');
  assert.deepEqual(crypto.captures.map((c:any)=>c.id),[980001]);assert.equal(crypto.captures[0].aadHex,undefined);assert.equal(crypto.captures[0].aadl,4);
  const net=await reply('/api/http/exchanges?history=1&package='+pkg,target);assert.equal(net.scope.deviceId,deviceA);assert.equal(net.scope.connectionId,'current-control');
  const lan={deviceId:deviceA,connectionId:'paired-lan',package:pkg},lanReply=await reply('/api/captures?history=1&package='+pkg,lan);assert.equal(lanReply.scope.connectionId,'paired-lan');
  const legacy=await reply('/api/captures?history=1&package='+pkg,{serial:'old-serial-only',package:pkg});assert.equal(legacy.scope.deviceId,null);assert.equal(legacy.scope.connectionId,null);
 }finally{captureHistory.clear(deviceA,pkg,'crypto');captureHistory.clear(deviceB,pkg,'crypto');captureHistory.close();}
});
