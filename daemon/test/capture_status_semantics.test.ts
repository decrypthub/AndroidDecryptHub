import test from 'node:test';
import assert from 'node:assert/strict';
import {withDeviceScope} from '../src/agent_scope.ts';
import {captureHistory, captureHealth} from "../src/capture_store.ts";
import {configStats} from "../src/state.ts";
import {sessions} from "../src/session_store.ts";
import {type AgentSession} from "../src/host_types.ts";
import {RuntimeEventStore} from '../src/runtime_event_store.ts';
import {systemRoutes} from '../src/http/routes_system.ts';
import {MCP_MAP} from '../src/mcp.ts';
import {boardCaptureState} from "../../shared/capture_boards.ts";
import {emptyCaptureConfig} from '../src/capture_controls.ts';
import type {RuntimeAgentTarget} from '../src/device_protocol.ts';
test('committed Runtime journal and actual hook state never inherit legacy POP off/zero semantics',async()=>{
 const target:RuntimeAgentTarget={deviceId:'00000000-0000-4000-8000-000000000001',bootId:'00000000-0000-4000-8000-000000000002',agentInstanceId:'a'.repeat(32),package:'com.adh.statusfixture',process:'com.adh.statusfixture',pid:1,uid:10001,starttimeTicks:'1'};
 const binding={kind:'device-runtime' as const,...target,connectionId:'controls',daemonInstanceId:'00000000-0000-4000-8000-000000000003',serial:'phone',target,process:{pid:1,uid:10001,starttimeTicks:'1',name:target.process},verifiedAt:1,assurance:'authenticated-device-runtime' as const};
 const store=new RuntimeEventStore(captureHistory);
 for(const [after,end]of [[0,8],[8,15]])store.commit(target,{ok:true,afterSeq:String(after),nextSeq:String(end),headSeq:'15',oldestSeq:'1',records:Array.from({length:end-after},(_,n)=>({seq:String(after+n+1),kind:'java',payload:{func:'digest',hex:'41'}})),gaps:[],more:end<15,dropped:{busy:'0',overwritten:'0'}},(event,nextId)=>[{id:nextId(),sessionId:'runtime-status',package:target.package,deviceBinding:binding,category:'crypto',source:'java',func:'digest',ts:1,runtimeSeq:event.seq}]);
 const session:AgentSession={sessionId:'runtime-status',package:target.package,process:target.process,pid:1,uid:10001,abi:'arm64-v8a',android:'15',sdk:35,entry:'device-runtime',agentVer:'fixture',connectedAt:1,lastSeen:1,online:true,mapsCount:0,regionsSample:[],deviceBinding:binding,route:{kind:'device-runtime',target,connectionId:'controls',daemonInstanceId:binding.daemonInstanceId,serial:'phone'},dataHealth:{state:'committed',cursor:store.cursor(target),inserted:15,queuedBytes:0,gaps:0}};
 sessions.set(session.sessionId,session);
 try{await withDeviceScope({deviceId:target.deviceId,connectionId:'controls',serial:'phone',package:target.package},async()=>{
  const health=captureHealth();assert.equal(health.liveSessions,0);assert.equal(health.emitted,0);assert.equal(health.runtimeLiveSessions,1);assert.equal(health.runtime[0].cursor,'15');assert.equal(health.runtime[0].state,'committed');
  let response:any;const url=new URL('http://isolated.invalid/api/captures?package='+target.package),route=systemRoutes({req:{method:'GET',headers:{}}as any,res:{}as any,url,send:(_status,body)=>response=body}).find(r=>r.path===url.pathname)!;await route.handler();
  const live=await MCP_MAP.get('live_captures')!.handler({package:target.package});
  for(const reply of [response,configStats(),live]){assert.equal(reply.on,false,'compatibility value is preserved, not forged from a cursor');assert.equal(reply.captureStatus.on.deprecatedFor,'device-runtime');assert.equal(reply.captureStatus.on.authoritativeForRuntime,false);assert.equal(reply.captureStatus.captureState.source,'capture_controls');assert.equal(reply.captureStatus.runtime.authoritativeForCaptureState,false);}
  assert.match(MCP_MAP.get('live_captures')!.description,/on:false does not mean Runtime hooks stopped/);
  const config=emptyCaptureConfig();config.features.digest={enabled:true,methods:['java.digest']};
  assert.equal(boardCaptureState([{on:false,liveSessions:0,config,runtime:{methods:[{id:'java.digest',backend:'java',families:1,active:true}]}}],'crypto').checked,true,'board reads actual capture_controls method evidence, not archive counters');
 });}finally{sessions.delete(session.sessionId);captureHistory.clear(target.deviceId,target.package,'crypto');captureHistory.close();}
});
