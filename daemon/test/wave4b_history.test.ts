import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import {join} from 'node:path';
import {DATA_DIR} from '../src/host_environment.ts';
import {captureHistory,exportPackageCapturesJsonl,packageCaptureDiskStats} from '../src/capture_store.ts';
import {appendCaptureLine} from '../src/capture_persist.ts';
import {withDeviceScope} from '../src/agent_scope.ts';
import {listUnpackRuns} from '../src/unpack_service.ts';
import {handleHttp} from '../src/http/router.ts';
import {getOperations,operationsRoot,resolveSpec} from '../src/operation_host.ts';
import {initializeOperatorAccess} from '../src/access_context.ts';
import {describeTool,describeHttp} from '../src/operation_registry.ts';
import {sessions} from '../src/session_store.ts';
import {pickSid} from '../src/runtime_commands.ts';

const deviceId='00000000-0000-4000-8000-000000000001',other='00000000-0000-4000-8000-000000000009',pkg='com.adh.wave4b';
const target={deviceId,bootId:'00000000-0000-4000-8000-000000000002',package:pkg,process:pkg,pid:21,uid:10001,starttimeTicks:'44',agentInstanceId:'a'.repeat(32)};
const binding=(id:string)=>({kind:'device-runtime',deviceId:id,package:pkg,serial:id===deviceId?'A':'B',connectionId:id,bootId:target.bootId,daemonInstanceId:'00000000-0000-4000-8000-000000000003',verifiedAt:1,assurance:'authenticated-device-runtime',target:{...target,deviceId:id},process:{pid:21,uid:10001,starttimeTicks:'44',name:pkg}} as const);
test.after(()=>{getOperations().close();captureHistory.close();});

test('SQLite-only Runtime captures and distinct legacy rows are exported/counted once through Host and HTTP',async()=>{
 const sample=(id:number,phone=deviceId)=>({id,ts:id,package:pkg,category:'crypto',sessionId:'fixture',func:'digest',algo:'SHA',deviceBinding:binding(phone)});
 captureHistory.append([sample(1),sample(2),sample(4,other)]);
 appendCaptureLine(DATA_DIR,sample(1) as any);appendCaptureLine(DATA_DIR,sample(3) as any);
 const ids=(text:string)=>text.split('\n').filter(Boolean).map(l=>JSON.parse(l).id);
 assert.deepEqual(ids(exportPackageCapturesJsonl(pkg)!),[1,2,3,4]);assert.equal(packageCaptureDiskStats().find(r=>r.package===pkg)?.lines,4);
 withDeviceScope({deviceId,package:pkg},()=>{assert.deepEqual(ids(exportPackageCapturesJsonl(pkg)!),[1,2,3]);assert.equal(packageCaptureDiskStats()[0].lines,3);});
 initializeOperatorAccess(operationsRoot);
 const server=http.createServer((req,res)=>{void withDeviceScope({deviceId,package:pkg},()=>handleHttp(req,res));});await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+(server.address() as any).port;
 try{const stats=await (await fetch(base+'/api/captures/packages')).json() as any;assert.equal(stats.packages[0].lines,3);const response=await fetch(base+'/api/captures/export?package='+pkg);assert.equal(response.status,200);assert.deepEqual(ids(await response.text()),[1,2,3]);}finally{await new Promise<void>(r=>server.close(()=>r()));}
});

test('unpack manifests use device-scoped run keys, discover disk-only runs, and keep legacy explicitly unbound',()=>{
 const root=join(DATA_DIR,'packages',pkg,'unpack');
 for(const [dir,id,serial]of [['u_a',deviceId,'A'],['u_b',other,'B'],['u_legacy',undefined,undefined]]){fs.mkdirSync(join(root,dir!),{recursive:true});fs.writeFileSync(join(root,dir!,'manifest.json'),JSON.stringify({runId:'u_same',deviceId:id,serial,package:pkg,capturedAt:1,targetGenerations:id?[{...target,deviceId:id}]:undefined,files:[]}));}
 const all=listUnpackRuns(pkg);assert.equal(all.length,3);assert.equal(all.filter(r=>r.provenance==='unbound').length,1);assert.equal(listUnpackRuns().filter(r=>r.package===pkg).length,3);
 withDeviceScope({deviceId,package:pkg},()=>{const rows=listUnpackRuns(pkg);assert.equal(rows.length,1);assert.equal(rows[0].deviceId,deviceId);assert.equal(rows[0].provenance,'authenticated-device');assert.deepEqual(rows[0].targetGenerations,[target]);});
 withDeviceScope({serial:'B',package:pkg},()=>{assert.equal(listUnpackRuns(pkg).length,1);assert.equal(listUnpackRuns(pkg)[0].deviceId,other);});
});

test('implicit ART enumeration and dump-all bind one target before HTTP/MCP write classification',()=>{
 const sid='wave4b-bound';sessions.set(sid,{sessionId:sid,online:true,package:pkg,process:pkg,pid:21,uid:10001,starttimeTicks:'44',connectedAt:1,route:{kind:'device-runtime',target,connectionId:deviceId},deviceBinding:binding(deviceId)} as any);
 try{
  const args:any={};const spec=describeTool('art_dexfiles',args);assert.equal(spec.mode,'write');assert.equal(spec.session,sid);assert.equal(args.session,sid);
  const httpArgs:any={};const http=describeHttp('/api/unpack/dump-all','POST',httpArgs);assert.equal(http.mode,'write');assert.equal(http.session,sid);assert.equal(describeTool('dump_all_dex',{}).mode,http.mode);
  const direct:any={};assert.equal(resolveSpec({name:'art_dexfiles',mode:'read'},direct).mode,'write');assert.equal(direct.session,sid);
  withDeviceScope({session:sid,deviceId,package:pkg},()=>assert.equal(pickSid(),sid));
 }finally{sessions.delete(sid);}
});
