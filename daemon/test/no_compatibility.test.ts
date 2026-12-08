import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';

import * as currentSessionStore from '../src/session_store.ts';
import {stopPackage,runningPid} from '../src/app_launch.ts';

test('retired implementation modules, web assets and socket registries are actually absent',()=>{
 for(const path of ['src/legacy_device.ts','src/agent_transport.ts','src/usb_agent_routes.ts','src/local_observer.ts','src/owned_app_files.ts','public/workbench.html','public/workbench.js','public/operation-client.js'])assert.equal(existsSync(new URL('../'+path,import.meta.url)),false,path);
 for(const name of ['agentSockets','pending','inflight','failPendingFor','frameJson'])assert.equal(name in currentSessionStore,false,name);
 const boot=readFileSync(new URL('../src/index.ts',import.meta.url),'utf8');assert.doesNotMatch(boot,/createServer\(sock|agentServer|ensureAdbReverse|legacyDeviceCompatibility/);
});
test('neither an old environment switch nor an old fixture opt-in can dispatch ADB business',async()=>{
 process.env.ADH_LEGACY_DEVICE_COMPAT='1';let adb=0;
 const deps={channel:null,legacyCompatibility:true,adbRun:async()=>{adb++;return {ok:true,stdout:'123',stderr:''};}};
 try{assert.equal((await stopPackage('com.example.fixture',deps)).ok,false);await assert.rejects(()=>runningPid('com.example.fixture',deps),(e:any)=>e.code==='DEVICE_CAPABILITY_REQUIRED');assert.equal(adb,0);}finally{delete process.env.ADH_LEGACY_DEVICE_COMPAT;}
});

import {packageFromPath} from '../src/http/package_path.ts';
test('package-path reservation is limited to live machine routes',()=>{for(const pkg of ['com.example.js','com.example.css','com.example.html','workbench.js','operations.js','workbench.css','workbench.html'])assert.equal(packageFromPath('/'+pkg),pkg);for(const name of ['api','mcp','health','ws','index.html'])assert.equal(packageFromPath('/'+name),null);});
