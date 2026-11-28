// Current Runtime read acceptance; never starts apps, changes scope, or claims a controller.
import assert from 'node:assert/strict';
const [serial,base='http://127.0.0.1:8088',deviceId=process.env.ADH_DEVICE_ID,connectionId=process.env.ADH_CONNECTION_ID]=process.argv.slice(2);
const headers={'x-adh-device-serial':serial,'x-adh-package':'com.adh.sandbox',...(deviceId?{'x-adh-device-id':deviceId}:{}),...(connectionId?{'x-adh-connection-id':connectionId}:{})};
if(!serial||serial==='a22fecdd')throw new Error('explicit dedicated test SERIAL required');
const get=async(route,options={})=>{
 const response=await fetch(base+route,{...options,headers:{...headers,...options.headers},signal:AbortSignal.timeout(20000)});
 const body=await response.json();assert.ok(response.ok,JSON.stringify({status:response.status,body}));return body;
};
const agents=await get('/api/agents');
const rows=(Array.isArray(agents)?agents:agents.agents||[]).filter(a=>a.online&&a.package==='com.adh.sandbox'&&a.deviceBinding?.serial===serial);
if(rows.length!==1){console.log('RESULT:SKIP exactly one current, device-attributed own sandbox Runtime required');process.exit(77);}
const target=rows[0],maps=await get('/api/process/maps?session='+encodeURIComponent(target.sessionId));
assert.equal(maps.ok,true);
const regions=maps.regions||maps.maps||[];
assert.ok(regions.length>0,'current maps must not be empty');
const region=regions.find(r=>/r/.test(r.perms||'')&&/\.so(?:$|\s)|memfd:/.test(r.path||''));
assert.ok(region,'readable native mapping required');
const address=region.start||region.base;
const memory=await get('/api/memory/read',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({session:target.sessionId,addr:address,size:16})});
assert.equal(memory.ok,true);
const hex=memory.hex||Buffer.from(memory.b64||memory.data||'','base64').toString('hex');
assert.match(hex,/^[0-9a-f]{32}$/i,'16 real bytes must be returned without padding');
console.log(JSON.stringify({serial,package:target.package,pid:target.pid,sessionId:target.sessionId,maps:regions.length,address,bytes:16,hex}));
console.log('RESULT:PASS');
