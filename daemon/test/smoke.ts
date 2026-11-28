// Read-only smoke against an already-running current Host. Never fabricates Agent identity.
const base=`http://127.0.0.1:${Number(process.env.ADH_HTTP_PORT??8088)}`;
let failed=false;
const check=(name:string,ok:boolean)=>{console.log(`${ok?'PASS':'FAIL'}  ${name}`);if(!ok)failed=true;};
const health=await(await fetch(base+'/health')).json()as any;
check('health.ok',health.ok===true);
check('current authenticated Runtime',health.agent?.transport==='authenticated-device-runtime'&&health.agent?.port===null);
for(const path of ['/workbench','/workbench.js','/operation-client.js'])check('retired '+path,(await fetch(base+path,{redirect:'manual'})).status===404);
console.log(failed?'SMOKE FAILED':'SMOKE OK');process.exitCode=failed?1:0;
