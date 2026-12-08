#!/usr/bin/env bash
# Host-only no-browser-console contract. The API/MCP surface remains available.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/verify_common.sh"
verify_resolve_env_host
OUT="$(node --input-type=module - "$ROOT" "$BASE" <<'EOF_NODE'
import {existsSync} from 'node:fs';
import {join} from 'node:path';
const [root,base]=process.argv.slice(2),checks=[],chk=(name,ok,detail='')=>{checks.push(!!ok);console.log((ok?'PASS ':'FAIL ')+name+(detail?' — '+detail:''));};
chk('panel source tree removed',!existsSync(join(root,'panel')));
chk('panel intent escape hatch removed',!existsSync(join(root,'daemon/src/panel_intent.ts')));
for(const path of ['/','/index.html','/com.example.app']){
 try{
  const r=await fetch(base+path,{signal:AbortSignal.timeout(8000)}),text=await r.text(),type=r.headers.get('content-type')||'';
  chk(path+' does not serve the browser console',r.status===404&&/json/.test(type)&&!/\<html[\s>]/i.test(text),'status='+r.status);
 }catch(e){chk(path+' does not serve the browser console',false,e.message);}
}
for(const path of ['/api/captures','/api/dumps','/api/agents']){try{const r=await fetch(base+path,{signal:AbortSignal.timeout(8000)});chk(path+' responds with JSON',r.status===200&&/json/.test(r.headers.get('content-type')||''));}catch(e){chk(path+' responds',false,e.message);}}
try{const r=await fetch(base+'/mcp',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'}),signal:AbortSignal.timeout(8000)}),j=await r.json();chk('MCP tools/list responds',r.status===200&&Array.isArray(j.result?.tools)&&j.result.tools.length>=25);}catch(e){chk('MCP tools/list responds',false,e.message);}
console.log(checks.every(Boolean)?'RESULT:PASS':'RESULT:FAIL');
EOF_NODE
)"
rc=$?
echo "$OUT"
[ "$rc" -eq 0 ] || { echo "RESULT:FAIL node exited $rc"; exit "$rc"; }
verify_gate 'browser console removed; HTTP API and MCP remain' 0
