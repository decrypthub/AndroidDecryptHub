#!/usr/bin/env bash
# v3.3 injection-backend matrix exposed through API/MCP (module W, host-only).
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/verify_common.sh"
verify_resolve_env_host

OUT="$(node --input-type=module - "$HTTP" <<'EOF_NODE'
import { request as httpRequest } from 'node:http';
const [httpPort] = process.argv.slice(2);
const base = `http://127.0.0.1:${httpPort}`;
const checks = [];
const chk = (label, ok, detail = '') => { checks.push([label, !!ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? ' — ' + detail : ''}`); };
function get(url, { method = 'GET', body } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = httpRequest({ hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers: body ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } : {} }, (res) => {
      const chunks = []; res.on('data', (c) => chunks.push(c)); res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject); if (body) req.write(body); req.end();
  });
}
const mcpCall = async (method, params) => JSON.parse((await get(`${base}/mcp`, { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, ...(params ? { params } : {}) }) })).text);
let matrix = null;
try { matrix = JSON.parse((await get(`${base}/api/backends`)).text); } catch (e) { chk('GET /api/backends', false, String(e)); }
chk('GET /api/backends', !!matrix && typeof matrix === 'object');
if (matrix) {
  chk('agents[] present', Array.isArray(matrix.agents), `n=${(matrix.agents || []).length}`);
  chk('no gadget product field', matrix.gadget === undefined, JSON.stringify(matrix.gadget));
  chk('zygisk module advertised', typeof matrix.zygisk?.module === 'string' && matrix.zygisk.module.length > 0, matrix.zygisk?.module);
  if (matrix.agents.length) chk('sessions carry an entryKind', matrix.agents.every((a) => a.entryKind), matrix.agents.map((a) => a.entryKind).join(', '));
}
let mcpOk = true;
try {
  const tlist = await mcpCall('tools/list', {});
  const names = (tlist.result?.tools ?? []).map((t) => t.name);
  chk('MCP tools/list exposes backends', names.includes('backends'), `tools=${names.length}`);
  const mcpMatrixCall = await mcpCall('tools/call', { name: 'backends', arguments: {} });
  const mcpMatrix = JSON.parse(mcpMatrixCall.result?.content?.[0]?.text ?? '{}');
  chk('MCP backends returns the matrix', Array.isArray(mcpMatrix.agents) && !!mcpMatrix.zygisk);
  chk('MCP backends has no gadget field', mcpMatrix.gadget === undefined);
  const onlineSession = (mcpMatrix.agents ?? []).find((a) => a.online);
  if (onlineSession) {
    const perSession = await mcpCall('tools/call', { name: 'backends', arguments: { session: onlineSession.session } });
    let parsed = null; try { parsed = JSON.parse(perSession?.result?.content?.[0]?.text ?? ''); } catch {}
    if (!parsed) console.log('SKIP  MCP backends(session) — session went away');
    else {
      const kinds = parsed.sessionBackends?.backends ?? [];
      chk('MCP backends(session) classifies the live process', kinds.includes('adhd_agent'), kinds.join(' + '));
      chk('MCP backends(session) does not claim frida_gadget', !kinds.includes('frida_gadget'));
    }
  } else console.log('SKIP  MCP backends(session) — no online agent session right now');
} catch (e) { mcpOk = false; chk('MCP surface', false, String(e)); }
chk('MCP surface reachable', mcpOk);
console.log(checks.every(([, ok]) => ok) ? 'RESULT:PASS' : 'RESULT:FAIL');
EOF_NODE
)"
echo "$OUT"
if grep -q 'RESULT:PASS' <<<"$OUT"; then SENTINEL="RESULT:PASS"; else SENTINEL="RESULT:FAIL"; fi
OUT="$OUT
$SENTINEL"
verify_gate "v3.3 injection-backend matrix (/api/backends + MCP)" 0 && exit 0 || exit 1
