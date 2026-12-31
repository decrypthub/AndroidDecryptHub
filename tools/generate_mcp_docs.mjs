// Source-registry documentation. Pure imports; never initialize a Host or discover devices.
import {readFileSync,writeFileSync} from 'node:fs';
process.env.ADH_SKIP_ARTIFACT_LOAD='1';
delete process.env.ADH_DATA_DIR;delete process.env.ADH_CAPTURES_DIR;
const {MCP_TOOLS}=await import('../daemon/src/mcp.ts');
const clean=value=>String(value).replace(/\|/g,'\\|').replace(/\r?\n/g,' ');
const header=`# ADH MCP Tools

Generated from the source registry (${MCP_TOOLS.length} tools). Endpoint: \`POST /mcp\` (JSON-RPC 2.0).

Writes require \`_operation\` state/control versions: [P1_OPERATIONS.md](P1_OPERATIONS.md). Read queries remain compatible; unversioned writes fail closed.

Device connections: [connections topic](implementation/CONNECTIONS.md) (USB or opt-in direct LAN with IP + port, no pairing). State/control/failure semantics: [STATE_AND_OPERATIONS.md](implementation/STATE_AND_OPERATIONS.md). Architecture: [architecture.md](architecture.md).

Host-owned Hook plans and early-cache limits: [P5_HOOK_PLANS.md](P5_HOOK_PLANS.md). Historical phase records: [P2_WORKBENCH.md](P2_WORKBENCH.md), [P3_DEVICE_DOMAIN.md](P3_DEVICE_DOMAIN.md), [P4_LAN_AUTH.md](P4_LAN_AUTH.md).

| Tool | Description | Args |
|---|---|---|
`;
const doc=header+MCP_TOOLS.map(t=>`| \`${t.name}\` | ${clean(t.description)} | ${Object.keys(t.inputSchema.properties).join(', ')} |`).join('\n')+'\n';
const destination=new URL('../docs/mcp-tools.md',import.meta.url);
if(process.argv.includes('--check')){if(readFileSync(destination,'utf8')!==doc)throw Error('MCP docs out of date: node tools/generate_mcp_docs.mjs');}
else writeFileSync(destination,doc);
console.log(`MCP documentation: ${MCP_TOOLS.length} tools; ${process.argv.includes('--check')?'PASS':'generated'}`);
