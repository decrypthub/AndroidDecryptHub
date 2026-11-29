import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { agentDispatchOps, relativeImports } from './lib/mcp_op_reachability.mjs';

test('authorization classifiers are not duplicate or public dispatch operations', () => {
  const source = 'if(!strcmp(op,"ping") || !strcmp(op,"bulk_prepare")) return 1;\nstatic int dispatch_unlocked(int fd) { if (strcmp(op, "ping") == 0) {} }';
  assert.deepEqual(agentDispatchOps(source), ['ping']);
});
test('a real duplicate dispatcher branch remains a failing signal', () => {
  const ops = agentDispatchOps('static int dispatch_unlocked(int fd) { if (strcmp(op, "ping") == 0) {} else if (strcmp(op, "ping") == 0) {} }');
  assert.equal(ops.length, 2);
  assert.notEqual(new Set(ops).size, ops.length);
});
test('the current production dispatcher and capability manifest match exactly', () => {
  const source = readFileSync(new URL('../agent/src/bootstrap/agent_cmds.c', import.meta.url), 'utf8');
  const manifest = [.../ADH_AGENT_OPS\[\]\s*=\s*\{([\s\S]*?)\};/.exec(source)[1].matchAll(/"([a-z0-9_]+)"/g)].map(match => match[1]);
  assert.deepEqual(agentDispatchOps(source).sort(), manifest.sort());
});
test('imports retain single/double quotes, side effects and literal dynamic targets', () => {
  assert.deepEqual(relativeImports(`import {a} from './one.ts'; import {b} from "./two.ts"; import './effect.ts'; const c=import("./three.ts"); import fs from 'node:fs';`), ['./one.ts','./two.ts','./effect.ts','./three.ts']);
});
test('missing dispatcher fails closed instead of producing an empty green scan', () => {
  assert.throws(() => agentDispatchOps('if(!strcmp(op,"ping")) return 1;'), /definition missing/);
});
