import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  setPath,
  applyArgsPatches,
  oracleRecord,
  oracleReplay,
  oracleDiff,
  dropOracle,
} from '../src/oracle.ts';
import {
  HookPlans,
  validatePlan,
  validateEarlyPlan,
  legacyPlan,
  hookPlanSchemaDoc,
} from '../src/hook_plans.ts';
import { hookPlanAction } from '../src/hook_plan_host.ts';
import { inspectArm64PatchWindow, checkLiveVmpHazard } from '../src/vmp_patch_guard.ts';
import { recordTrace, armTrace, collectTrace } from '../src/trace_store.ts';
import { describeTool } from '../src/operation_registry.ts';
import { validateCaptureConfig } from '../src/capture_controls.ts';
import {
  annotateRootWatchStatus,
  projectRootSample,
  normalizeRootWatch,
  ARM64_REG_ORDER,
} from '../src/root_watch_model.ts';
import { resolveRootWatchAddresses } from '../src/root_watch_device.ts';
import { HTTP_EXCHANGE_CAVEAT, assembleHttpExchanges } from '../src/http_exchange.ts';
import { classify } from '../src/capture_model.ts';
import { readDeviceFile } from '../src/fs_browse.ts';
import { errorHint } from '../src/error_codes.ts';
import { MCP_MAP, handleMcp } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';

function invokeMcp(body: Record<string, unknown>): Promise<any> {
  return new Promise((resolve) => {
    let raw = '';
    const res: any = {
      writeHead() {},
      end(chunk?: string) {
        if (chunk) raw += chunk;
        resolve(raw ? JSON.parse(raw) : null);
      },
    };
    void handleMcp(JSON.stringify(body), res);
  });
}

function wordsToBuf(words: number[]): Buffer {
  const b = Buffer.alloc(words.length * 4);
  for (let i = 0; i < words.length; i++) b.writeUInt32LE(words[i] >>> 0, i * 4);
  return b;
}

// ---- Item 1: oracle args[0] patch normalization + no-op/bad-path rejection ----------------

test('Wave3 #1: oracle normalizes args[0]/args.0/[0]/0, echoes patched+argsSummary, supports variant name, and rejects no-op/bad patches', async () => {
  assert.deepEqual(setPath(['hello', 2], 'args[0]', 'hellp'), ['hellp', 2]);
  assert.deepEqual(setPath(['hello', 2], 'args.0', 'hellp'), ['hellp', 2]);
  assert.deepEqual(setPath(['hello', 2], '[0]', 'hellp'), ['hellp', 2]);
  assert.deepEqual(setPath(['hello', 2], '0', 'hellp'), ['hellp', 2]);
  assert.deepEqual(
    setPath([101, [{ $bytesHex: '4142' }]], 'args[1][0].$bytesHex', '4344'),
    [101, [{ $bytesHex: '4344' }]],
  );

  // Non-integer root index and out-of-bounds index are rejected loudly
  const badKey = applyArgsPatches(['hello', 2], [{ path: 'foo[0]', value: 'x' }]);
  assert.equal(badKey.ok, false);
  if (!badKey.ok) {
    assert.equal(badKey.code, 'PATCH_INVALID_PATH');
    assert.match(badKey.error, /length=2/);
  }
  const oob = applyArgsPatches(['hello', 2], [{ path: 'args[5]', value: 'x' }]);
  assert.equal(oob.ok, false);
  if (!oob.ok) assert.equal(oob.code, 'PATCH_INVALID_PATH');

  // No-op patch (identical value) fails loud with PATCH_NO_EFFECT instead of falsely reporting insensitive
  const noop = applyArgsPatches(['hello', 2], [{ path: 'args[0]', value: 'hello' }]);
  assert.equal(noop.ok, false);
  if (!noop.ok) assert.equal(noop.code, 'PATCH_NO_EFFECT');

  // Live oracleDiff reproduction of Wave-3B: variant with { name: "str_change", patches: [{ path: "args[0]", value: "hellp" }] }
  let lastArgs: unknown[] = [];
  const fake = {
    sendCmd: async (_s: string, op: string, args: Record<string, unknown>) => {
      if (op === 'java_call') {
        lastArgs = JSON.parse(String(args.args));
        return { ok: true, callId: 1 };
      }
      // Output depends ONLY on args[0], NOT args[1]
      return { ok: true, call: { state: 'done', result: { result: `sig:${String(lastArgs[0])}` } } };
    },
  };
  const rec = await oracleRecord('s1', {
    className: 'com.pdd.Sign', method: 'sign', params: 'java.lang.String,int',
    args: ['hello', 2], extract: 'result',
  }, fake);
  assert.equal(rec.ok, true);
  assert.equal(rec.baseline, 'sig:hello');
  try {
    const diff = await oracleDiff('s1', {
      id: Number(rec.id),
      variants: [
        { name: 'str_change', patches: [{ path: 'args[0]', value: 'hellp' }] },
        { label: 'num_change', patches: [{ path: 'args[1]', value: 99 }] },
      ],
    }, fake);
    assert.equal(diff.ok, true, diff.error);
    assert.deepEqual(diff.diff?.sensitive, ['args[0]']);
    assert.deepEqual(diff.diff?.insensitive, ['args[1]']);
    assert.equal(diff.diff?.rows[0].label, 'str_change');
    assert.equal(diff.diff?.rows[0].same, false);
    assert.equal(diff.diff?.rows[0].patched, true);
    assert.match(String(diff.diff?.rows[0].argsSummary), /hellp/);
    assert.equal(diff.diff?.rows[1].same, true);
    assert.equal(diff.diff?.rows[1].patched, true);
    assert.match(String(diff.diff?.rows[1].argsSummary), /99/);

    // No-op variant in oracleDiff MUST fail with PATCH_NO_EFFECT instead of returning same:true
    const noopDiff = await oracleDiff('s1', {
      id: Number(rec.id),
      variants: [{ name: 'accidental_noop', patches: [{ path: 'args[0]', value: 'hello' }] }],
    }, fake);
    assert.equal(noopDiff.ok, false);
    assert.equal(noopDiff.code, 'PATCH_NO_EFFECT');

    const repNoop = await oracleReplay('s1', {
      id: Number(rec.id),
      patches: [{ path: 'args[0]', value: 'hello' }],
    }, fake);
    assert.equal(repNoop.ok, false);
    assert.equal(repNoop.code, 'PATCH_NO_EFFECT');
  } finally {
    dropOracle(Number(rec.id));
  }

  const oracleDesc = MCP_MAP.get('oracle')?.description ?? '';
  assert.match(oracleDesc, /variants.*action:"diff"/);
  assert.match(oracleDesc, /patches.*action:"replay"/);
});

// ---- Item 2: hook_plans schema, detailed validation, PLAN_NOT_FOUND, import-legacy --------

test('Wave3 #2: hook_plans exposes action="schema", names exact unknown/missing/allowed fields, throws PLAN_NOT_FOUND, and unwraps import-legacy scopes', async () => {
  const lookup = (n: string) => MCP_MAP.get(n);

  // action="schema" is read-only and returns a minimal early-stage-valid example
  assert.equal(describeTool('hook_plans', { action: 'schema' }).mode, 'read');
  const schemaDoc: any = await hookPlanAction({ action: 'schema' }, lookup);
  assert.equal(schemaDoc.ok, true);
  assert.equal(schemaDoc.schemaVersion, 1);
  assert.deepEqual(schemaDoc.requiredFields, ['schemaVersion', 'id', 'title', 'package', 'families', 'steps']);
  const validatedExample = validatePlan(schemaDoc.example, lookup);
  assert.equal(validatedExample.schemaVersion, 1);
  assert.ok(validateEarlyPlan(validatedExample).warnings.length >= 1);
  assert.ok(validateEarlyPlan(validatePlan(schemaDoc.earlyCaptureExample, lookup)).warnings.length >= 1);

  // Unknown + missing fields are named explicitly
  assert.throws(
    () => validatePlan({ name: 'bad', steps: [] }, lookup),
    (e: any) =>
      e?.code === 'INVALID_PLAN' &&
      /unknownFields=\[name\]/.test(e.message) &&
      /missingFields=\[.*schemaVersion.*id.*title.*package.*families.*\]/.test(e.message) &&
      /allowedFields=\[schemaVersion, id, title, package, families, steps, metadata\]/.test(e.message),
  );

  // Wrong schemaVersion names exact expectation
  assert.throws(
    () => validatePlan({ ...schemaDoc.example, schemaVersion: 2 }, lookup),
    (e: any) => e?.code === 'INVALID_PLAN' && /schemaVersion must be integer 1/.test(e.message),
  );

  // Missing families keys name exact missing keys
  assert.throws(
    () => validatePlan({ ...schemaDoc.example, families: { tls: true } }, lookup),
    (e: any) => e?.code === 'INVALID_PLAN' && /missingFields=\[digest, hmac, symmetric, asymmetric, aead, system\]/.test(e.message),
  );

  // Missing digest throws clean PLAN_NOT_FOUND instead of raw Node ENOENT
  const dir = mkdtempSync(join(tmpdir(), 'adh-wave3-hp-'));
  try {
    const plans = new HookPlans(dir);
    assert.throws(
      () => plans.get('a'.repeat(64)),
      (e: any) => e?.code === 'PLAN_NOT_FOUND' && !/ENOENT/.test(String(e?.message)),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // import-legacy unwraps migration-preview { result: { scopeRaw } }, devices scope.get { result: { document } }, and raw JSON strings
  const rawScopeJson = JSON.stringify({ version: 2, packages: ['com.xunmeng.pinduoduo'] });
  const fromPreview = legacyPlan({ ok: true, result: { scopeRaw: rawScopeJson, scopeRevision: 'r1' } }, {}, 'com.xunmeng.pinduoduo', 'pdd-from-preview');
  assert.equal(fromPreview.package, 'com.xunmeng.pinduoduo');

  const fromScopeGet = legacyPlan({ ok: true, result: { document: { packages: ['com.xunmeng.pinduoduo'] } } }, {}, 'com.xunmeng.pinduoduo', 'pdd-from-get');
  assert.equal(fromScopeGet.package, 'com.xunmeng.pinduoduo');

  const fromRawStr = legacyPlan(rawScopeJson, {}, 'com.xunmeng.pinduoduo', 'pdd-from-str');
  assert.equal(fromRawStr.package, 'com.xunmeng.pinduoduo');

  // Real scope mismatch echoes BOTH parsed package and scope packages
  assert.throws(
    () => legacyPlan({ packages: ['com.other.one', 'com.other.two'] }, {}, 'com.xunmeng.pinduoduo', 'pdd-miss'),
    (e: any) =>
      e?.code === 'INVALID_PLAN' &&
      /com\.xunmeng\.pinduoduo/.test(e.message) &&
      /com\.other\.one, com\.other\.two/.test(e.message),
  );
});

// ---- Item 3: vmp_patch_guard mid-function hot-loop guard + heatmap topEdges + retvalNote --

test('Wave3 #3: vmp_patch_guard blocks mid-function callee-saved VMP loops for trace_session without false-positiving on leaf/prologue functions', async () => {
  // Real mid-function VMP loop body: mov w8, w28; ldrsh w9, [x20, x9, lsl #1]; add w8, w8, w9; str w8, [x21]
  const midLoop = wordsToBuf([
    0x2a1c03e8, // mov w8, w28 (orr w8, wzr, w28)
    0x78e97a89, // ldrsh w9, [x20, x9, lsl #1]
    0x0b090108, // add w8, w8, w9
    0xb90002a8, // str w8, [x21]
  ]);
  const vTrace = inspectArm64PatchWindow(midLoop, 'trace_session');
  assert.equal(vTrace.ok, false);
  assert.equal(vTrace.code, 'VMP_PATCH_HAZARD');
  assert.equal(vTrace.hazardKind, 'mid-function-callee-saved-use');
  assert.match(String(vTrace.hint), /mid-function block/);
  assert.match(String(vTrace.hint), /\.eh_frame.*vmp_analyze_binary/);
  assert.match(String(vTrace.hint), /skipInsns\/pcRanges/);
  assert.match(String(vTrace.hint), /allowVmpHazard:true/);

  // Targeted ONLY to trace_session (inline_hook & qbdi_trace stay untouched)
  assert.equal(inspectArm64PatchWindow(midLoop, 'inline_hook').ok, true);
  assert.equal(inspectArm64PatchWindow(midLoop, 'qbdi_trace').ok, true);

  // checkLiveVmpHazard blocks raw addr for trace_session, allows allowVmpHazard:true override, and skips named symbols
  const fakeRead = async () => ({ ok: true, b64: midLoop.toString('base64') });
  const liveBlocked = await checkLiveVmpHazard('s1', { addr: '0x7000352afc', kind: 'trace_session' }, fakeRead);
  assert.equal(liveBlocked.ok, false);
  assert.equal(liveBlocked.code, 'VMP_PATCH_HAZARD');

  const liveBypass = await checkLiveVmpHazard('s1', { addr: '0x7000352afc', kind: 'trace_session', allowVmpHazard: true }, fakeRead);
  assert.equal(liveBypass.ok, true);
  assert.equal(liveBypass.bypassed, true);

  const namedSymbol = await checkLiveVmpHazard('s1', { addr: '0x7000352afc', module: 'libfoo.so', symbol: 'exported_sym', kind: 'trace_session' }, fakeRead);
  assert.equal(namedSymbol.ok, true);

  // Normal leaf function using only x0..x17 must NOT false-positive!
  const leafFn = wordsToBuf([
    0x0b010000, // add w0, w0, w1
    0x531e7400, // lsl w0, w0, #2
    0x4a020000, // eor w0, w0, w2
    0xd65f03c0, // ret
  ]);
  assert.equal(inspectArm64PatchWindow(leafFn, 'trace_session').ok, true);

  // Normal function with stp x29, x30 prologue must NOT false-positive!
  const withPrologue = wordsToBuf([
    0xa9bd7bfd, // stp x29, x30, [sp, #-0x30]!
    0x910003fd, // mov x29, sp
    0x2a1c03e8, // mov w8, w28
    0xd65f03c0, // ret
  ]);
  assert.equal(inspectArm64PatchWindow(withPrologue, 'trace_session').ok, true);

  // Normal Clang callee-save prologue (stp x22, x21, [sp, #-0x30]!) must NOT false-positive!
  const clangCalleePrologue = wordsToBuf([
    0xa9bd57f6, // stp x22, x21, [sp, #-0x30]!
    0xaa0003f5, // mov x21, x0
    0xf94002a8, // ldr x8, [x21]
    0xd65f03c0, // ret
  ]);
  assert.equal(inspectArm64PatchWindow(clangCalleePrologue, 'trace_session').ok, true);
});

test('Wave3 #3b: trace_store recordTrace and collectTrace include topEdges (top 12) on heatmap and retvalNote when retvalValid=false', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave3-trace-'));
  try {
    // 15 heatmap edges (40 bytes each) with varying hit counts
    const buf = Buffer.alloc(15 * 40);
    for (let i = 0; i < 15; i++) {
      const base = i * 40;
      buf.writeBigUInt64LE(BigInt(0x10000000 + i * 0x10), base);
      buf.writeBigUInt64LE(BigInt(0x10001000 + i * 0x10), base + 8);
      buf.writeBigUInt64LE(BigInt((i + 1) * 100), base + 16); // hits: 100 .. 1500
      buf.writeBigUInt64LE(BigInt(10 + i), base + 24);
      buf.writeBigUInt64LE(BigInt(9000 + i), base + 32);
    }

    const cmd = async (op: string, args: Record<string, unknown>) => {
      if (op === 'native_hook' && args.action === 'status') return { ok: true, status: { hooks: [] } };
      if (op === 'native_hook' && args.action === 'hook') return { ok: true, hookId: 8 };
      if (op === 'native_hook' && args.action === 'unhook') return { ok: true, hookId: 8 };
      if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') return { ok: true, armed: true, state: 'armed', traceId: 44 };
      if (op === 'qbdi_trace' && args.trigger === 'poll_next_hit') {
        return {
          ok: true, ready: true, state: 'ready', traceId: 44, mode: 'heatmap', binaryRead: true,
          execution: 'next-hit-hook', count: 15, seen: 50000, complete: false,
          stopReason: 'instruction-budget', retval: '0x1234', retvalValid: false,
        };
      }
      if (op === 'qbdi_trace') {
        return {
          ok: true, traceId: 45, mode: 'heatmap', binaryRead: true,
          count: 15, seen: 50000, complete: false,
          stopReason: 'instruction-budget', retval: '0x1234', retvalValid: false,
        };
      }
      if (op === 'qbdi_read' && args.release === 'true') return { ok: true, released: true };
      if (op === 'qbdi_read') {
        return {
          ok: true, traceId: args.traceId, mode: 'heatmap', format: 'bin', recordBytes: 40,
          offset: 0, nextOffset: 15, total: 15, count: 15, dataB64: buf.toString('base64'),
        };
      }
      throw new Error(`unexpected ${op}`);
    };

    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x10000000', mode: 'heatmap' }, cmd);
    assert.equal(rec.topEdges.length, 12);
    assert.equal(rec.topEdges[0].hits, 1500);
    assert.equal(rec.topEdges[0].from, '0x100000e0');
    assert.equal(rec.topEdges[11].hits, 400);
    assert.equal(rec.retvalNote, 'Target stopped before returning cleanly; retval is raw x0 at stopPc, not a function return value.');

    await armTrace('s1', { confirm: true, addr: '0x10000000', mode: 'heatmap' }, cmd);
    const col = await collectTrace(root, 's1', { waitMs: 50 }, cmd);
    assert.equal(col.topEdges.length, 12);
    assert.equal(col.topEdges[0].hits, 1500);
    assert.equal(col.retvalNote, 'Target stopped before returning cleanly; retval is raw x0 at stopPc, not a function return value.');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---- Item 7: batch_ops allows host-local offline steps without session --------------------

test('Wave3 #7: batch_ops with host-local analysis steps (e.g. dex_search) runs without session even when multiple sessions are online', async () => {
  const prev = [...sessions.entries()];
  sessions.clear();
  sessions.set('pdd-main', { sessionId: 'pdd-main', package: 'com.xunmeng.pinduoduo', process: 'com.xunmeng.pinduoduo', pid: 1001, uid: 10200, starttimeTicks: '1', online: true } as any);
  sessions.set('pdd-titan', { sessionId: 'pdd-titan', package: 'com.xunmeng.pinduoduo', process: 'com.xunmeng.pinduoduo:titan', pid: 1002, uid: 10200, starttimeTicks: '2', online: true } as any);
  try {
    const offlineSpec = describeTool('batch_ops', {
      steps: [
        { tool: 'dex_search', arguments: { sha: '0'.repeat(64), query: 'foo' } },
        { tool: 'dex_search', arguments: { sha: '1'.repeat(64), query: 'bar' } },
      ],
    });
    assert.equal(offlineSpec.mode, 'analysis');
    assert.equal(offlineSpec.session, undefined);

    // Executing through handleMcp must NOT fail with TARGET_REQUIRED or CONTROL_REQUIRED!
    const res = await invokeMcp({
      jsonrpc: '2.0',
      id: 701,
      method: 'tools/call',
      params: {
        name: 'batch_ops',
        arguments: {
          stopOnError: false,
          steps: [
            { tool: 'dumps_list', arguments: {} },
            { tool: 'dex_search', arguments: { sha: 'f'.repeat(64), query: 'needle' } },
          ],
        },
      },
    });
    const body = JSON.parse(res.result.content[0].text);
    assert.notEqual(body.code, 'TARGET_REQUIRED');
    assert.notEqual(body.code, 'CONTROL_REQUIRED');
    assert.equal(body.total, 2);
    assert.equal(body.executed, 2);
    assert.equal(body.results[0].ok, true); // dumps_list ran!
    assert.equal(body.results[1].ok, false); // dex_search ran and reported missing dump, NOT TARGET_REQUIRED!

    // A batch containing a write step still classifies as write!
    const writeSpec = describeTool('batch_ops', {
      steps: [
        { tool: 'dex_search', arguments: { sha: '0'.repeat(64), query: 'foo' } },
        { tool: 'memory_write', arguments: { addr: '0x1000', hex: '41' } },
      ],
    });
    assert.equal(writeSpec.mode, 'write');
  } finally {
    sessions.clear();
    for (const [k, v] of prev) sessions.set(k, v);
  }
});

// ---- Item 8: capture_controls config hint, root_watch breakpoints+scopeNote+regOrder, UTF-8/ASCII, agent C/C++ contracts ----

test('Wave3 #8: capture_controls config without schemaVersion gives actionable patch hint', () => {
  assert.throws(
    () => validateCaptureConfig({ features: { tls: { enabled: true } } }, []),
    (e: any) =>
      e?.code === 'INVALID_CAPTURE_CONFIG' &&
      /patch:\s*\{features:\{\.\.\.\}\}/.test(e.message) &&
      /schemaVersion:\s*1/.test(e.message),
  );
});

test('Wave3 #8b: root_watch resolves module+offset in breakpoints[], adds ebpf_uprobe scopeNote and regOrder', async () => {
  const fakeMaps = async () => ({
    ok: true,
    regions: [
      { start: '7000000000', end: '7000100000', perms: 'r-xp', offset: '0', path: '/data/app/lib/arm64/libdemo.so' },
    ],
  });
  const resolved = await resolveRootWatchAddresses('s1', {
    backend: 'ebpf_uprobe',
    module: 'libdemo.so',
    offset: '0x1000',
    mode: 'x',
    breakpoints: [
      { module: 'libdemo.so', offset: '0x2000', mode: 'x' },
      { addr: 'libdemo.so+0x3000', mode: 'ret' },
    ],
  }, fakeMaps);
  assert.equal(resolved.addr, '0x7000001000');
  assert.equal(resolved.breakpoints[0].addr, '0x7000002000');
  assert.equal(resolved.breakpoints[1].addr, '0x7000003000');

  const spec = normalizeRootWatch(resolved);
  assert.deepEqual(spec.breakpoints, ['bp=0x7000002000:4:x', 'bp=0x7000003000:4:ret']);

  const status = annotateRootWatchStatus({ running: true, backend: 'ebpf_uprobe', attachedThreads: 0 }, { backend: 'ebpf_uprobe' });
  assert.equal(status.scopeNote, 'process-wide kernel uprobe; attachedThreads=0 is normal');

  const sample = projectRootSample(
    { seq: 1, ip: '0x7000001000', regs: Array.from({ length: 33 }, (_, i) => `0x${i.toString(16)}`), stack: { addr: '0x7f000000', requested: 0, got: 0, hex: '' } },
    { registers: true },
  );
  assert.equal(sample.regOrder.length, 33);
  assert.deepEqual(sample.regOrder, [...ARM64_REG_ORDER]);
  assert.equal(sample.regOrder[0], 'x0');
  assert.equal(sample.regOrder[30], 'x30');
  assert.equal(sample.regOrder[31], 'sp');
  assert.equal(sample.regOrder[32], 'pc');

  // MCP schema exposes module+offset on breakpoints items and does not force raw addr
  const bpItems = MCP_MAP.get('root_watch')?.inputSchema.properties.breakpoints.items;
  assert.ok(bpItems.properties.module);
  assert.ok(bpItems.properties.offset);
  assert.equal(bpItems.required, undefined);
});

test('Wave3 #8c: http_exchanges.caveat and native SSL op are pure ASCII (no Windows GBK mojibake) and memory_read_chain clarifies via', () => {
  assert.ok(HTTP_EXCHANGE_CAVEAT.length > 20);
  assert.match(HTTP_EXCHANGE_CAVEAT, /^[\x20-\x7e]+$/);
  const assembled = assembleHttpExchanges([]);
  assert.equal(assembled.caveat, HTTP_EXCHANGE_CAVEAT);

  const w = classify('SSL_write');
  const r = classify('SSL_read');
  assert.equal(w.algo, 'TLS');
  assert.equal(r.algo, 'TLS');
  assert.ok(w.op.length > 0 && /^[\x20-\x7e]+$/.test(w.op));
  assert.ok(r.op.length > 0 && /^[\x20-\x7e]+$/.test(r.op));

  const mrcDesc = MCP_MAP.get('memory_read_chain')?.description ?? '';
  assert.match(mrcDesc, /via.*auto/i);
  assert.match(mrcDesc, /UNSUPPORTED_MEMORY_BACKEND/);
});

test('Wave3 #5/#6/#8d: agent C/C++ contracts for script_eval {base}, native_hook unhook hookId echo, and java_enum jniStubKind', () => {
  const rootDir = join(import.meta.dirname, '..', '..');

  const scriptSrc = readFileSync(join(rootDir, 'agent', 'src', 'script', 'script_eval.c'), 'utf8');
  assert.match(scriptSrc, /JS_GetPropertyStr\(ctx,\s*val,\s*"base"\)/);
  const seDesc = MCP_MAP.get('script_eval')?.description ?? '';
  assert.match(seDesc, /\{base,end,path\}/);
  assert.match(seDesc, /4096/);

  const cmdsSrc = readFileSync(join(rootDir, 'agent', 'src', 'bootstrap', 'agent_cmds.c'), 'utf8');
  assert.match(cmdsSrc, /if\s*\(requested_id\s*>\s*0\)\s*new_id\s*=\s*\(int\)requested_id;/);

  const enumSrc = readFileSync(join(rootDir, 'agent', 'src', 'runtime', 'java_enum.cpp'), 'utf8');
  assert.match(enumSrc, /\\"jniStubKind\\"/);
  assert.match(enumSrc, /"art-shared"/);
  assert.match(enumSrc, /boot\.oat/);
  assert.match(enumSrc, /boot-framework\.oat/);
});

test('Wave3 #9 (sandbox dogfooding): hook_plans expectedLibraryRevision & allowedActions + fs_read readable errors/hints', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-w3-dogfood-'));
  try {
    const plans = new HookPlans(root);
    const validPlan = structuredClone((hookPlanSchemaDoc() as any).example);
    assert.throws(
      () => plans.put(validPlan, undefined as any),
      (e: any) =>
        e?.code === 'STALE_PLAN_LIBRARY' &&
        e?.currentRevision === 0 &&
        /expectedLibraryRevision is required/.test(e.message) &&
        !/undefined/.test(e.message),
    );
    await assert.rejects(
      () => hookPlanAction({ action: 'delete' }, () => undefined),
      (e: any) =>
        e?.code === 'INVALID_ACTION' &&
        /allowed actions:.*schema.*put/i.test(e.message),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }

  await assert.rejects(
    () => readDeviceFile('s1', '/data/data/pkg/files', {}, { send: async () => ({ ok: false, error: 'LOCAL_FS_UNSUPPORTED_TYPE' }) as any }),
    (e: any) => e?.code === 'LOCAL_FS_UNSUPPORTED_TYPE' && /fs_list/.test(e.message),
  );
  await assert.rejects(
    () => readDeviceFile('s1', '/proc/self/status', {}, { send: async () => ({ ok: false, error: 'LOCAL_FS_UNSUPPORTED_FILESYSTEM' }) as any }),
    (e: any) => e?.code === 'LOCAL_FS_UNSUPPORTED_FILESYSTEM' && /pseudo-filesystem/.test(e.message),
  );
  assert.match(errorHint('LOCAL_FS_UNSUPPORTED_TYPE') ?? '', /fs_list/);
  assert.match(errorHint('LOCAL_FS_UNSUPPORTED_FILESYSTEM') ?? '', /maps_query/);
});
