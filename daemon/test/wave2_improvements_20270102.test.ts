import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, isAbsolute } from 'node:path';

import {
  CaptureControls,
  compactCaptureControlsReply,
  emptyCaptureConfig,
  mergeCaptureConfigPatch,
} from '../src/capture_controls.ts';
import { classifyTriagePhase } from '../src/app_analyze.ts';
import {
  armTrace,
  collectTrace,
  recordTrace,
  traceStats,
  analyzeVmpTrace,
} from '../src/trace_store.ts';
import { errorHint } from '../src/error_codes.ts';
import { splitJavaCallParams, validateJavaCallArgs } from '../src/java_call_args.ts';
import { annotateRootWatchStatus } from '../src/root_watch_model.ts';
import { assembleHttpExchanges, formatHttpExchangesView, type TlsChunk } from '../src/http_exchange.ts';
import { MCP_MAP, handleMcp } from '../src/mcp.ts';
import { sessions } from '../src/session_store.ts';
import { getOperations, targetResource } from '../src/operation_host.ts';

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

// ---- Item 1: capture_controls 4x payload bloat fix -----------------------------------------

test('Wave2 #1: compactCaptureControlsReply shrinks bloated 200KB reply into ~2-6KB summary and hoists runtimeToken', () => {
  const nativeMethods = [
    { id: 'native.SSL_write', symbol: 'SSL_write', families: 16, backend: 'native', requested: true, active: true, authorized: true, state: 'installed', ownedSlots: 4, extraPad: 'x'.repeat(200) },
    { id: 'native.SSL_read', symbol: 'SSL_read', families: 16, backend: 'native', requested: true, active: true, authorized: true, state: 'installed', ownedSlots: 4, extraPad: 'x'.repeat(200) },
    { id: 'native.openat', symbol: 'openat', families: 128, backend: 'native', requested: false, active: false, authorized: true, state: 'not-armed', ownedSlots: 0, extraPad: 'x'.repeat(200) },
  ];
  const javaMethods = Array.from({ length: 90 }, (_, i) => ({
    id: `java.javax.crypto.Cipher#method${i}([B)`,
    class: 'javax.crypto.Cipher',
    method: `method${i}`,
    params: '[B',
    families: i % 2 === 0 ? 4 : 1,
    backend: 'java',
    requested: false,
    active: false,
    state: 'not-installed',
    detailBlob: 'y'.repeat(400),
  }));
  const allMethods = [...nativeMethods, ...javaMethods];
  const runtime = {
    token: 'tok_abc123def456',
    policy: 'd=0,h=0,s=0,a=0,t=1,e=0,y=0',
    native: { supported: true, on: true, revision: '4', methods: nativeMethods },
    java: { supported: true, discovered: true, truncated: false, on: false, revision: '4', methods: javaMethods },
    methods: allMethods,
  };
  const results = allMethods.map((m) => ({ id: m.id, expected: m.active, active: m.active, ok: true, state: m.state }));
  const receipts = [
    { op: 'host-drain', result: { ok: true, drained: 0 } },
    { op: 'capture_stop', result: { ok: true, on: false } },
    { op: 'capture_methods', args: { action: 'set' }, result: { ok: true, methods: nativeMethods } },
    { op: 'capture_start', args: { cryptoModule: '' }, result: { ok: true, on: true, sslWrite: 4, sslRead: 4 } },
  ];
  const bloatedReply = {
    ok: true,
    serial: 'fixturePhone',
    deviceId: '00000000-0000-4000-8000-000000000001',
    package: 'com.demo.app',
    session: 's1',
    revision: 3,
    config: emptyCaptureConfig(),
    pending: false,
    pendingReason: null,
    controller: { epoch: '1', heldByThisHost: true },
    armedSummary: { activeCount: 2, activeMethods: ['native.SSL_write', 'native.SSL_read'], totalOwnedSlots: 8, tlsActive: true, javaActive: false },
    timingsMs: { total: 120 },
    tlsNote: 'hooked caller importer GOT slots',
    history: [],
    lastApplied: { session: 's1', revision: 3 },
    lastIntent: { id: 'i1', state: 'applied', stage: 'readback', results, receipts, at: 1 },
    automaticApply: false,
    foreignOwner: false,
    _operation: { id: 'op1', state: 'succeeded' },
    runtime,
    catalogs: { native: runtime.native, java: runtime.java, methods: allMethods, historical: false },
    results,
    receipts,
  };

  const rawBytes = Buffer.byteLength(JSON.stringify(bloatedReply, null, 2), 'utf8');
  assert.ok(rawBytes > 120_000, `expected raw reply > 120KB, got ${rawBytes}`);

  const compact = compactCaptureControlsReply(bloatedReply);
  const compactBytes = Buffer.byteLength(JSON.stringify(compact, null, 2), 'utf8');
  assert.ok(compactBytes < 12_000, `expected compact reply < 12KB, got ${compactBytes}`);
  assert.equal(compact.ok, true);
  assert.equal(compact.runtimeToken, 'tok_abc123def456');
  assert.equal(compact.revision, 3);
  assert.equal(compact.tlsNote, 'hooked caller importer GOT slots');
  assert.deepEqual(compact._operation, { id: 'op1', state: 'succeeded' });
  assert.equal(compact.runtime, undefined);
  assert.equal(compact.catalogs, undefined);
  assert.equal(compact.results, undefined);
  assert.equal(compact.receipts, undefined);
  assert.equal(compact.catalogSummary.total, 93);
  assert.equal(compact.catalogSummary.nativeCount, 3);
  assert.equal(compact.catalogSummary.javaCount, 90);
  assert.deepEqual(compact.catalogSummary.byFeature.tls, ['native.SSL_write', 'native.SSL_read']);
  assert.deepEqual(compact.catalogSummary.activeMethodIds, ['native.SSL_write', 'native.SSL_read']);
  assert.equal(compact.receiptsSummary.total, 4);
  assert.equal(compact.receiptsSummary.okCount, 4);
  assert.equal(compact.receiptsSummary.failedCount, 0);
  assert.equal(compact.resultsSummary.activeCount, 2);
  assert.equal(compact.lastIntent.results, undefined);
  assert.equal(compact.lastIntent.receipts, undefined);
  assert.equal(compact.lastIntent.receiptsSummary.total, 4);
  assert.match(compact.compactNote, /verbose:true/);

  // Schema exposes optional verbose flag
  const tool = MCP_MAP.get('capture_controls');
  assert.ok(tool);
  assert.equal(tool.inputSchema.properties.verbose?.type, 'boolean');
});

// ---- Item 2: capture_controls auto-default methods + missing expectedRevision --------------

test('Wave2 #2: capture_controls auto-populates methods on patch enable and reports clear missing expectedRevision / runtimeToken errors', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'adh-wave2-cc-'));
  const pkg = 'com.adh.wave2';
  const scope = { serial: 'fixturePhone', package: pkg, session: 's_w2' };
  const n: any = {
    supported: true, ok: true, catalog: 'native/w2', revision: '1', on: false, authorized: true,
    methods: [
      { id: 'native.SSL_write', symbol: 'SSL_write', families: 16, requested: false, requires: [], ownedSlots: 0, active: false, state: 'not-armed' },
      { id: 'native.SSL_read', symbol: 'SSL_read', families: 16, requested: false, requires: [], ownedSlots: 0, active: false, state: 'not-armed' },
    ],
  };
  const j: any = { supported: true, ok: true, catalog: 'java/w2', revision: '1', on: false, settling: false, discovered: true, truncated: false, methods: [] };
  let policy = 'd=0,h=0,s=0,a=0,t=0,e=0,y=0';
  const target: any = {
    sessionId: scope.session, package: pkg, process: pkg, online: true, pid: 10, uid: 10001, starttimeTicks: '10',
    deviceBinding: { serial: scope.serial, package: pkg, process: { pid: 10, uid: 10001, starttimeTicks: '10', name: pkg } },
    caps: { ops: ['capture_methods', 'java_capture', 'capture_policy', 'capture_stop', 'capture_start'] },
  };
  const command = async (_sid: string, op: string, args: any = {}) => {
    if (op === 'capture_methods') {
      if (args.action === 'set') {
        const bits = String(args.selection ?? '');
        n.methods.forEach((m: any, idx: number) => { m.requested = bits[idx] === '1'; });
        n.revision = String(Number(n.revision) + 1);
      }
      return structuredClone(n);
    }
    if (op === 'java_capture') return structuredClone(j);
    if (op === 'capture_policy') {
      if (args.action !== 'status' && policy !== args.families) {
        policy = args.families;
        n.revision = String(Number(n.revision) + 1);
        j.revision = String(Number(j.revision) + 1);
      }
      return { ok: true, policy };
    }
    if (op === 'capture_stop') {
      n.on = false;
      n.methods.forEach((m: any) => { m.ownedSlots = 0; m.active = false; m.state = 'not-armed'; });
      return { ok: true, on: false, pendingSlots: 0, javaPending: 0 };
    }
    if (op === 'capture_start') {
      n.on = true;
      n.methods.forEach((m: any) => {
        if (m.requested) { m.ownedSlots = 1; m.active = true; m.state = 'installed'; }
      });
      return { ok: true, on: true };
    }
    throw new Error(`unexpected ${op}`);
  };

  try {
    // Pure mergeCaptureConfigPatch auto-defaults omitted or empty methods when enabling from empty state
    const mergedOmitted = mergeCaptureConfigPatch(emptyCaptureConfig(), { features: { tls: { enabled: true } } }, n.methods);
    assert.deepEqual(mergedOmitted.features.tls, { enabled: true, methods: ['native.SSL_write', 'native.SSL_read'] });

    const mergedEmpty = mergeCaptureConfigPatch(emptyCaptureConfig(), { features: { tls: { enabled: true, methods: [] } } }, n.methods);
    assert.deepEqual(mergedEmpty.features.tls, { enabled: true, methods: ['native.SSL_write', 'native.SSL_read'] });

    // Preserves previously selected subset when re-enabling or disabling without specifying methods
    const customBase = emptyCaptureConfig();
    customBase.features.tls = { enabled: false, methods: ['native.SSL_write'] };
    const mergedPreserve = mergeCaptureConfigPatch(customBase, { features: { tls: { enabled: true } } }, n.methods);
    assert.deepEqual(mergedPreserve.features.tls, { enabled: true, methods: ['native.SSL_write'] });

    const ctrl = new CaptureControls(dir, {
      target: () => target,
      command,
      verify: async () => {},
      held: () => false,
      drain: async () => ({ ok: true }),
      pause: () => {},
      resume: () => {},
      ensureDrain: () => {},
    });

    const st0 = await ctrl.status(scope);
    assert.equal(st0.revision, 0);

    // Omitting expectedRevision gives clear actionable message instead of "another page modified it"
    await assert.rejects(
      () => ctrl.change({ ...scope, patch: { features: { tls: { enabled: true } } } }, true),
      (e: any) => e?.code === 'STALE_CAPTURE_CONFIG' &&
        e?.currentRevision === 0 &&
        /expectedRevision is required \(currentRevision=0\)/.test(String(e?.message)),
    );

    // Omitting runtimeToken includes currentRuntimeToken in both error object and error message
    await assert.rejects(
      () => ctrl.change({ ...scope, expectedRevision: 0, patch: { features: { tls: { enabled: true } } }, confirmRisk: true }, true),
      (e: any) => e?.code === 'STALE_CAPTURE_RUNTIME' &&
        e?.currentRuntimeToken === st0.runtime!.token &&
        String(e?.message).includes(st0.runtime!.token),
    );

    // Omitting confirmRisk rejects with CAPTURE_CONFIRM_REQUIRED (and errorHint points to confirmRisk:true)
    await assert.rejects(
      () => ctrl.change({ ...scope, expectedRevision: 0, runtimeToken: st0.runtime!.token, patch: { features: { tls: { enabled: true } } } }, true),
      (e: any) => e?.code === 'CAPTURE_CONFIRM_REQUIRED',
    );
    assert.match(errorHint('CAPTURE_CONFIRM_REQUIRED') ?? '', /confirmRisk:true/);

    // Full apply with omitted `methods` auto-populates SSL_write + SSL_read and succeeds!
    const applied: any = await ctrl.change({
      ...scope,
      expectedRevision: 0,
      runtimeToken: st0.runtime!.token,
      patch: { features: { tls: { enabled: true } } },
      confirmRisk: true,
    }, true);
    assert.equal(applied.ok, true);
    assert.equal(applied.applied, true);
    assert.deepEqual(applied.armedSummary?.activeMethods, ['native.SSL_write', 'native.SSL_read']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---- Item 3: analyze_app(triage=true) honest handling on P5 default 0-family policy --------

test('Wave2 #3: classifyTriagePhase keeps ok:true with captureSkipped:true and nextStep when only capture_on hit 0 active families', () => {
  const triageRes = {
    recipe: 'triage',
    session: 's_temu',
    package: 'com.einnovation.temu',
    ok: false,
    steps: [
      { step: 'caps', ok: true, ms: 1 },
      { step: 'maps', ok: true, ms: 20 },
      { step: 'dexfiles', ok: true, ms: 30 },
      { step: 'capture_on', ok: false, ms: 5, error: '0 capture hooks installed (no requested hook families were active or matched loaded modules)' },
      { step: 'observe', ok: true, ms: 100 },
    ],
    summary: { regions: 1200, crypto: 0, net: 0 },
  };
  const out = classifyTriagePhase(triageRes, 's_temu');
  assert.equal(out.phase.ok, true);
  assert.equal(out.phase.captureSkipped, true);
  assert.match(String(out.phase.note), /P5|0 active families/i);
  assert.match(String(out.nextStep), /capture_controls\(action="apply"/);

  // If a real step like maps also failed, triage must remain ok:false!
  const realFail = {
    ...triageRes,
    steps: [
      ...triageRes.steps,
      { step: 'maps', ok: false, ms: 10, error: 'session offline' },
    ],
  };
  const outFail = classifyTriagePhase(realFail, 's_temu');
  assert.equal(outFail.phase.ok, false);
  assert.equal(outFail.phase.captureSkipped, undefined);
});

// ---- Item 4: trace_session tracePath, CONFIRMATION_REQUIRED, replayNotice, C stopReason ----

test('Wave2 #4: trace_session includes tracePath/metaPath, CONFIRMATION_REQUIRED on arm, replayNotice on collect, and C record-cap stopReason', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave2-trace-'));
  const rows = [
    { addr: '0x70001000', text: 'mov x0, #1' },
    { addr: '0x70001004', text: 'ret' },
  ];
  const cmd = async (op: string, args: Record<string, unknown>) => {
    if (op === 'native_hook' && args.action === 'status') return { ok: true, status: { hooks: [] } };
    if (op === 'native_hook' && args.action === 'hook') return { ok: true, hookId: 5 };
    if (op === 'native_hook' && args.action === 'unhook') return { ok: true };
    if (op === 'qbdi_trace' && args.trigger === 'arm_next_hit') return { ok: true, armed: true, state: 'armed', traceId: 21 };
    if (op === 'qbdi_trace' && args.trigger === 'poll_next_hit') {
      return { ok: true, ready: true, state: 'ready', traceId: 21, mode: 'full', execution: 'next-hit-hook', count: rows.length, seen: rows.length, complete: true, stopReason: 'completed' };
    }
    if (op === 'qbdi_trace') {
      return { ok: true, traceId: 22, mode: 'full', count: rows.length, seen: rows.length, complete: true, stopReason: 'completed' };
    }
    if (op === 'qbdi_read') {
      if (args.release) return { ok: true, released: true };
      const slice = rows.map((r, i) => ({ ...r, seq: i }));
      return { ok: true, traceId: args.traceId, offset: 0, nextOffset: slice.length, total: slice.length, insns: slice };
    }
    throw new Error(`unexpected ${op}`);
  };

  try {
    // arm without confirm:true throws OperationError('CONFIRMATION_REQUIRED', ...)
    await assert.rejects(
      () => armTrace('s1', { addr: '0x70001000' }, cmd),
      (e: any) => e?.code === 'CONFIRMATION_REQUIRED' && /confirm:true required/.test(String(e?.message)),
    );
    assert.match(errorHint('CONFIRMATION_REQUIRED') ?? '', /confirm:true/);

    // recordTrace returns absolute tracePath & metaPath
    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x70001000' }, cmd);
    assert.ok(isAbsolute(rec.tracePath) && rec.tracePath.endsWith('.jsonl') && existsSync(rec.tracePath));
    assert.ok(isAbsolute(rec.metaPath) && rec.metaPath.endsWith('.json') && existsSync(rec.metaPath));

    // traceStats returns tracePath & metaPath
    const stats = await traceStats(root, rec.id);
    assert.equal(stats.tracePath, rec.tracePath);
    assert.equal(stats.metaPath, rec.metaPath);

    // arm + collect returns tracePath, metaPath, and replayNotice
    await armTrace('s1', { confirm: true, addr: '0x70001000' }, cmd);
    const collected = await collectTrace(root, 's1', { waitMs: 50 }, cmd);
    assert.equal(collected.ok, true);
    assert.ok(isAbsolute(collected.tracePath) && existsSync(collected.tracePath));
    assert.ok(isAbsolute(collected.metaPath) && existsSync(collected.metaPath));
    assert.match(String(collected.replayNotice), /shadow replay BEFORE the original call ran/i);

    // Verify qbdi_trace.c distinguishes record-cap (retvalValid=false) vs completed-truncated
    const qbdiSrc = readFileSync(join(import.meta.dirname, '..', '..', 'agent', 'src', 'trace', 'qbdi_trace.c'), 'utf8');
    assert.match(qbdiSrc, /ctx\.cap_hit\s*\?\s*"record-cap"/);
    assert.match(qbdiSrc, /"completed-truncated"/);
    assert.match(qbdiSrc, /!ctx\.time_hit\s*&&\s*!ctx\.cap_hit/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---- Item 5: trace_session(action="vmp") compact default summary ---------------------------

test('Wave2 #5: analyzeVmpTrace defaults to compact summary (windows<=16, sequencePreview<=32, topTargets<=12) and expands with detail:true', async () => {
  const root = mkdtempSync(join(tmpdir(), 'adh-wave2-vmp-'));
  try {
    const handlers = Array.from({ length: 20 }, (_, i) => `0x${(0x5000 + i * 0x40).toString(16)}`);
    const rows: Array<{ addr: string; text: string }> = [];
    // 120 dispatches * 20 insns = 2400 rows (>1000 -> 32 timeline buckets internally)
    for (let d = 0; d < 120; d++) {
      const h = handlers[d % handlers.length];
      rows.push({ addr: '0x4000', text: 'br x8' });
      const base = parseInt(h, 16);
      for (let k = 0; k < 19; k++) {
        rows.push({ addr: `0x${(base + k * 4).toString(16)}`, text: k % 3 === 0 ? 'eor x0, x0, x1' : 'add x2, x2, #1' });
      }
    }
    const cmd = async (op: string, args: any) => {
      if (op === 'qbdi_trace') return { ok: true, traceId: 33, mode: 'full', count: rows.length, seen: rows.length, complete: true, stopReason: 'completed' };
      if (args.release) return { ok: true };
      const off = Number(args.offset ?? 0), lim = Number(args.limit ?? 128);
      const slice = rows.slice(off, off + lim).map((r, i) => ({ ...r, seq: off + i }));
      return { ok: true, traceId: 33, offset: off, nextOffset: off + slice.length, total: rows.length, insns: slice };
    };
    const rec = await recordTrace(root, 's1', { confirm: true, addr: '0x4000' }, cmd);

    const compact = await analyzeVmpTrace(root, rec.id);
    assert.equal(compact.totalWindows, 32);
    assert.equal(compact.windowsTruncated, true);
    assert.equal(compact.windows.length, 16);
    assert.equal(compact.foldedHandlers.sequencePreview.length, 32);
    assert.equal(compact.foldedHandlers.totalTransitions, 120);
    assert.equal(compact.foldedHandlers.sequencePreviewTruncated, true);
    assert.equal(compact.likelyVmpDispatchers[0].topTargets.length, 12);
    assert.match(String(compact.detailHint), /detail:true/);

    const full = await analyzeVmpTrace(root, rec.id, { detail: true });
    assert.equal(full.totalWindows, 32);
    assert.equal(full.windowsTruncated, undefined);
    assert.equal(full.windows.length, 32);
    assert.equal(full.foldedHandlers.sequencePreview.length, 120);
    assert.equal(full.foldedHandlers.totalTransitions, 120);
    assert.equal(full.likelyVmpDispatchers[0].topTargets.length, 20);
    assert.equal(full.detailHint, undefined);

    const tool = MCP_MAP.get('trace_session');
    assert.equal(tool?.inputSchema.properties.detail?.type, 'boolean');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---- Item 6: script_eval top-level emit alias + concise adh.* doc --------------------------

test('Wave2 #6: script_eval binds top-level global emit alias and documents adh.* + emit(...)', () => {
  const src = readFileSync(join(import.meta.dirname, '..', '..', 'agent', 'src', 'script', 'script_eval.c'), 'utf8');
  assert.match(src, /JS_SetPropertyStr\(ctx,\s*global,\s*"emit",\s*JS_NewCFunction\(ctx,\s*js_adh_emit,\s*"emit"/);
  const desc = MCP_MAP.get('script_eval')?.description ?? '';
  assert.match(desc, /adh\.emit\(\.\.\.\)/);
  assert.match(desc, /global `emit\(\.\.\.\)`/);
  assert.match(desc, /adh\.mem\.\{/);
  assert.match(desc, /adh\.mod\.\{/);
});

// ---- Item 7: error_codes.ts actionable hints -----------------------------------------------

test('Wave2 #7: errorHint covers CONTROL_REQUIRED (--auto-control + adh run) and TARGET_DENIED (analyze_app autoScope)', () => {
  const ctrl = errorHint('CONTROL_REQUIRED') ?? '';
  assert.match(ctrl, /operations\(action="snapshot"/);
  assert.match(ctrl, /adh call <tool> --auto-control/);
  assert.match(ctrl, /adh run <tool>/);

  const deniedPkg = errorHint('TARGET_DENIED', 'package com.einnovation.temu is not in allowlist') ?? '';
  assert.match(deniedPkg, /analyze_app\(package="com\.einnovation\.temu", autoScope=true\)/);

  const deniedGeneric = errorHint('TARGET_DENIED', 'target not in scope') ?? '';
  assert.match(deniedGeneric, /analyze_app\(package="<pkg>", autoScope=true\)/);
});

// ---- Item 8: java_hook & java_call JVM descriptor compatibility + params example -----------

test('Wave2 #8: java_call & java_hook decode JVM descriptors and document params examples', () => {
  assert.deepEqual(
    splitJavaCallParams('(Landroid/content/Context;JLjava/lang/String;[B)Ljava/lang/String;'),
    ['android.content.Context', 'long', 'java.lang.String', '[B'],
  );
  assert.deepEqual(
    splitJavaCallParams('([Ljava/lang/Object;I[[BZCSFD)V'),
    ['[Ljava.lang.Object;', 'int', '[[B', 'boolean', 'char', 'short', 'float', 'double'],
  );
  assert.deepEqual(splitJavaCallParams('()V'), []);

  // validateJavaCallArgs accepts matching JVM descriptor + args and rejects mismatched/malformed ones
  assert.equal(
    validateJavaCallArgs({
      params: '(IJLjava/lang/String;[B)Ljava/lang/String;',
      args: [42, 1700000000000, 'hello', { $bytesHex: 'cafebabe' }],
    }).ok,
    true,
  );
  assert.equal(validateJavaCallArgs({ params: '()V', args: [] }).ok, true);

  const badArity = validateJavaCallArgs({ params: '(IJ)V', args: [1] });
  assert.equal(badArity.ok, false);
  const badDesc = validateJavaCallArgs({ params: '(Landroid/content/Context', args: [null] });
  assert.equal(badDesc.ok, false);
  if (!badDesc.ok) assert.match(badDesc.error, /malformed JVM descriptor/i);

  // MCP schemas carry concrete example & JVM descriptor note
  for (const name of ['java_hook', 'java_call']) {
    const desc = MCP_MAP.get(name)?.inputSchema.properties.params?.description ?? '';
    assert.match(desc, /android\.content\.Context,long,java\.lang\.String,byte\[\]/);
    assert.match(desc, /\(Landroid\/content\/Context;JLjava\/lang\/String;\[B\)/);
  }

  // Both C++ files decode JVM descriptors starting with '('
  const rootDir = join(import.meta.dirname, '..', '..');
  assert.match(readFileSync(join(rootDir, 'agent', 'src', 'hook', 'java_lsplant.cpp'), 'utf8'), /split_jvm_descriptor_params/);
  assert.match(readFileSync(join(rootDir, 'agent', 'src', 'runtime', 'java_call.cpp'), 'utf8'), /split_jvm_call_descriptor/);
});

// ---- Item 9: root_watch allThreads short-lived thread blind-spot mitigation ----------------

test('Wave2 #9: root_watch tightens allThreads rescan to 5ms and annotates 0-sample allThreads status', () => {
  const zeroAll = annotateRootWatchStatus({ running: false, samples: 0, committedSeq: 0 }, { allThreads: true });
  assert.match(String(zeroAll.note), /\/proc\/<pid>\/task/);
  assert.match(String(zeroAll.note), /perCpu:true/);
  assert.match(String(zeroAll.note), /ebpf_uprobe/);

  const nonZeroAll = annotateRootWatchStatus({ running: false, samples: 2, committedSeq: 2 }, { allThreads: true });
  assert.equal(nonZeroAll.note, undefined);

  const singleTid = annotateRootWatchStatus({ running: false, samples: 0, committedSeq: 0 }, { allThreads: false });
  assert.equal(singleTid.note, undefined);

  const cSrc = readFileSync(join(import.meta.dirname, '..', '..', 'tools', 'native', 'root_watch.c'), 'utf8');
  assert.match(cSrc, /next_scan\s*=\s*millis\(\)\s*\+\s*5;/);
  assert.match(cSrc, /next_scan\s*=\s*now\s*\+\s*5;/);
  assert.match(cSrc, /all_threads\s*\?\s*5\s*:\s*50/);

  const rwDesc = MCP_MAP.get('root_watch')?.description ?? '';
  assert.match(rwDesc, /~5ms/);
  assert.match(rwDesc, /short-lived newly spawned threads/);
});

// ---- MCP handleMcp preserves explicit CONFIRMATION_REQUIRED error code ---------------------

test('Wave2 #4b: handleMcp preserves CONFIRMATION_REQUIRED for trace_session arm without confirm', async () => {
  const sid = 'wave2-test-arm-confirm-session';
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.adh.wave2',
    process: 'com.adh.wave2',
    pid: 9911,
    uid: 10300,
    starttimeTicks: '555',
    online: true,
    connectedAt: Date.now(),
    caps: { ops: ['qbdi_trace', 'qbdi_read', 'native_hook'] },
  } as any);
  try {
    const snap = getOperations().snapshot(targetResource(sid));
    const res = await invokeMcp({
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: {
        name: 'trace_session',
        arguments: {
          action: 'arm',
          session: sid,
          symLib: 'libdemo.so',
          symbol: 'sign',
          _operation: {
            expectedRevision: snap.revision,
            controlEpoch: snap.epoch,
            hostEpoch: snap.hostEpoch,
          },
        },
      },
    });
    const payload = JSON.parse(res.result.content[0].text);
    assert.equal(payload.ok, false);
    assert.equal(payload.code, 'CONFIRMATION_REQUIRED');
    assert.match(String(payload.error), /confirm:true required/);
    assert.match(String(payload.hint), /confirm:true/);
  } finally {
    sessions.delete(sid);
  }
});

// ---- Item 10-12 (Temu final findings): heatmap bulk validation, HTTP summary meta, blob path ----

test('Wave2 #10: formatHttpExchangesView exposes structured method/host/url in summary and full views', () => {
  const req1 = 'POST /api/v1/sign HTTP/1.1\r\nHost: api.temu.com\r\nContent-Length: 2\r\n\r\n{}';
  const res1 = 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK';
  const chunks: TlsChunk[] = [
    { id: 1, sessionId: 's1', func: 'SSL_write', hex: Buffer.from(req1).toString('hex'), inl: req1.length, tsNs: 1, ts: 1000, conn: '0x1' },
    { id: 2, sessionId: 's1', func: 'SSL_read', hex: Buffer.from(res1).toString('hex'), inl: res1.length, tsNs: 2, ts: 1001, conn: '0x1' },
    // Unmatched response must still serialize cleanly without method/host/url
    { id: 3, sessionId: 's1', func: 'SSL_read', hex: Buffer.from(res1).toString('hex'), inl: res1.length, tsNs: 3, ts: 1002, conn: '0x2' },
  ];
  const assembled = assembleHttpExchanges(chunks);

  const summary = formatHttpExchangesView(assembled);
  assert.equal(summary.mode, 'summary');
  const first: any = summary.exchanges[0];
  assert.equal(first.method, 'POST');
  assert.equal(first.host, 'api.temu.com');
  assert.equal(first.url, 'https://api.temu.com/api/v1/sign');
  assert.equal(first.label, 'POST https://api.temu.com/api/v1/sign');
  const unmatched: any = summary.exchanges[1];
  assert.equal(unmatched.method, undefined);
  assert.equal(unmatched.host, undefined);
  assert.equal(unmatched.url, undefined);

  const full = formatHttpExchangesView(assembled, { seq: 1 });
  assert.equal(full.mode, 'full');
  const fullFirst: any = full.exchanges[0];
  assert.equal(fullFirst.method, 'POST');
  assert.equal(fullFirst.host, 'api.temu.com');
  assert.equal(fullFirst.url, 'https://api.temu.com/api/v1/sign');
});

test('Wave2 #11-12: capture_detail documents blobs[].slice.data and AgentCapabilities validates heatmap (40B)', () => {
  const capDesc = MCP_MAP.get('capture_detail')?.description ?? '';
  assert.match(capDesc, /blobs\[\]\.slice\.data/);

  const httpDesc = MCP_MAP.get('http_exchanges')?.description ?? '';
  assert.match(httpDesc, /method,\s*host,\s*url/);

  const ktSrc = readFileSync(
    join(import.meta.dirname, '..', '..', 'device', 'daemon', 'src', 'main', 'java', 'com', 'adh', 'daemon', 'device', 'AgentCapabilities.kt'),
    'utf8',
  );
  assert.match(ktSrc, /mode == "heatmap"/);
  assert.match(ktSrc, /\(mode == "heatmap" && recBytes == 40\)/);
});
