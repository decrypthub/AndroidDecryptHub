import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { MCP_TOOLS, MCP_MAP } from '../src/mcp.ts';
import { TOOL_POLICIES, describeTool } from '../src/operation_registry.ts';
import { inspectArm64PatchWindow, checkLiveVmpHazard } from '../src/vmp_patch_guard.ts';
import {
  stripArm64PacCandidates,
  resolveAddressInMaps,
  annotateNativeHookCapture,
  nativeObservationPayload,
  ensureNativeObservationSupport,
  validateNativeHookDangerGuard,
  summarizeCapturesByThreadPool,
} from '../src/native_hook_args.ts';
import { inspectSessionControlHealth } from '../src/runtime_gateway.ts';
import { sessions } from '../src/session_store.ts';

function u32Buf(words: number[]): Buffer {
  const b = Buffer.alloc(words.length * 4);
  words.forEach((w, i) => b.writeUInt32LE(w >>> 0, i * 4));
  return b;
}

test('TOOL_POLICIES is a complete 1:1 single source of truth for all MCP_TOOLS', () => {
  const mcpNames = MCP_TOOLS.map((t) => t.name).sort();
  const policyNames = Object.keys(TOOL_POLICIES).sort();
  assert.deepEqual(policyNames, mcpNames, 'every MCP tool must have an explicit TOOL_POLICIES entry and no stale entries may remain');

  for (const [toolName, policy] of Object.entries(TOOL_POLICIES)) {
    const toolDef = MCP_MAP.get(toolName);
    assert.ok(toolDef, `MCP_MAP missing ${toolName}`);
    const actionEnum: string[] | undefined = toolDef.inputSchema?.properties?.action?.enum;
    if (policy.readActions) {
      for (const act of policy.readActions) {
        if (Array.isArray(actionEnum)) {
          assert.ok(actionEnum.includes(act), `${toolName} readAction "${act}" is not in inputSchema.properties.action.enum`);
        }
        const spec = describeTool(toolName, { action: act });
        assert.equal(spec.mode, 'read', `${toolName}(action="${act}") must classify as read`);
      }
    }
    if (policy.deviceScoped && toolName !== 'devices' && toolName !== 'hook_plans' && toolName !== 'capture_controls') {
      assert.doesNotThrow(
        () => describeTool(toolName, { deviceId: '11111111-2222-3333-4444-555555555555' }),
        `${toolName} marked deviceScoped must accept explicit deviceId without pre-existing session`,
      );
    }
  }
});

test('inspectArm64PatchWindow allows standard prologues and blocks PLT, <16B clobber, UDF, literal, and x30 VMP hazards', () => {
  // 1. Normal AArch64 prologue: PACIASP; STP x29, x30, [sp, #-32]!; MOV x29, sp; SUB sp, sp, #16; MOV w0, #0; RET
  const normal = u32Buf([0xd503233f, 0xa9be7bfd, 0x910003fd, 0xd10043ff, 0x52800000, 0xd65f03c0]);
  assert.equal(inspectArm64PatchWindow(normal, 'inline_hook').ok, true);
  assert.equal(inspectArm64PatchWindow(normal, 'qbdi_trace').ok, true);

  // 2. PLT import stub: ADRP x16, #0; LDR x17, [x16, #8]; ADD x16, x16, #8; BR x17
  const plt = u32Buf([0x90000010, 0xf9400611, 0x91002210, 0xd61f0220]);
  const pltVerdict = inspectArm64PatchWindow(plt, 'inline_hook');
  assert.equal(pltVerdict.ok, false);
  assert.equal(pltVerdict.code, 'PLT_TRAMPOLINE_HAZARD');
  assert.equal(inspectArm64PatchWindow(plt, 'qbdi_trace').ok, true);

  // 3. <16B short function (8 bytes: MOV w0, #1; RET) followed at +8 by neighbor PACIASP; STP x29, x30, [sp, #-32]!
  const shortClobber = u32Buf([0x52800020, 0xd65f03c0, 0xd503233f, 0xa9be7bfd]);
  const shortVerdict = inspectArm64PatchWindow(shortClobber, 'inline_hook');
  assert.equal(shortVerdict.ok, false);
  assert.equal(shortVerdict.code, 'SHORT_FUNCTION_PATCH_CLOBBER');
  assert.equal(shortVerdict.offsetBytes, 8);

  // Local branch over early RET (CBZ x0, +8; RET; STP x29, x30, [sp, #-32]!; RET) is same function, NOT neighbor clobber
  const localBranchOverRet = u32Buf([0xb4000040, 0xd65f03c0, 0xa9be7bfd, 0xd65f03c0]);
  assert.equal(inspectArm64PatchWindow(localBranchOverRet, 'inline_hook').ok, true);

  // 4. Inline UDF / zero word at +8 inside 16B patch window
  const inlineUdf = u32Buf([0xd503233f, 0x910003fd, 0x0000dead, 0xd65f03c0]);
  const udfVerdict = inspectArm64PatchWindow(inlineUdf, 'inline_hook');
  assert.equal(udfVerdict.ok, false);
  assert.equal(udfVerdict.code, 'VMP_INLINE_DATA_HAZARD');

  // 5. PC-relative LDR x8, #-4 at +16 targeting +12 (inside 16B overwritten prologue!)
  // imm19 = -1 (0x7ffff): 0x58000008 | (0x7ffff << 5) = 0x58ffffe8
  const pcLiteral = u32Buf([0xd503201f, 0xd503201f, 0xd503201f, 0xd503201f, 0x58ffffe8, 0xd65f03c0]);
  const litVerdict = inspectArm64PatchWindow(pcLiteral, 'inline_hook');
  assert.equal(litVerdict.ok, false);
  assert.equal(litVerdict.code, 'VMP_LITERAL_POOL_HAZARD');

  // 6. x30 VMP dispatcher: LDR x9, [x30, #0] (0xf94003c9) — refused for BOTH inline_hook and qbdi_trace!
  const lrDispatch = u32Buf([0xd503201f, 0xf94003c9, 0xd61f0120, 0xd503201f]);
  assert.equal(inspectArm64PatchWindow(lrDispatch, 'inline_hook').code, 'VMP_LR_DISPATCH_HAZARD');
  assert.equal(inspectArm64PatchWindow(lrDispatch, 'qbdi_trace').code, 'VMP_LR_DISPATCH_HAZARD');

  // 7. BL + inline UDF metadata: BL +8 (0x94000002); .word 0x00001234
  const blInlineData = u32Buf([0xa9be7bfd, 0x94000002, 0x00001234, 0xd65f03c0]);
  assert.equal(inspectArm64PatchWindow(blInlineData, 'inline_hook').code, 'VMP_LR_DISPATCH_HAZARD');
  assert.equal(inspectArm64PatchWindow(blInlineData, 'qbdi_trace').code, 'VMP_LR_DISPATCH_HAZARD');
});

test('checkLiveVmpHazard tolerates Android 10-15 --x XOM mappings and honors allowVmpHazard override', async () => {
  const xomRes = await checkLiveVmpHazard('s1', { addr: '0x7500001000', kind: 'inline_hook' }, async () => ({
    ok: false,
    error: 'unreadable (--x execute-only mapping)',
  }));
  assert.equal(xomRes.ok, true);
  assert.equal(xomRes.inspected, false);
  assert.match(String(xomRes.skippedReason), /execute-only/);

  const lrDispatch = u32Buf([0xd503201f, 0xf94003c9, 0xd61f0120, 0xd503201f]);
  const blocked = await checkLiveVmpHazard('s1', { addr: '0x7500001000', kind: 'inline_hook' }, async () => ({
    ok: true,
    b64: lrDispatch.toString('base64'),
  }));
  assert.equal(blocked.ok, false);
  assert.equal(blocked.code, 'VMP_LR_DISPATCH_HAZARD');

  const forced = await checkLiveVmpHazard(
    's1',
    { addr: '0x7500001000', kind: 'inline_hook', allowVmpHazard: true },
    async () => ({ ok: true, b64: lrDispatch.toString('base64') }),
  );
  assert.equal(forced.ok, true);
  assert.equal(forced.bypassed, true);
  assert.match(String(forced.warning), /x30/);
});

test('ARM64 PAC stripping resolves Android 15 39-bit and 48-bit signed return addresses in maps', () => {
  const regions = [
    { start: '7512300000', end: '7512400000', path: '/data/app/com.taobao.taobao/lib/arm64/libsgmain.so' },
    { start: '7fff12340000', end: '7fff12350000', path: '/apex/com.android.runtime/lib64/bionic/libc.so' },
  ];
  // Android 15 39-bit user VA with PAC bits in [54:39] (e.g. 0x005a837512345678 -> 0x7512345678)
  assert.equal(resolveAddressInMaps('0x005a837512345678', regions), 'libsgmain.so+0x45678');
  // 48-bit VA with PAC bits in [55:48] (e.g. 0x003c7fff12340100 -> 0x7fff12340100)
  assert.equal(resolveAddressInMaps('0x003c7fff12340100', regions), 'libc.so+0x100');

  const annotated = annotateNativeHookCapture(
    {
      addr: '0x7512301000',
      x30: '0x005a837512345678',
      bt: ['0x005a837512345678', '0x003c7fff12340100'],
    },
    regions,
  );
  assert.equal(annotated.addrSymbol, 'libsgmain.so+0x1000');
  assert.equal(annotated.lrSymbol, 'libsgmain.so+0x45678');
  assert.deepEqual(annotated.backtraceSymbols, ['libsgmain.so+0x45678', 'libc.so+0x100']);
  assert.ok(stripArm64PacCandidates(0x005a837512345678n).includes(0x7512345678n));
});

test('thread-pool observation controls enforce 15-byte TASK_COMM_LEN, gate on v2, and group captures by pool', async () => {
  // >15-byte threadName fails loud with exact 15-byte suggestion instead of silently matching 0 hits
  assert.throws(
    () => nativeObservationPayload({ threadName: 'DefaultDispatcher-worker' }),
    /15-byte pthread TASK_COMM_LEN.*"DefaultDispatch"/,
  );
  const p = nativeObservationPayload({ threadName: 'DefaultDispatch', excludeThreadName: 'RenderThread' });
  assert.equal(p.threadName, 'DefaultDispatch');
  assert.equal(p.excludeThreadName, 'RenderThread');

  // Backward compatibility: v1 controls still succeed on observationControlsVersion: 1
  const v1Ok = await ensureNativeObservationSupport(
    's1',
    { excludeMainThread: true },
    async () => ({ ok: true, status: { observationControlsVersion: 1 } }),
  );
  assert.equal(v1Ok.excludeMainThread, 'true');

  // v2 controls (threadName / excludeThreadName) fail loud on older v1 agents
  await assert.rejects(
    ensureNativeObservationSupport(
      's1',
      { threadName: 'pool-3-thread' },
      async () => ({ ok: true, status: { observationControlsVersion: 1 } }),
    ),
    /version 2.*threadName/,
  );

  // v2 controls succeed on updated v2 agent
  const v2Ok = await ensureNativeObservationSupport(
    's1',
    { threadName: 'pool-3-thread' },
    async () => ({ ok: true, status: { observationControlsVersion: 2 } }),
  );
  assert.equal(v2Ok.threadName, 'pool-3-thread');

  // threadName counts as valid scope for critical libc skipOriginal guard
  assert.equal(
    validateNativeHookDangerGuard({
      action: 'hook',
      mode: 'inline',
      symbol: 'clock_gettime',
      skipOriginal: true,
      threadName: 'sign-worker',
    }).ok,
    true,
  );

  // Thread-pool grouping normalizes worker suffixes and counts unique TIDs
  const mkHex = (obj: Record<string, unknown>) => Buffer.from(JSON.stringify(obj), 'utf8').toString('hex');
  const groups = summarizeCapturesByThreadPool([
    { tid: 101, func: 'NATIVE_HOOK', hex: mkHex({ hookId: 1, thread: 'pool-3-thread-1' }) },
    { tid: 102, func: 'NATIVE_HOOK', hex: mkHex({ hookId: 1, thread: 'pool-3-thread-12' }) },
    { tid: 101, func: 'JNI_ENV', hex: mkHex({ function: 'NewStringUTF', thread: 'pool-3-thread-1' }) },
    { tid: 205, func: 'NATIVE_HOOK', hex: mkHex({ hookId: 2, thread: 'binder:4321_3' }) },
  ]);
  assert.equal(groups[0].pool, 'pool-3-thread-*');
  assert.equal(groups[0].captures, 3);
  assert.equal(groups[0].uniqueTids, 2);
  assert.equal(groups[1].pool, 'binder:*');
});

test('inspectSessionControlHealth diagnoses operator hold and unknown execution before writes fail', () => {
  const sid = 'test-ctrl-health-sid';
  sessions.set(sid, {
    sessionId: sid,
    package: 'com.example.demo',
    process: 'com.example.demo',
    pid: 4242,
    uid: 10123,
    starttimeTicks: '998877',
    online: true,
    route: {
      kind: 'device-runtime',
      connectionId: 'c1',
      daemonInstanceId: 'd1',
      target: {
        deviceId: '11111111-2222-3333-4444-555555555555',
        bootId: 'b1',
        package: 'com.example.demo',
        process: 'com.example.demo',
        pid: 4242,
        uid: 10123,
        starttimeTicks: '998877',
        agentInstanceId: '0123456789abcdef0123456789abcdef',
      },
    },
  } as any);
  try {
    const held = inspectSessionControlHealth(sid, (res) => ({
      owner: res.startsWith('device:') ? 'operator' : 'ai',
      revision: 3,
      epoch: 2,
      hostEpoch: 1,
    }));
    assert.equal(held.state, 'control_held');
    assert.equal(held.writableByAi, false);
    assert.equal(held.blockingResource, 'device:11111111-2222-3333-4444-555555555555');
    assert.equal(held.recoveryStep?.tool, 'operations');

    const unknown = inspectSessionControlHealth(sid, (res) => ({
      owner: 'ai',
      revision: 4,
      epoch: 2,
      hostEpoch: 1,
      ...(res.startsWith('target:') ? { unknown: 'op-uncertain-9' } : {}),
    }));
    assert.equal(unknown.state, 'unknown_execution');
    assert.equal(unknown.writableByAi, false);
    assert.equal(unknown.blockingOperationId, 'op-uncertain-9');
  } finally {
    sessions.delete(sid);
  }
});

test('native C/C++ agent sources enforce shared QBDI API, 8-VM pool cap, XPACLRI, SP frame bound, and API-safe PR_GET_NAME', () => {
  const qbdiC = readFileSync(new URL('../../agent/src/trace/qbdi_trace.c', import.meta.url), 'utf8');
  const qbdiH = readFileSync(new URL('../../agent/src/trace/qbdi_trace.h', import.meta.url), 'utf8');
  assert.match(qbdiH, /#define\s+ADH_QTRACE_MAX_THREAD_VMS\s+8/);
  assert.match(qbdiC, /shared_tv_api\(/);
  assert.match(qbdiC, /reserve_tv_slot\(\)/);
  assert.match(qbdiC, /vm-pool-limit:/);

  const recCpp = readFileSync(new URL('../../agent/src/hook/native_hooks_record.cpp', import.meta.url), 'utf8');
  assert.match(recCpp, /hint #7/);
  assert.match(recCpp, /min_sp >= t_stack_lo/);
  assert.match(recCpp, /prctl\(PR_GET_NAME/);
  assert.doesNotMatch(recCpp, /pthread_getname_np/);
  // Stack copy & x29 unwind must use lock-free process_vm_readv (hook_mem_copy), not SIGSEGV-swapping adh_mem_read_direct
  assert.doesNotMatch(recCpp, /adh_mem_read_direct\(/);
  assert.match(recCpp, /hook_mem_copy\(orig_sp/);
  assert.match(recCpp, /hook_mem_copy\(fp/);

  const memReadC = readFileSync(new URL('../../agent/src/bootstrap/mem_read.c', import.meta.url), 'utf8');
  assert.match(memReadC, /prev->sa_sigaction\(sig,\s*info,\s*uc\)/);
  assert.match(memReadC, /process_vm_readv\(adh_raw_getpid\(\)/);

  const jniEnvC = readFileSync(new URL('../../agent/src/runtime/jni_env_hooks.c', import.meta.url), 'utf8');
  assert.match(jniEnvC, /prctl\(PR_GET_NAME/);
  assert.doesNotMatch(jniEnvC, /pthread_getname_np/);

  const jniHooksC = readFileSync(new URL('../../agent/src/runtime/jni_hooks.c', import.meta.url), 'utf8');
  assert.match(jniHooksC, /prctl\(PR_GET_NAME/);
  assert.match(jniHooksC, /\\"thread\\":/);

  const javaLsplantCpp = readFileSync(new URL('../../agent/src/hook/java_lsplant.cpp', import.meta.url), 'utf8');
  assert.match(javaLsplantCpp, /prctl\(PR_GET_NAME/);
  assert.match(javaLsplantCpp, /\\"thread\\":/);

  const routesTs = readFileSync(new URL('../src/http/routes_runtime.ts', import.meta.url), 'utf8');
  assert.match(routesTs, /validateNativeHookDangerGuard/);
  assert.match(routesTs, /allowVmpHazard: allowVmpHazard === true/);

  const syscallWatchTs = readFileSync(new URL('../src/syscall_watch.ts', import.meta.url), 'utf8');
  assert.match(syscallWatchTs, /NATIVE_HOOK_SLOT_CEILING/);
});
