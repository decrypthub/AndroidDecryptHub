import {sessionForPackage} from "../runtime_commands.ts";
import {dumpAllDex, dumpAppSo, dumpOneAppSo, inventoryUnpack, pullPackageSo, unpackOneDex, moduleLoads} from "../dump_service.ts";
import {dumpRegion} from "../artifact_service.ts";
import {listUnpackBundles, listUnpackRuns, runUnpackBundle} from "../unpack_service.ts";
import {pickSid, sendCmd, recordRuntimeTrace} from "../runtime_commands.ts";
import {writeMem, restoreMem, listWriteUndo} from "../memory_service.ts";
import { watchSyscalls } from '../syscall_watch.ts';
import { nativeBacktrace } from '../backtrace.ts';
import { traceDigest } from '../trace_digest.ts';
import { syscallDigest } from '../syscall_digest.ts';
import { javaTraceStart, javaTraceDigest, javaTraceStop } from '../java_trace.ts';
import { nativeHookAll, nativeUnhookAll } from '../native_hook_all.ts';
import { normalizeThrottleMs, nativeObservationPayload, ensureNativeObservationSupport, parseMemWindows, validateNativeHookUnhookArgs, validateNativeHookDangerGuard } from '../native_hook_args.ts';
import { normalizeJavaHookAction, normalizeNativeHookAction, validateJavaHookUnhookArgs, enrichHookStatusReply, activeHookIdsFromStatus, unhookAllActiveNativeHooks } from '../hook_observation.ts';
import { validateJavaCallArgs } from '../java_call_args.ts';
import { agentPing, hookEngineSelftest, protocolSelfTest } from '../agent_probe.ts';
import { listDeviceDir, readDeviceFile } from '../fs_browse.ts';
import { listDevicePath, listSandboxDir, pathInSandbox, readDevicePath, readSandboxFile, normalizeAbs } from '../sandbox_fs.ts';
import { jniFieldDigest } from '../jni_field_digest.ts';
import { syscallTraceStart, syscallTraceDigest, syscallTraceStop } from '../syscall_trace.ts';
import { liveDisasm , assertCallableAddress } from '../memory.ts';
import { checkLiveVmpHazard } from '../vmp_patch_guard.ts';
import { mapsView } from '../maps_view.ts';
import { listRecipes, runRecipe } from '../recipes.ts';
import {readBody, MAX_BODY_BYTES} from "../http_body.ts";
import {sessions} from "../session_store.ts";
import {settings} from "../host_settings.ts";
import type { Route, RouteContext } from './types.ts';

// A non-numeric throttleMs is a caller error, not a device failure: answer 400 before the
// sendCmd try/catch blocks below (which turn anything they catch into 502/504).
function parseThrottleMs(value: unknown): { ms: number } | { error: string } {
  try { return { ms: normalizeThrottleMs(value) }; } catch (e) { return { error: (e as Error).message }; }
}

function parseMemSpec(value: unknown): { spec: string } | { error: string } {
  try { return { spec: parseMemWindows(value).spec }; } catch (e) { return { error: (e as Error).message }; }
}

// New Device runtimes share one typed package-files domain online/offline. The old
// process-socket fast path is explicit compatibility only; a rejected read never
// chooses a different credential/path interpretation.
function onlineSessionForPackage(pkg: string): string {
  return sessionForPackage(pkg)??'';
}
function appSandboxPath(pkg: string, raw: string): boolean {
  try { return pathInSandbox(pkg, normalizeAbs(raw)); } catch { return false; }
}

export function runtimeRoutes({ req, url, send }: RouteContext): Route[] {
  return [
    // WS-D protocol self-test: GET /api/debug/frame_echo?session=ID&kb=N
    // Shares protocolSelfTest with the MCP tool protocol_selftest, so the two surfaces cannot drift.
    { path: '/api/debug/frame_echo', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      const kb = Math.max(1, Math.min(4096, Number(url.searchParams.get('kb') ?? 64)));
      try {
        const r = await protocolSelfTest(sid, kb);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    // Liveness probe for one session (agent_ping): the agent op existed since v0.2 but no host
    // code ever sent it, so a hung agent could only be diagnosed by waiting out a real timeout.
    { path: '/api/agent/ping', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { return send(200, await agentPing(sid)); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { path: '/api/process/maps', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try {
        const r = await sendCmd(sid, 'maps');
        if (r.ok) { const s = sessions.get(sid); if (s) s.mapsCount = r.count; }
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    // Panel view of the address space: every region normalized once, plus the aggregates a client
    // would otherwise recompute (and get subtly wrong) from thousands of raw lines. The browser
    // filters/sorts/pages locally, so one load is the whole interaction budget. The model-facing
    // equivalent stays maps_query (filtered + paged for context); both read the same maps.
    { method: 'GET', path: '/api/memory/maps', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try {
        const r = await sendCmd(sid, 'maps');
        if (!r?.ok) return send(502, r ?? { error: 'maps failed' });
        const view = mapsView(Array.isArray(r.regions) ? r.regions : []);
        return send(200, {
          ...view,
          count: typeof r.count === 'number' ? r.count : view.total,
          truncated: r.truncated === true,
        });
      } catch (e) {
        const msg = (e as Error).message;
        // "agent not connected" is not a timeout: the session is gone or the target restarted.
        // Reported as 502 so the panel can say that instead of "网关超时".
        return send(msg.includes('agent not connected') ? 502 : 504, { error: msg });
      }
    } },
    { path: '/api/java/probe', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { const r = await sendCmd(sid, 'javahook_probe', {}, 20_000); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/java/call', handler: async () => {
      const body = await readBody(req);
      const { session, className, method, params, field, args } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !className || !method) return send(400, { error: 'need session, className, method' });
      const pre = validateJavaCallArgs({ params, args });
      if ('error' in pre) return send(400, { ok: false, code: pre.code, error: pre.error, ...(pre.hint ? { hint: pre.hint } : {}), ...(pre.argIndex !== undefined ? { argIndex: pre.argIndex } : {}) });
      try {
        const r = await sendCmd(sid, 'java_call', {
          className, method, params: params ?? '', field: field ?? '', args: JSON.stringify(args ?? []),
        }, 20_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/got_enum', handler: async () => {
      const body = await readBody(req);
      const { session, module, filter, offset, limit } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !module) return send(400, { error: 'need session, module' });
      try {
        const args: Record<string, unknown> = { module, filter: filter ?? '' };
        if (offset != null) args.offset = Math.max(0, Math.floor(Number(offset) || 0));
        if (limit != null) args.limit = Math.max(1, Math.min(512, Math.floor(Number(limit) || 512)));
        const r = await sendCmd(sid, 'got_enum', args, 20_000);
        return send(r.ok ? 200 : 502, r);
      }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/hook', handler: async () => {
      const body = await readBody(req);
      const { session, action, hookId, all, mode, module, symbol, addr, skipOriginal, returnValue, argIndex, argValue, confirm, allowVmpHazard, hard, sites, scope, slotsWritable, backtrace, throttleMs, mem, maxEvents, sampleEvery, tid, excludeMainThread, threadName, excludeThreadName, returnAddress } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      const wireAction = normalizeNativeHookAction(action);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      if (action === 'hook') {
        const danger = validateNativeHookDangerGuard({ action, mode, symbol, skipOriginal, confirm, tid, excludeMainThread, threadName, excludeThreadName, returnAddress });
        if (!danger.ok) return send(400, danger);
      }
      if (mode === 'inline' && addr && confirm !== true) return send(400, { error: 'native_hook inline addr requires confirm:true' });
      // v4.99: same coverage and normalization as the MCP tool - every raw-address hook mode
      // (inline/sites/vtable) is checked, the agent receives the address that was checked, and
      // action:unhook/status (hookId only) is not blocked by a stale addr.
      let hookAddr = typeof addr === 'string' ? addr : '';
      if (action === 'hook' && addr && (mode === 'inline' || mode === 'sites' || mode === 'vtable')) {
        const guard = await assertCallableAddress(sid, addr);
        if (!guard.ok) return send(400, { error: guard.error });
        hookAddr = guard.addr;
        if (mode === 'inline') {
          const vmp = await checkLiveVmpHazard(sid, { addr: hookAddr, kind: 'inline_hook', allowVmpHazard: allowVmpHazard === true });
          if (!vmp.ok) return send(400, { ok: false, code: vmp.code, error: vmp.error, ...(vmp.hint ? { hint: vmp.hint } : {}), hazardKind: vmp.hazardKind });
        }
      }
      const throttle = parseThrottleMs(throttleMs);
      if ('error' in throttle) return send(400, { error: throttle.error });
      let memSpec = '';
      let observation: Record<string, string | number> = {};
      if (action === 'hook') {
        const parsed = parseMemSpec(mem);
        if ('error' in parsed) return send(400, { error: parsed.error });
        memSpec = parsed.spec;
        try { observation = await ensureNativeObservationSupport(sid, { maxEvents, sampleEvery, tid, excludeMainThread, threadName, excludeThreadName, returnAddress }, sendCmd); }
        catch (e) { return send(400, { error: (e as Error).message }); }
      }
      if (wireAction === 'unhook' && all === true) {
        try {
          const out = await unhookAllActiveNativeHooks((op, args, timeoutMs) => sendCmd(sid, op, args, timeoutMs), hard === true);
          return send(out.ok ? 200 : 502, out);
        } catch (e) { return send(502, { ok: false, code: (e as any)?.code || 'NATIVE_UNHOOK_ALL_FAILED', error: (e as Error).message }); }
      }
      if (wireAction === 'unhook') {
        const check = validateNativeHookUnhookArgs({ hookId });
        if ('error' in check) {
          let activeHookIds: number[] | undefined;
          try {
            const st = await sendCmd(sid, 'native_hook', { action: 'status' }, 5_000);
            const ids = activeHookIdsFromStatus(st);
            if (ids.length) activeHookIds = ids;
          } catch { /* best-effort active id listing never masks the argument error */ }
          return send(400, { ok: false, code: check.code, error: check.error, ...(activeHookIds ? { activeHookIds } : {}) });
        }
      }
      try {
        const r = await sendCmd(sid, 'native_hook', {
          action: wireAction, hookId: Number(hookId ?? 0), mode: mode ?? '', module: module ?? '', symbol: symbol ?? '', addr: hookAddr,
          skipOriginal: skipOriginal ? 'true' : 'false', returnValue: returnValue ?? '',
          backtrace: backtrace ? 'true' : 'false',
          throttleMs: throttle.ms,
          mem: memSpec,
          ...observation,
          argIndex: Number(argIndex ?? -1), argValue: argValue ?? '', hard: hard ? 'true' : 'false',
          sites: Number(sites ?? 0),
          scope: typeof scope === 'string' ? scope : '',
          slotsWritable: slotsWritable ? 'true' : 'false',
        }, 20_000);
        const out = wireAction === 'status' ? enrichHookStatusReply('native', r) : r;
        return send(r?.ok ? 200 : 502, out);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/call', handler: async () => {
      const body = await readBody(req);
      const { session, module, symbol, addr, args, confirm } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || (!addr && (!module || !symbol))) return send(400, { error: 'need session and addr or module+symbol' });
      if (confirm !== true) return send(400, { error: 'native_call requires confirm:true (arbitrary target call can crash the process)' });
      // Same guard as the MCP tool (v4.97): the two entry points must not diverge on something that
      // decides whether an arbitrary address is called.
      const guard = await assertCallableAddress(sid, addr);
      if (!guard.ok) return send(400, { error: guard.error });
      try {
        const r = await sendCmd(sid, 'native_call', {
          module: module ?? '', symbol: symbol ?? '', addr: guard.addr,
          args: Array.isArray(args) ? args.map((v: any) => String(v)).join(',') : String(args ?? ''),
        }, 20_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/stealth', handler: async () => {
      const body = await readBody(req);
      const { session, action, confirm } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      const act = String(action ?? '');
      if (!sid) return send(400, { error: 'need session' });
      if (act !== 'status' && act !== 'on' && act !== 'off') return send(400, { error: 'action must be on|off|status' });
      if (act !== 'status' && confirm !== true) {
        return send(400, { error: 'stealth on/off changes the target process footprint and requires confirm:true' });
      }
      try {
        const r = await sendCmd(sid, 'stealth', { action: act }, 15_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/syscall/trace', handler: async () => {
      const body = await readBody(req);
      const { session, action, module, syscalls, limit, hookIds, expected, sinceMs, decode, decodeLimit, maxGroups, throttleMs } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      try {
        if (action === 'start') {
          const throttle = parseThrottleMs(throttleMs);
          if ('error' in throttle) return send(400, { error: throttle.error });
          return send(200, await syscallTraceStart(sid, { module, syscalls, limit, throttleMs: throttle.ms }));
        }
        if (action === 'digest') return send(200, await syscallTraceDigest(sid, { hookIds, expected, sinceMs, decode, decodeLimit, maxGroups }));
        if (action === 'stop') return send(200, await syscallTraceStop(sid, { hookIds }));
        return send(400, { error: 'action must be start | digest | stop' });
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/hook_all', handler: async () => {
      const body = await readBody(req);
      const { session, action, module, prefix, contains, exact, exclude, limit, backtrace, skipOriginal, returnValue, argIndex, argValue, hookIds, confirm, allowVmpHazard, throttleMs, maxEvents, sampleEvery, tid, excludeMainThread, threadName, excludeThreadName, returnAddress } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      try {
        if (action === 'unhook') return send(200, await nativeUnhookAll(sid, hookIds));
        if (action !== 'hook') return send(400, { error: 'action must be hook | unhook' });
        if (confirm !== true) return send(400, { error: 'native_hook_all requires confirm:true (it installs inline hooks in the target)' });
        const throttle = parseThrottleMs(throttleMs);
        if ('error' in throttle) return send(400, { error: throttle.error });
        try { nativeObservationPayload({ maxEvents, sampleEvery, tid, excludeMainThread, threadName, excludeThreadName, returnAddress }); }
        catch (e) { return send(400, { error: (e as Error).message }); }
        return send(200, await nativeHookAll(sid, { module, prefix, contains, exact, exclude, limit, backtrace, throttleMs: throttle.ms, skipOriginal, returnValue, argIndex, argValue, maxEvents, sampleEvery, tid, excludeMainThread, threadName, excludeThreadName, returnAddress, allowVmpHazard: allowVmpHazard === true }));
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/java/trace', handler: async () => {
      const body = await readBody(req);
      const { session, action, className, method, params, limit, stack, hookIds, maxTimeline, maxMethods, maxCallers } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'need session' });
      try {
        if (action === 'start') return send(200, await javaTraceStart(sid, { className: String(className ?? ''), method, params, limit, stack: stack === true }));
        if (action === 'digest') return send(200, await javaTraceDigest(sid, { hookIds, maxTimeline, maxMethods, maxCallers }));
        if (action === 'stop') return send(200, await javaTraceStop(sid, { hookIds }));
        return send(400, { error: 'action must be start | digest | stop' });
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/jni/field_digest', handler: async () => {
      const body = await readBody(req);
      const { session, sinceMs, limit, maxGroups } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'no session' });
      try { return send(200, await jniFieldDigest(sid, { sinceMs, limit, maxGroups })); }
      catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/syscall/digest', handler: async () => {
      const body = await readBody(req);
      const { session, hookIds, expected, sinceMs, limit, maxGroups, decode, decodeLimit } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'need session' });
      try {
        return send(200, await syscallDigest(sid, { hookIds, expected, sinceMs, limit, maxGroups, decode, decodeLimit }));
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/trace/digest', handler: async () => {
      const body = await readBody(req);
      const { session, symLib, symbol, addr, args, allowVmpHazard } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || (!symbol && !addr)) return send(400, { error: 'need session and symbol or addr' });
      let traceAddr = typeof addr === 'string' ? addr : '';
      if (traceAddr) {
        const guard = await assertCallableAddress(sid, traceAddr);
        if (!guard.ok) return send(400, { error: guard.error });
        traceAddr = guard.addr;
        const vmp = await checkLiveVmpHazard(sid, { addr: traceAddr, kind: 'qbdi_trace', allowVmpHazard: allowVmpHazard === true });
        if (!vmp.ok) return send(400, { ok: false, code: vmp.code, error: vmp.error, ...(vmp.hint ? { hint: vmp.hint } : {}), hazardKind: vmp.hazardKind });
      }
      try {
        return send(200, await traceDigest(sid, { symLib, symbol, addr: traceAddr, args }));
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/backtrace', handler: async () => {
      const body = await readBody(req);
      const { session, hookId, fp, lr, maxFrames } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'need session' });
      try {
        return send(200, await nativeBacktrace({ session: sid, hookId, fp, lr, maxFrames }));
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/native/syscall_watch', handler: async () => {
      const body = await readBody(req);
      const { session, module, limit, syscalls, throttleMs } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !module) return send(400, { error: 'need session, module' });
      try {
        const throttle = parseThrottleMs(throttleMs);
        if ('error' in throttle) return send(400, { error: throttle.error });
        const r = await watchSyscalls(sid, { module, limit, syscalls, throttleMs: throttle.ms });
        return send(200, r);
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/jni/onload', handler: async () => {
      const body = await readBody(req);
      const { session, action, module, confirm, skipOriginal, returnValue } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      if (action === 'call' && confirm !== true) return send(400, { error: 'jni_onload call requires confirm:true' });
      try {
        const r = await sendCmd(sid, 'jni_onload', { action, module: module ?? '', skipOriginal: skipOriginal ? 'true' : 'false', returnValue: String(returnValue ?? 0) }, 30_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/jni/hook', handler: async () => {
      const body = await readBody(req);
      const { session, action } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      try {
        const r = await sendCmd(sid, 'jni_hook', { action }, 20_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/jni/env_hook', handler: async () => {
      const body = await readBody(req);
      const { session, action, function: fn, setValue, tid, returnAddressRange, callerModule } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      if (action !== 'status' && !fn) return send(400, { error: 'need function' });
      try {
        const r = await sendCmd(sid, 'jni_env_hook', {
          action,
          function: fn ?? '',
          setValue: setValue ?? '',
          ...(tid !== undefined ? { tid: Number(tid) } : {}),
          ...(returnAddressRange ? { returnAddressRange: String(returnAddressRange) } : {}),
          ...(callerModule ? { callerModule: String(callerModule) } : {}),
        }, 20_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/java/enum', handler: async () => {
      const body = await readBody(req);
      const { session, className } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !className) return send(400, { error: 'need session, className' });
      try { const r = await sendCmd(sid, 'java_enum', { className }, 20_000); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/java/hook', handler: async () => {
      const body = await readBody(req);
      const b: any = JSON.parse(body || '{}');
      const { session, action } = b;
      const sid = pickSid(session);
      const wireAction = normalizeJavaHookAction(action);
      if (!sid || !action) return send(400, { error: 'need session, action' });
      if (wireAction === 'unhook') {
        const check = validateJavaHookUnhookArgs(b);
        if ('error' in check) return send(400, { ok: false, code: check.code, error: check.error });
      }
      try {
        const r = await sendCmd(sid, 'java_hook', {
          action: wireAction,
          limit: Number(b.limit ?? 0),
          hookId: Number(b.hookId ?? 0),
          className: b.className ?? '',
          method: b.method ?? '',
          params: b.params ?? '',
          skipOriginal: b.skipOriginal ? 'true' : 'false',
          returnValue: b.returnValue ?? '',
          argIndex: Number(b.argIndex ?? -1),
          argValue: b.argValue ?? '',
          stack: b.stack ? 'true' : 'false',
          filter: b.filter ?? '',
          maxEvents: Number(b.maxEvents ?? 0) || 0,
          throttleMs: Number(b.throttleMs ?? 0) || 0,
        }, 30_000);
        const out = wireAction === 'status' ? enrichHookStatusReply('java', r) : r;
        return send(r?.ok ? 200 : 502, out);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/object/inspect', handler: async () => {
      const body = await readBody(req);
      const { session, className, field } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !className || !field) return send(400, { error: 'need session, className, field' });
      try { const r = await sendCmd(sid, 'object_inspect', { className, field }); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/object/set', handler: async () => {
      const body = await readBody(req);
      const { session, className, field, targetField, value } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !className || !field || !targetField) return send(400, { error: 'need session, className, field, targetField' });
      if (value === undefined || value === null) return send(400, { error: 'need value' });
      try {
        const r = await sendCmd(sid, 'object_set', { className, field, targetField, value: String(value) }, 20_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/object/invoke', handler: async () => {
      const body = await readBody(req);
      const { session, className, field, method } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !className || !field || !method) return send(400, { error: 'need session, className, field, method' });
      try { const r = await sendCmd(sid, 'object_invoke', { className, field, method }); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { path: '/api/compat/probe', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { const r = await sendCmd(sid, 'compat_probe'); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { path: '/api/trace/qbdi', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      // No fixture defaults anywhere (agent v4.50 refuses them, and the sandbox names must not leak
      // into the host either): say what is missing instead of silently tracing a fixture.
      const symLib = url.searchParams.get('symLib') ?? '';
      const symbol = url.searchParams.get('symbol') ?? '';
      if (!symLib || !symbol) return send(400, { error: 'qbdi_trace needs symLib and symbol' });
      const args = url.searchParams.get('args') ?? '';
      try {
        if(sessions.get(sid)?.route?.kind==='device-runtime')return send(200,await recordRuntimeTrace(sid,{symLib,symbol,args:args?args.split(',').map(s=>s.trim()):[]}));
        const r = await sendCmd(sid, 'qbdi_trace', { symLib, symbol, args }, 30_000); return send(r.ok ? 200 : 502, r);
      }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    // The one-shot probe routes lived here until 2026-10-01: /api/trace/run, /api/detect/watch,
    // /api/crypto/probe, /api/flow/watch, /api/net/hook_test and /api/crypto/hook_test all drove
    // agent ops that hardcoded a sandbox trigger contract. The capability now comes from the
    // persistent capture set (MCP capture_start / capture_stop, agent op capture_start), a
    // caller-supplied trigger (MCP java_call) and the daemon-side join in flow.ts.
    { path: '/api/file/probe', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { const r = await sendCmd(sid, 'file_probe', {}, 20_000); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    // package= reads the app sandbox through root, with or without a live process.
    // session= (no package) still goes through the agent: MCP fs_list and the device checks.
    { path: '/api/fs/list', handler: async () => {
      const path = url.searchParams.get('path') || '';
      if (!path) return send(400, { error: 'need path' });
      const pkg = String(url.searchParams.get('package') || '').trim();
      if (pkg) {
        try { return send(200, await (listSandboxDir(pkg, path))); }
        catch (e) { return send(502, { ok: false, error: (e as Error).message }); }
      }
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { return send(200, await listDeviceDir(sid, path)); }
      catch (e) { return send(502, { ok: false, error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/fs/read', handler: async () => {
      const body = await readBody(req);
      const parsed = JSON.parse(body || '{}') as { session?: string; path?: string; package?: string };
      const path = parsed.path;
      const pkg = String(parsed.package || '').trim();
      if (!path) return send(400, { error: 'need path' });
      if (pkg) {
        try {
          const r = await (readSandboxFile(pkg, String(path)));
          const text = Buffer.from(r.b64, 'base64').toString('utf8');
          return send(200, { ...r, text });
        } catch (e) { return send(502, { ok: false, error: (e as Error).message }); }
      }
      const sid = pickSid(parsed.session);
      if (!sid) return send(400, { error: 'need session, path' });
      // Shared with the MCP tool fs_read; `text` is kept for the pre-existing consumers (the web
      // file viewer used to, and verify_v25_fsbrowser still reads /proc/self/cmdline through it).
      try {
        const r = await readDeviceFile(sid, String(path), { includeBase64: true });
        const text = Buffer.from(r.b64 ?? '', 'base64').toString('utf8');
        return send(200, { ...r, text });
      } catch (e) { return send(502, { ok: false, error: (e as Error).message }); }
    } },
    // Shares hookEngineSelftest with the MCP tool engine_selftest. The agent fields stay top level
    // (replaced/fired/protRestored/perms) and the status code follows the VERDICT, so a build that
    // leaves the page writable no longer answers 200 just because the command ran.
    { path: '/api/hook/selftest', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { const r = await hookEngineSelftest(sid); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { path: '/api/art/dexfiles', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { const r = await sendCmd(sid, 'art_dexfiles', {}, 30_000); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/art/dump', handler: async () => {
      const body = await readBody(req);
      const { session, begin, size } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !begin || !size) return send(400, { error: 'need session, begin(hex), size' });
      try {
        const { meta, dedup } = await dumpRegion(sid, String(begin).replace(/^0x/, ''), Number(size), 'art_dexfile');
        return send(200, { ...meta, dedup });
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { path: '/api/memory/scan_magic', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try {
        const r = await sendCmd(sid, 'scan_magic', {}, 90_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/memory/read', handler: async () => {
      const body = await readBody(req);
      const { session, addr, size } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !addr || !size) return send(400, { error: 'need session, addr(hex), size' });
      try {
        const r = await sendCmd(sid, 'read', { addr: String(addr), size: Number(size) });
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    // Same implementations as the memory_write / memory_restore / capabilities MCP tools: the two
    // surfaces must not be able to disagree about what a write does or what the agent supports.
    { method: 'POST', path: '/api/memory/write', handler: async () => {
      const body = await readBody(req);
      const { session, addr, hex, force } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'no session' });
      try {
        const r: any = await writeMem(sid, addr, hex, force === true);
        return send(r.ok === true ? 200 : 400, r);
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/memory/restore', handler: async () => {
      const body = await readBody(req);
      const { session, addr } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'no session' });
      if (!addr) return send(200, { undo: listWriteUndo(sid) });
      try {
        const r: any = await restoreMem(sid, addr);
        return send(r.ok === true ? 200 : 400, r);
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { path: '/api/capabilities', handler: () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      const s = sessions.get(sid);
      return send(200, { ok: true, session: sid, package: s?.package, agentVer: s?.agentVer, caps: s?.caps ?? null, host: { bodyMaxBytes: MAX_BODY_BYTES } });
    } },
    // Same implementation as the recipe MCP tool: one call, many steps, per-step ok/ms/error.
    { path: '/api/recipes', handler: () => send(200, { ok: true, recipes: listRecipes() }) },
    { method: 'POST', path: '/api/recipes/run', handler: async () => {
      const body = await readBody(req);
      const { session, name, options } = JSON.parse(body || '{}');
      if (!name) return send(400, { error: 'need name (GET /api/recipes lists them)' });
      try {
        return send(200, await runRecipe(String(name), String(session ?? ''), (options && typeof options === 'object') ? options : {}));
      } catch (e) { return send(400, { error: (e as Error).message }); }
    } },
    // Same implementation as the module_watch MCP tool (and the same MODULE_LOAD records the
    // capture ring carries as category "system").
    { method: 'POST', path: '/api/module/watch', handler: async () => {
      const body = await readBody(req);
      const { session, action, limit } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid) return send(400, { error: 'no session' });
      const act = String(action ?? '');
      if (!['start', 'stop', 'status', 'list'].includes(act)) {
        return send(400, { error: 'action must be start|stop|status|list' });
      }
      if (act === 'list') {
        const modules = moduleLoads(sid, Number(limit) || 50);
        return send(200, { ok: true, count: modules.length, modules });
      }
      try {
        const r = await sendCmd(sid, 'module_watch', { action: act });
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/memory/disasm', handler: async () => {
      const body = await readBody(req);
      const { session, addr, size, module, offset } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || (!addr && (!module || offset === undefined || offset === null))) {
        return send(400, { error: 'need session and addr, or session+module+offset' });
      }
      try {
        const r = await liveDisasm(sid, { addr, size, module, offset });
        return send(200, r);
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
    { path: '/api/unpack/inventory', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      if (!sid) return send(400, { error: 'no session' });
      try { return send(200, await inventoryUnpack(sid)); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/unpack/dump-one', handler: async () => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const sid = pickSid(body.session);
      const begin = String(body.begin ?? '');
      const size = Number(body.size ?? 0);
      if (!sid || !begin || !size) return send(400, { error: 'need session, begin, size' });
      try { return send(200, await unpackOneDex(sid, begin, size)); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/unpack/dump-so-one', handler: async () => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const sid = pickSid(body.session);
      const base = String(body.base ?? '');
      const name = String(body.name ?? '');
      if (!sid || !base || !name) return send(400, { error: 'need session, base, name' });
      try { return send(200, await dumpOneAppSo(sid, base, name)); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/unpack/pull-so', handler: async () => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const pkg = String(body.package ?? '').trim();
      const path = String(body.path ?? '').trim();
      const name = String(body.name ?? '').trim();
      if (!pkg || !path) return send(400, { error: 'need package + path' });
      try { return send(200, await pullPackageSo(pkg, path, name || undefined)); }
      catch (e) { return send(502, { saved: false, error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/unpack/dump-all', handler: async () => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const sid = pickSid(body.session);
      if (!sid) return send(400, { error: 'no session' });
      try { return send(200, await dumpAllDex(sid, { startIndex: body.startIndex, maxDexes: body.maxDexes })); }
      catch (e: any) { return send(e.status ?? 504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/unpack/run', handler: async () => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const pkg = typeof body.package === 'string' ? body.package.trim() : '';
      const sid = body.session ? pickSid(body.session) : undefined;
      if (!pkg && !sid) return send(400, { error: '需要 package 或在线 session — 目标应用需要在跑' });
      try {
        return send(200, await runUnpackBundle({
          package: pkg || undefined,
          session: sid,
          launch: body.launch !== false,
          forceRestart: body.forceRestart === true,
          launchTimeoutMs: Number.isFinite(Number(body.launchTimeoutMs)) ? Number(body.launchTimeoutMs) : undefined,
          settleMs: Number.isFinite(Number(body.settleMs)) ? Number(body.settleMs) : undefined,
        }));
      }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { path: '/api/unpack/history', handler: () => {
      const pkg = url.searchParams.get('package') || '';
      const runs = listUnpackRuns(pkg || undefined);
      return send(200, {
        packages: pkg || undefined,
          provenance: 'device-scoped; legacy manifests without deviceId remain unbound',
        runs,
        // legacy flat list kept for older clients
        records: listUnpackBundles(pkg || undefined),
      });
    } },
    { method: 'POST', path: '/api/unpack/dump-so', handler: async () => {
      const body = JSON.parse((await readBody(req)) || '{}');
      const sid = pickSid(body.session);
      if (!sid) return send(400, { error: 'no session' });
      try { return send(200, await dumpAppSo(sid)); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/agent/load_so', handler: async () => {
      const { session, path: soPath, symbol } = JSON.parse((await readBody(req)) || '{}');
      const sid = pickSid(session);
      if (!sid || !soPath) return send(400, { error: 'need session + path' });
      try { const r = await sendCmd(sid, 'load_so', { path: soPath, symbol: symbol ?? '' }, 30_000); return send(r.ok ? 200 : 502, r); }
      catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { path: '/api/unpack/trigger', handler: async () => {
      const sid = pickSid(url.searchParams.get('session'));
      const className = url.searchParams.get('class');
      const method = url.searchParams.get('method') ?? '';
      const level = Number(url.searchParams.get('level') ?? 1);
      if (!sid || !className) return send(400, { error: 'need session + class' });
      try {
        const r = await sendCmd(sid, 'trigger', { className, method, level }, 20_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/memory/search', handler: async () => {
      const body = await readBody(req);
      const { session, hex, text, limit } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      const pat = hex ?? (text ? Buffer.from(String(text), 'utf8').toString('hex') : '');
      if (!sid || !pat) return send(400, { error: 'need session and hex|text' });
      try {
        const r = await sendCmd(sid, 'search', { pat, limit: Number(limit) || 256 }, 90_000);
        return send(r.ok ? 200 : 502, r);
      } catch (e) { return send(504, { error: (e as Error).message }); }
    } },
    { method: 'POST', path: '/api/memory/dump', handler: async () => {
      const body = await readBody(req);
      const { session, addr, size, tag } = JSON.parse(body || '{}');
      const sid = pickSid(session);
      if (!sid || !addr || !size) return send(400, { error: 'need session, addr(hex), size' });
      try {
        const r = await dumpRegion(sid, String(addr).replace(/^0x/, ''), Number(size), String(tag ?? ''));
        // recorded=false means content dedup: the bytes are already in the store, so no new record
        // was written. The caller must not promise "written to the record list" in that case.
        return send(200, { ...r.meta, dedup: r.dedup, recorded: r.recorded !== false });
      } catch (e) { return send(502, { error: (e as Error).message }); }
    } },
  ];
}
