import {callDeviceCapability} from './device_bridge.ts';
import {DeviceError} from './device_protocol.ts';
import {assertRequestedTarget} from './agent_scope.ts';
// Read-only procfs diagnostics independent of agent transport. A frozen agent
// cannot answer commands; it must not be diagnosed by sending it another RPC.
import { posix } from 'node:path';
import { parseProcStat, normalizeStarttimeTicks } from './proc_identity.ts';
export { parseProcStat } from './proc_identity.ts';

export type RuntimeTarget = { sessionId: string; pid: number; uid: number; package: string; process?: string; starttimeTicks?: string };
type ProcSnapshot = { exists: boolean | null; status?: string; stat?: string; cmdline?: string; wchan?: string };
type ThreadSnapshot = { tid: number; status?: string; stat?: string; wchan?: string };
type FreezeFile = { path: string; kind: 'events' | 'request' | 'v1'; text?: string };
type RuntimeState = 'process-exited' | 'identity-mismatch' | 'frozen' | 'traced' | 'running' | 'unknown';

function int(n: unknown, fallback: number, low: number, high: number, name: string) {
  const value = n === undefined ? fallback : n;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < low || value > high) throw new Error(`${name} must be an integer ${low}..${high}`);
  return value;
}
export function normalizeRuntimeDiagnostics(target: RuntimeTarget, a: Record<string, any> = {}) {
  int(target.pid, 0, 1, 0x7fffffff, 'target pid');
  int(target.uid, -1, 0, 0x7fffffff, 'target uid');
  const processName = target.process || target.package;
  if (typeof processName !== 'string' || !processName || processName.length > 256 || /[\0\r\n]/.test(processName)) throw new Error('target process/package must be an exact process name');
  if (target.starttimeTicks !== undefined && normalizeStarttimeTicks(target.starttimeTicks) === undefined) throw new Error('target starttimeTicks must be decimal procfs ticks');
  if (a.serial !== undefined && (typeof a.serial !== 'string' || !a.serial || /[\0\r\n]/.test(a.serial))) throw new Error('serial must be a nonempty ADB serial');
  return { processName, afterTid: int(a.afterTid, 0, 0, 0x7fffffff, 'afterTid'),
    limit: int(a.limit, 64, 1, 256, 'limit'), timeoutMs: int(a.timeoutMs, 10000, 1000, 20000, 'timeoutMs') };
}
export function parseProcStatus(text?: string) {
  const field = (key: string) => new RegExp(`^${key}:\\s*([^\\r\\n]*)`, 'm').exec(text ?? '')?.[1];
  const numeric = (key: string) => { const v = field(key)?.split(/\s+/)[0]; return v !== undefined && /^\d+$/.test(v) ? Number(v) : null; };
  return { name: field('Name') ?? null, state: field('State')?.split(/\s+/)[0] ?? null,
    pid: numeric('Pid'), tgid: numeric('Tgid'), uid: numeric('Uid'), tracerPid: numeric('TracerPid'), threads: numeric('Threads') };
}
function identity(target: RuntimeTarget, snapshot: ProcSnapshot) {
  const status = parseProcStatus(snapshot.status), stat = parseProcStat(snapshot.stat);
  const processName = snapshot.cmdline?.split('\0')[0];
  const expected = target.process || target.package;
  const mismatches: string[] = [];
  if (status.pid !== null && status.pid !== target.pid) mismatches.push('status PID differs');
  if (status.tgid !== null && status.tgid !== target.pid) mismatches.push('status Tgid differs');
  if (status.uid !== null && status.uid !== target.uid) mismatches.push('UID differs');
  if (stat && stat.pid !== target.pid) mismatches.push('stat PID differs');
  if (stat && target.starttimeTicks !== undefined && stat.starttime !== target.starttimeTicks) mismatches.push('starttime differs from session generation');
  if (processName !== undefined && processName !== expected && !['Z', 'X', 'x'].includes(status.state ?? '')) mismatches.push('cmdline differs');
  return { status, stat, processName, mismatches, verified: !mismatches.length && snapshot.exists === true && status.pid === target.pid &&
    status.tgid === target.pid && status.uid === target.uid && stat?.pid === target.pid && processName === expected };
}
function frozenWchan(text?: string) { return /^(?:do_freezer_trap|__refrigerator|refrigerator)$/.test(text?.trim() ?? ''); }

// A cgroup path is never used as a shell fragment. Only known freezer mounts,
// absolute paths, and descendants without '..' or control characters qualify.
export function runtimeFreezeFiles(cgroup: string, mountinfo: string): FreezeFile[] {
  const decode = (s: string) => s.replace(/\\([0-7]{3})/g, (_, n) => String.fromCharCode(parseInt(n, 8)));
  const safe = (s: string) => s.startsWith('/') && !/[\x00-\x1f\x7f]/.test(s) && !s.split('/').includes('..');
  const groups = cgroup.split(/\r?\n/).map(line => /^(\d+):([^:]*):(\/.*)$/.exec(line)).filter(Boolean);
  const result: FreezeFile[] = [];
  for (const line of mountinfo.split(/\r?\n/)) {
    const [left, right] = line.split(' - '); if (!right) continue;
    const fields = left.split(' '), fs = right.split(' ');
    const v2 = fs[0] === 'cgroup2';
    if (!v2 && !(fs[0] === 'cgroup' && fs[2]?.split(',').includes('freezer'))) continue;
    const root = decode(fields[3] ?? ''), mount = decode(fields[4] ?? '');
    if (!safe(root) || !safe(mount) || !(mount === '/dev/freezer' || mount.startsWith('/dev/freezer/') || mount === '/sys/fs/cgroup' || mount.startsWith('/sys/fs/cgroup/'))) continue;
    for (const group of groups) {
      if (v2 ? group[2] !== '' : !group[2].split(',').includes('freezer')) continue;
      const path = decode(group[3]);
      if (!safe(path) || !(root === '/' || path === root || path.startsWith(root + '/'))) continue;
      const directory = posix.join(mount, root === '/' ? path : path.slice(root.length));
      if (v2) result.push({ path: posix.join(directory, 'cgroup.events'), kind: 'events' }, { path: posix.join(directory, 'cgroup.freeze'), kind: 'request' });
      else result.push({ path: posix.join(directory, 'freezer.state'), kind: 'v1' });
    }
  }
  return [...new Map(result.map(file => [file.path, file])).values()].slice(0, 16);
}

export function classifyRuntime(target: RuntimeTarget, before: ProcSnapshot, after: ProcSnapshot,
  threads: ThreadSnapshot[] = [], files: FreezeFile[] = []) {
  const first = identity(target, before), last = identity(target, after);
  const reasons = [...first.mismatches, ...last.mismatches];
  const reused = first.stat && last.stat && first.stat.starttime !== last.stat.starttime;
  if (reused) reasons.push('PID starttime changed during observation');
  const threadFacts = threads.map(thread => {
    const status = parseProcStatus(thread.status), stat = parseProcStat(thread.stat);
    return { tid: thread.tid, ...status, starttime: stat?.starttime ?? null, wchan: thread.wchan?.trim() ?? null,
      frozen: frozenWchan(thread.wchan), eligibleForRootWatch: status.pid === thread.tid && status.tgid === target.pid &&
        status.uid === target.uid && stat?.pid === thread.tid && !['Z', 'X', 'x'].includes(status.state ?? '') };
  });
  const freezeEvidence: string[] = [];
  if (frozenWchan(after.wchan)) freezeEvidence.push(`process wchan=${after.wchan.trim()}`);
  for (const thread of threadFacts) if (thread.eligibleForRootWatch && thread.frozen) freezeEvidence.push(`TID ${thread.tid} wchan=${thread.wchan}`);
  let requested = false, requestObserved = false, thawed = false;
  for (const file of files) {
    if ((file.kind === 'events' && /^frozen\s+1\s*$/m.test(file.text ?? '')) || (file.kind === 'v1' && file.text?.trim() === 'FROZEN')) freezeEvidence.push(`${file.path}: frozen`);
    if ((file.kind === 'request' && file.text?.trim() === '1') || (file.kind === 'v1' && ['FREEZING', 'FROZEN'].includes(file.text?.trim() ?? ''))) requested = true;
    if ((file.kind === 'request' && /^[01]$/.test(file.text?.trim() ?? '')) || (file.kind === 'v1' && ['FROZEN', 'FREEZING', 'THAWED'].includes(file.text?.trim() ?? ''))) requestObserved = true;
    if ((file.kind === 'events' && /^frozen\s+0\s*$/m.test(file.text ?? '')) || (file.kind === 'v1' && file.text?.trim() === 'THAWED')) thawed = true;
  }
  const tracerPids = [...new Set([last.status.tracerPid, ...threadFacts.filter(thread => thread.eligibleForRootWatch).map(thread => thread.tracerPid)].filter((pid): pid is number => pid !== null && pid > 0))];
  const dead = after.exists === false || ['Z', 'X', 'x'].includes(last.status.state ?? '');
  let state: RuntimeState;
  if (reasons.length) state = 'identity-mismatch';
  else if (dead || before.exists === false) state = 'process-exited';
  else if (!first.verified || !last.verified) state = 'unknown';
  else if (freezeEvidence.length) state = 'frozen';
  else if (tracerPids.length) state = 'traced';
  else if (requested || ['T', 't'].includes(last.status.state ?? '')) state = 'unknown';
  else state = 'running';
  const suggestions: Record<RuntimeState, string[]> = {
    'process-exited': ['Refresh process_list and select the current exact process; this observation did not restart it.'],
    'identity-mismatch': ['Refresh the session and PID/UID identity before reading memory or arming root_watch.'],
    frozen: ['One or more observed tasks are frozen; the agent command thread may be among them. If interaction is intended, bring the app to the foreground explicitly, then diagnose again.'],
    traced: ['Inspect the reported TracerPid before attaching another tracer; no ptrace operation was performed.'],
    running: ['Use an existing eligible TID for root_watch and trigger the intended call on that same thread. A live process does not prove agent responsiveness.'],
    unknown: ['Read the missing facts/errors first; a pending freezer request, stopped task, or unreadable procfs is not proof of a hung agent.'],
  };
  const identityVerified = first.verified && last.verified && !reused && reasons.length === 0;
  return { state, identityVerified, identity: { expected: { pid: target.pid, uid: target.uid, process: target.process || target.package, starttimeTicks: target.starttimeTicks ?? null },
    observed: { pid: last.status.pid, uid: last.status.uid, process: last.processName ?? null, starttime: last.stat?.starttime ?? null }, reasons },
    facts: { schedulerState: last.status.state, wchan: after.wchan?.trim() ?? null, tracerPids,
      frozen: freezeEvidence.length > 0 ? true : thawed ? false : null, freezeRequested: requestObserved ? requested : null, freezeEvidence,
      reportedThreads: last.status.threads, agentResponsive: null },
    threads: identityVerified ? threadFacts : [], freezer: identityVerified ? files.map(file => ({ ...file, readable: file.text !== undefined })) : [], suggestions: suggestions[state],
    scope: 'Read-only, non-atomic procfs snapshot of existing threads. No agent RPC, ptrace, signals, app lifecycle change, or security-policy change. New threads are not inherited.',
    sessionGenerationVerified: identityVerified && target.starttimeTicks !== undefined,
    identityScope: target.starttimeTicks === undefined ? 'PID/UID/cmdline are stable during this snapshot. Without session starttimeTicks, a prior same-identity PID reuse cannot be excluded.' : 'PID/UID/cmdline and process generation match the supplied session starttimeTicks.' };
}

export async function diagnoseRuntime(target:RuntimeTarget,a:Record<string,any>={}){
 assertRequestedTarget(a.serial);
    const spec=normalizeRuntimeDiagnostics(target,a);
    if(!target.starttimeTicks)throw new DeviceError('TARGET_REQUIRED','typed diagnostics requires an observed process generation');
    const raw=await callDeviceCapability('runtime.diagnostics',{target:{package:target.package,process:spec.processName,pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks},afterTid:spec.afterTid,limit:spec.limit},a.serial);
    if(!raw?.before||!raw.after||!Array.isArray(raw.threads)||raw.threads.length>spec.limit||!Array.isArray(raw.freezer)||raw.freezer.length>16||!Array.isArray(raw.errors)||!raw.page)throw new DeviceError('INVALID_REPLY','invalid bounded kernel snapshot');
    return {session:target.sessionId,via:'device',observedAt:new Date(raw.observedAtMs).toISOString(),...classifyRuntime(target,raw.before,raw.after,raw.threads,raw.freezer),earlyPlan:(target as any).earlyPlan??null,errors:raw.errors,page:raw.page};
}

function targetDescriptor(target: RuntimeTarget) {
  const processName = target.process || target.package;
  if (!target.starttimeTicks) throw new DeviceError('TARGET_REQUIRED', 'Mode-0 kernel observation requires an observed process generation');
  return { package: target.package, process: processName, pid: target.pid, uid: target.uid, starttimeTicks: target.starttimeTicks };
}

export async function thawRuntime(target: RuntimeTarget, a: Record<string, any> = {}) {
  assertRequestedTarget(a.serial);
  const t = targetDescriptor(target);
  const state = await callDeviceCapability('device.state', {}, a.serial);
  const raw = await callDeviceCapability('runtime.thaw', { target: t }, a.serial, { expectedRevision: state.stateRevision, budgetMs: 15000 });
  return { session: target.sessionId, via: 'device', ...(raw?.result ?? raw) };
}

export async function readOopMaps(target: RuntimeTarget, a: Record<string, any> = {}) {
  assertRequestedTarget(a.serial);
  const t = targetDescriptor(target);
  const filter = typeof a.filter === 'string' ? a.filter : '';
  const offset = int(a.offset, 0, 0, 65536, 'offset');
  const limit = int(a.limit, 128, 1, 512, 'limit');
  const raw = await callDeviceCapability('runtime.oopMaps', { target: t, filter, offset, limit }, a.serial);
  return { session: target.sessionId, via: 'device-oop', ...raw };
}

export async function readOopMemory(target: RuntimeTarget, a: Record<string, any> = {}) {
  assertRequestedTarget(a.serial);
  const t = targetDescriptor(target);
  const rawAddrText = typeof a.addr === 'string' ? a.addr.trim() : '';
  if (!/^0x[0-9a-f]{1,16}$/i.test(rawAddrText)) throw new Error('addr must be a hex address');
  let cleanAddr = `0x${rawAddrText.slice(2)}`;
  const rawVal = BigInt(cleanAddr);
  const topByte = rawVal >> 56n;
  if (rawVal !== 0n && topByte !== 0n && topByte !== 0xffn) {
    const low = rawVal & 0x00ffffffffffffffn;
    if (low !== 0n && (low >> 48n) === 0n) cleanAddr = `0x${low.toString(16)}`;
  }
  const size = int(a.size, 64, 1, 65536, 'size');
  const raw = await callDeviceCapability('runtime.oopMemoryRead', { target: t, addr: cleanAddr, size }, a.serial);
  const buf = typeof raw?.base64 === 'string' ? Buffer.from(raw.base64, 'base64') : Buffer.alloc(0);
  return { session: target.sessionId, via: 'device-oop', ...raw, hex: buf.toString('hex') };
}
