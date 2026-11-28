import {DeviceError} from './device_protocol.ts';
import {deviceRequestScope} from './agent_scope.ts';
import {deviceProcessControl,deviceProcesses,deviceSerial,deviceState} from './device_bridge.ts';
// App control uses the authenticated Device capability and its observed generation only.
const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const BLOCKED = new Set(['com.adh.manager','com.adh.daemon','android','com.android.systemui']);
export type ControlAction = 'open'|'stop'|'restart';
export interface LaunchResult {ok:boolean;package:string;mode:string;via?:'device';error?:string}
export interface ProcessIdentity {pid:number;uid:number;starttimeTicks:string}
export interface ControlChannel {
 state():Promise<{stateRevision?:number}|null>;
 processes(pkg:string):Promise<{rows:ProcessIdentity[];complete:boolean;total:number}|null>;
 control(pkg:string,action:ControlAction,expected:ProcessIdentity[],revision:number):Promise<any>;
}
export interface ControlDeps {channel?:ControlChannel|null}
function bridgeChannel():ControlChannel {return {
 state:()=>deviceState(deviceSerial()),processes:pkg=>deviceProcesses(deviceSerial(),pkg),
 control:(pkg,action,expected,revision)=>deviceProcessControl(deviceSerial(),pkg,action,expected,revision),
};}
function codeOf(e: unknown): string {
  const code = (e as { code?: unknown })?.code;
  return typeof code === 'string' ? code : '';
}

function messageOf(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  return (message || 'device channel failed').split('\n')[0].slice(0, 200);
}

/** Only well-formed identities are sent: the device rejects the whole set otherwise. */
export function processIdentities(rows: ProcessIdentity[]): ProcessIdentity[] {
  return rows
    .map(r => ({ pid: Number(r?.pid), uid: Number(r?.uid), starttimeTicks: String(r?.starttimeTicks ?? '') }))
    .filter(r => Number.isSafeInteger(r.pid) && r.pid > 0 && Number.isSafeInteger(r.uid) && r.uid >= 0 && /^[0-9]{1,24}$/.test(r.starttimeTicks))
    .sort((a, b) => a.pid - b.pid || a.starttimeTicks.localeCompare(b.starttimeTicks));
}

/**
 * Reply shape is the operation record. `state` is the device's own outcome, `result.verdict` the
 * backend's, and `uncertain` says the effect was dispatched without a confirmed result — that last
 * one must never be reported as a plain failure, because the package may well have been restarted.
 */
export function controlVerdict(reply: any): { ok: boolean; code: string; uncertain: boolean } {
  const state = typeof reply?.state === 'string' ? reply.state : '';
  const uncertain = reply?.uncertain === true || state === 'unknown';
  const verdict = String(reply?.result?.verdict ?? '');
  const ok = state === 'succeeded' && !uncertain && (verdict ? verdict === 'ok' : reply?.result?.ok === true);
  const code = String(
    reply?.code || reply?.error?.code || (uncertain ? 'UNKNOWN_EXECUTION' : verdict || (reply?.result?.ok === true ? 'ok' : 'failed')),
  );
  return { ok, code, uncertain };
}

export function mayLaunchPackage(pkg: string): boolean {
  const name = pkg.trim();
  return !!name && PKG_RE.test(name) && !BLOCKED.has(name);
}


function resolveChannel(deps:ControlDeps):ControlChannel|null {return 'channel' in deps?deps.channel??null:bridgeChannel();}
async function runControl(pkg:string,action:ControlAction,deps:ControlDeps):Promise<LaunchResult>{
 if(!mayLaunchPackage(pkg))return {ok:false,package:pkg,mode:'denied',error:'不允许控制该包名'};
 const mode='device:'+action,channel=resolveChannel(deps);
 if(!channel)return {ok:false,package:pkg,mode,via:'device',error:'DEVICE_CAPABILITY_REQUIRED: 设备能力连接不可用；未尝试 ADB/su 回退'};
 try {
  const snapshot=await channel.processes(pkg);
  if(!snapshot)throw new DeviceError('DEVICE_CAPABILITY_REQUIRED','设备进程能力连接不可用');
  if(!snapshot.complete||processIdentities(snapshot.rows).length!==snapshot.rows.length)throw new DeviceError('IDENTITY_UNVERIFIED','进程快照不完整或含未验证身份');
  const state=await channel.state(),revision=state?.stateRevision;
  if(!Number.isSafeInteger(revision)||revision!<0)throw new DeviceError('DEVICE_CAPABILITY_REQUIRED','设备状态版本不可用');
  const reply=await channel.control(pkg,action,processIdentities(snapshot.rows),revision!);
  if(!reply)throw new DeviceError('DEVICE_CAPABILITY_REQUIRED','设备未返回控制结果');
  const verdict=controlVerdict(reply);
  return {ok:verdict.ok,package:pkg,mode,via:'device',...(!verdict.ok?{error:verdict.uncertain?`${verdict.code}: 已下发但设备未确认结果，不重试也不回退 adb`:`${verdict.code||'DEVICE_ERROR'}: 设备拒绝控制；未重试或回退`}:{})};
 }catch(error){return {ok:false,package:pkg,mode,via:'device',error:`${codeOf(error)||'DEVICE_ERROR'}: ${messageOf(error)}；未重试或回退`};}
}
export async function stopPackage(pkg: string, deps: ControlDeps = {}): Promise<LaunchResult> {
  return runControl(pkg.trim(), 'stop', deps);
}

/** Start the launcher activity. Does not stop a process that is already running. */
export async function startPackage(pkg: string, deps: ControlDeps = {}): Promise<LaunchResult> {
  return runControl(pkg.trim(), 'open', deps);
}

/** Force-stop then start the launcher activity; one device-side `restart` when the channel serves it. */
export async function coldStartPackage(pkg: string, deps: ControlDeps = {}): Promise<LaunchResult> {
  return runControl(pkg.trim(), 'restart', deps);
}

/** Main process pid when it can be attributed, else the lowest pid of the package. */
export function pickPackagePid(rows: Array<ProcessIdentity & { process?: string; package?: string }>, pkg: string): number {
  if (!rows.length) return 0;
  const main = rows.find(r => String(r.process ?? '') === pkg);
  const sorted = [...rows].sort((a, b) => a.pid - b.pid);
  return main ? main.pid : sorted[0].pid;
}

export async function runningPid(pkg:string,deps:ControlDeps={}):Promise<number>{
 const channel=resolveChannel(deps);
 if(!channel)throw new DeviceError('DEVICE_CAPABILITY_REQUIRED','进程能力连接不可用；未用 pidof 猜测进程');
 const answer=await channel.processes(pkg);
 if(!answer)throw new DeviceError('DEVICE_CAPABILITY_REQUIRED','进程能力连接不可用；未用 pidof 猜测进程');
 if(!answer.complete||processIdentities(answer.rows).length!==answer.rows.length)throw new DeviceError('IDENTITY_UNVERIFIED','进程快照不完整');
 return pickPackagePid(answer.rows as any[],pkg);
}
function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Poll until `listOnline` reports at least one session for the package that connected
 * at/after `sinceMs`, then wait `settleMs` so secondary processes can join.
 */
export async function waitForFreshSessions<T extends { connectedAt?: number }>(
  listOnline: () => T[],
  opts: { sinceMs: number; package?:string; timeoutMs?: number; settleMs?: number; pollMs?: number; refresh?:()=>Promise<unknown> },
): Promise<{ ok: boolean; sessions: T[]; waitedMs: number; error?: string }> {
  const timeoutMs = opts.timeoutMs ?? 45_000;
  const settleMs = opts.settleMs ?? 2_500;
  const pollMs = opts.pollMs ?? 700;
  const started = Date.now();
  const pkg=opts.package??deviceRequestScope()?.package;
  let observationError='';
  const refresh=async()=>{
    try{if(opts.refresh)await opts.refresh();else if(pkg)await (await import("./runtime_discovery.ts")).refreshRuntimeTarget(pkg);observationError='';}
    catch(error){observationError=(error as Error).message;}
  };
  let sessions: T[] = [];
  while (Date.now() - started < timeoutMs) {
    await refresh();
    sessions = listOnline().filter((s) => (s.connectedAt ?? 0) >= opts.sinceMs);
    if (sessions.length) break;
    await sleep(pollMs);
  }
  if (!sessions.length) {
    return {
      ok: false, sessions: [], waitedMs: Date.now() - started,
      error: '等待 Agent 能力上线超时 — 确认 APP 已开启注入、模块已更新，Device 连接正常'+(observationError?'；'+observationError:''),
    };
  }
  await sleep(settleMs);
  await refresh();
  sessions = listOnline().filter((s) => (s.connectedAt ?? 0) >= opts.sinceMs);
  if (!sessions.length||observationError)return {ok:false,sessions:[],waitedMs:Date.now()-started,error:observationError||'新进程在稳定等待期间已退出；未返回旧会话冒充成功'};
  return { ok: true, sessions, waitedMs: Date.now() - started };
}
