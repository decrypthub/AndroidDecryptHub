import { createHash, randomUUID } from 'node:crypto';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';

import { atomicWriteJson } from './storage.ts';
import { executionContext, OperationError, type ExecutionContext } from './execution_context.ts';
import { freshControl, TaskStore, type Control, type Ledger, type Operation, type Role, type Task } from './task_store.ts';
import type { OperationSpec } from './operation_registry.ts';
import {applicationResource,declaredResourceScope,validResourceScope,resourcesConflict as scopedConflict,type ResourceScope} from './operation_scope.ts';

// Includes the HTTP envelope. Result bytes live in private files, never in the ledger.
export const MAX_OPERATION_RESULT_BYTES=64*1024*1024;

export interface Principal { role: Role; id: string; source: string }
export interface OperationMeta {
  expectedRevision?: number; controlEpoch?: number; hostEpoch?: number;
  idempotencyKey?: string; taskId?: string; timeoutMs?: number;
  expectedTaskRevision?: number;
}
const terminal = new Set(['succeeded','failed','cancelled','unknown']);
const LONG_OPERATION_TIMEOUT_TOOLS = new Set([
  'dump_all_dex', 'unpack_package', 'dex_recover', 'so_dump', 'module_dump',
]);
const MEDIUM_OPERATION_TIMEOUT_TOOLS = new Set([
  'trace_session', 'batch_ops', 'memory_search', 'memory_scan_magic', 'memory_dump',
  'dex_index', 'dex_index_search', 'dex_search', 'dex_method_code', 'dex_xref',
  'qbdi_trace', 'analyze_app',
]);
export function defaultOperationTimeoutMs(toolName: string): number {
  if (LONG_OPERATION_TIMEOUT_TOOLS.has(toolName)) return 300_000;
  if (MEDIUM_OPERATION_TIMEOUT_TOOLS.has(toolName)) return 180_000;
  return 120_000;
}
function canonical(value: any): string {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  return JSON.stringify(value) ?? 'null';
}
const fail = (code: string, message: string): never => { throw new OperationError(code, message); };
function touchTask(task: Task) { task.revision=(task.revision ?? 0)+1;task.updatedAt=Date.now(); }
function isValidResource(resource: string) {
  return resource === 'host' || /^target:[\w:.-]{1,400}$/.test(resource) || !!declaredResourceScope(resource);
}
function isLegacyControlKey(resource: string, data: Ledger) {
  return resource.startsWith('local:') && resource.length <= 420 && Object.prototype.hasOwnProperty.call(data.controls, resource);
}
function validResource(resource: string) {
  if (!isValidResource(resource)) fail('INVALID_RESOURCE', 'invalid control resource');
}
function blockingControls(data: Ledger, resource: string) {
  const holders: { resource: string; owner: Role; paused: boolean }[] = [];
  const uncertainResources: { resource: string; operationId: string }[] = [];
  for (const [key, c] of Object.entries(data.controls)) {
    const conflicts = resource === 'host' || key === 'host' || resourcesConflict(data, resource, key);
    if (!conflicts) continue;
    if (c.owner === 'operator' || c.paused) holders.push({ resource: key, owner: c.owner, paused: c.paused });
    if (c.uncertain) uncertainResources.push({ resource: key, operationId: c.uncertain });
  }
  return { holders, uncertainResources };
}
function resourcesConflict(data:Ledger,a:string,b:string){return scopedConflict(data.controls,a,b);}
function crossHeld(data:Ledger,resource:string){return resource!=='host'&&Object.entries(data.controls).some(([key,c])=>key!==resource&&key!=='host'&&(c.owner==='operator'||c.paused)&&resourcesConflict(data,resource,key));}
export function operationFailure(error: unknown) {
  const extra: Record<string, unknown> = {};
  if (Number.isSafeInteger((error as any)?.currentRevision)) extra.currentRevision = (error as any).currentRevision;
  if (typeof (error as any)?.currentRuntimeToken === 'string' && (error as any).currentRuntimeToken) {
    extra.currentRuntimeToken = (error as any).currentRuntimeToken;
  }
  if (Array.isArray((error as any)?.nextSteps) && (error as any).nextSteps.length) {
    extra.nextSteps = (error as any).nextSteps;
  }
  if (Number.isSafeInteger((error as any)?.currentStateRevision)) extra.currentStateRevision = (error as any).currentStateRevision;
  if (typeof (error as any)?.bootId === 'string' && (error as any).bootId) extra.bootId = (error as any).bootId;
  if (typeof (error as any)?.daemonInstanceId === 'string' && (error as any).daemonInstanceId) extra.daemonInstanceId = (error as any).daemonInstanceId;
  return { ok: false, code: (error as any)?.code || 'OPERATION_FAILED', error: (error as Error)?.message || String(error), ...extra };
}

/** Shared Host execution coordinator. Constructors are explicit; importing it performs no I/O. */
export class Operations {
  readonly host = randomUUID();
  readonly store: TaskStore;
  private queue: { id: string; fn: () => Promise<any> }[] = [];
  private running = new Set<string>();
  private waiters = new Map<string, (value: any) => void>();
  private completions = new Map<string, Promise<any>>();
  private poll?: ReturnType<typeof setInterval>;
  private closed = false;
  private targetResource: (session: string) => string;
  private targetScope?: (session:string)=>ResourceScope|undefined;

  constructor(root: string, targetResource: (session: string) => string = session => `target:${session}`,targetScope?:(session:string)=>ResourceScope|undefined) {
    this.targetResource=targetResource;
    this.targetScope=targetScope;
    this.store = new TaskStore(root);
    this.store.update(data => {
      const dead = (id: string) => {
        const owner = data.hosts[id];
        if (!owner || !owner.active) return true;
        if (owner.hostname !== hostname()) return false; // never guess another host is dead
        try { process.kill(owner.pid, 0); return false; } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ESRCH') return false;
          owner.active=false; return true;
        }
      };
      for (const op of Object.values(data.operations)) {
        if (terminal.has(op.state) || !dead(op.host)) continue;
        op.state = op.state === 'queued' ? 'cancelled' : 'unknown';
        op.error = { code: 'HOST_RESTARTED', message: 'Host stopped; execution is not replayed' };
        op.updatedAt = Date.now();
        for(const effect of op.effects || [])if(effect.state==='dispatched'){effect.state='unknown';effect.uncertainAt=Date.now();}
        let control = data.controls[op.resource];
        if (control?.active === op.id) delete control.active;
        if (op.mode === 'write' && op.state === 'unknown') {control ??= data.controls[op.resource]=freshControl();control.uncertain ||= op.id;control.revision++;}
        if (data.tasks[op.taskId]) {data.tasks[op.taskId].state = op.state === 'unknown' ? 'unknown' : 'paused';touchTask(data.tasks[op.taskId]);}
      }
      data.hosts[this.host] = { pid: process.pid, hostname: hostname(), active: true };
    });
  }
  snapshot(resource = 'host') {
    const data = this.store.read();
    if (!isValidResource(resource) && !isLegacyControlKey(resource, data)) fail('INVALID_RESOURCE', 'invalid control resource');
    const control = data.controls[resource] ?? freshControl();
    const { holders, uncertainResources } = blockingControls(data, resource);
    return {
      resource, ...control, hostEpoch: data.controls.host.epoch,
      holders,
      uncertainResources,
      uncertainOperations: Object.values(data.operations).filter(op=>op.resource===resource&&op.mode==='write'&&op.state==='unknown'&&!op.resolvedAt).map(op=>op.id),
    };
  }
  resource(spec: OperationSpec) {
    const resource=spec.deviceId?spec.package?applicationResource(spec.deviceId,spec.package):'device:'+spec.deviceId:spec.global || !spec.session?'host':this.targetResource(spec.session);
    validResource(resource);
    if(spec.session&&resource.startsWith('target:')){const scope=this.targetScope?.(spec.session);if(scope)this.bindResource(resource,scope);}
    return resource;
  }
  /** Only trusted route construction binds a target; never an RPC scope hint. */
  bindResource(resource:string,scope:ResourceScope){
    validResource(resource);if(!resource.startsWith('target:')||!validResourceScope(scope)||!scope.package)fail('INVALID_RESOURCE_SCOPE','verified device/APP target scope required');
    const value={deviceId:scope.deviceId.toLowerCase(),package:scope.package},old=this.store.read().controls[resource]?.scope;
    if(old){if(canonical(old)!==canonical(value))fail('RESOURCE_SCOPE_CHANGED','a resource cannot be rebound to another device/APP');return;}
    this.store.update(data=>{const control=data.controls[resource]??=freshControl();if(control.scope&&canonical(control.scope)!==canonical(value))fail('RESOURCE_SCOPE_CHANGED','concurrent resource attribution differs');control.scope=value;});
  }
  invalidateResource(resource:string){
    validResource(resource);this.store.update(data=>{const c=data.controls[resource]??=freshControl();c.epoch++;c.revision++;
      this.fenceRelated(data,resource);
      for(const op of Object.values(data.operations))if(resourcesConflict(data,op.resource,resource)&&op.state==='queued'){op.state='failed';op.settled=true;op.updatedAt=Date.now();op.error={code:'TARGET_CHANGED',message:'verified device generation changed; old work is not rebound'};data.tasks[op.taskId].state='paused';touchTask(data.tasks[op.taskId]);}
    });this.pump();
  }
  private fenceRelated(data:Ledger,resource:string){
    if(resource==='host')return; // Existing hostEpoch already fences every child.
    for(const [key,c]of Object.entries(data.controls))if(key!==resource&&key!=='host'&&resourcesConflict(data,resource,key)){c.epoch++;c.revision++;}
  }
  createTask(title: string, principal: Principal, implicit = false): Task {
    return this.store.update(data => {
      const task: Task = { id: randomUUID(), title: String(title || 'analysis').slice(0,256), owner: principal.role,
        state: 'active', createdAt: Date.now(), updatedAt: Date.now(), implicit, revision:0,createdBy:principal.id,source:principal.source };
      data.tasks[task.id] = task; return task;
    });
  }
  private assertVersion(data: Ledger, resource: string, principal: Principal, meta: OperationMeta) {
    const control = data.controls[resource] ?? freshControl(), host = data.controls.host;
    if (![meta.expectedRevision, meta.controlEpoch, meta.hostEpoch].every(n => Number.isSafeInteger(n) && n! >= 0)) {
      fail('CONTROL_REQUIRED', 'read an operations snapshot and send expectedRevision, controlEpoch and hostEpoch');
    }
    if (meta.expectedRevision !== control.revision || meta.controlEpoch !== control.epoch || meta.hostEpoch !== host.epoch) {
      fail('STALE_CONTROL', 'state/control version changed; reload and re-plan, do not retry the old request');
    }
    if (principal.role !== 'operator' && (control.owner === 'operator' || host.owner === 'operator' || control.paused || host.paused)) {
      const held = [
        ...(control.owner === 'operator' || control.paused ? [resource] : []),
        ...(resource !== 'host' && (host.owner === 'operator' || host.paused) ? ['host'] : []),
      ];
      fail('CONTROL_HELD', `operator holds control; AI writes remain paused until explicit release [held: ${held.join(', ')}]`);
    }
    if(resource==='host' && principal.role!=='operator') {
      const { holders } = blockingControls(data, 'host');
      if (holders.length) {
        fail('CONTROL_HELD', `a target is operator-held; Host-wide AI mutations are blocked [held: ${holders.map(h => h.resource).join(', ')}; action: operator release]`);
      }
    }
    if(principal.role!=='operator'&&crossHeld(data,resource)) {
      const { holders } = blockingControls(data, resource);
      fail('CONTROL_HELD', `operator holds this device or APP; unrelated targets remain available [held: ${holders.map(h => h.resource).join(', ')}]`);
    }
  }
  /** Narrow preflight for renewing an ALREADY owned Runtime lease. Does not
   * grant a write context, claim control, alter a task, or append a business op.
   * The caller must durably reserve its fixed renew-only metadata before I/O. */
  validateLeaseMaintenance(resource:string,expected:{hostEpoch:number;controlEpoch:number;role:Role}) {
    if(this.closed)fail('HOST_CLOSED','operation coordinator is closed');
    validResource(resource);
    const data=this.store.read(),control=data.controls[resource]??freshControl(),host=data.controls.host;
    if(!['ai','operator'].includes(expected.role)||!Number.isSafeInteger(expected.hostEpoch)||!Number.isSafeInteger(expected.controlEpoch))fail('INVALID_CONTROL','lease maintenance requires the original authenticated owner and epoch');
    if(host.epoch!==expected.hostEpoch||control.epoch!==expected.controlEpoch||control.owner!==expected.role)fail('STALE_CONTROL','lease owner or Host epoch changed; old authority cannot be renewed');
    if(host.paused||control.paused||expected.role==='ai'&&(host.owner==='operator'||crossHeld(data,resource)))fail('CONTROL_HELD','lease maintenance is paused by current control');
    const related=Object.values(data.operations).filter(op=>op.mode==='write'&&resourcesConflict(data,resource,op.resource));
    if(control.uncertain||related.some(op=>op.state==='unknown'&&!op.resolvedAt||op.uncertainEffect&&!op.resolvedAt))fail('UNKNOWN_EXECUTION','unknown effects block automatic lease maintenance');
    if(related.some(op=>!terminal.has(op.state)&&(op.inFlight>0||op.cancelRequested||Date.now()>=op.deadline||op.owner!==expected.role)))fail('LEASE_MAINTENANCE_BUSY','conflicting effect is still in flight; retry maintenance shortly while the original lease is valid');
    return {resource,revision:control.revision,controlEpoch:control.epoch,hostEpoch:host.epoch,role:control.owner};
  }
  private take(data: Ledger, resource: string) {
    const control = data.controls[resource] ??= freshControl();
    control.owner = 'operator'; control.epoch++; control.revision++; control.paused = true;
    this.fenceRelated(data,resource);
    for (const op of Object.values(data.operations)) {
      if (op.owner !== 'ai' || op.state !== 'queued' || !resourcesConflict(data,resource,op.resource)) continue;
      op.state = 'failed'; op.error = { code: 'STALE_CONTROL', message: 'operator changed control before dispatch' };
      op.updatedAt = Date.now();op.finishedAt=Date.now();op.settled=true;
      if (data.tasks[op.taskId]) {data.tasks[op.taskId].state = 'paused';touchTask(data.tasks[op.taskId]);}
    }
    return control;
  }
  control(action: string, resource: string, principal: Principal, meta: OperationMeta, acknowledge = false) {
    if (principal.role !== 'operator') { validResource(resource); fail('OPERATOR_REQUIRED', 'operator credential required for control changes'); }
    const out = this.store.update(data => {
      const legacyCleanup = (action === 'release' || action === 'resolve') && isLegacyControlKey(resource, data);
      if (!isValidResource(resource) && !legacyCleanup) fail('INVALID_RESOURCE', 'invalid control resource');
      this.assertVersion(data, resource, principal, meta);
      let control = data.controls[resource] ??= freshControl();
      if (action === 'takeover' || action === 'pause') control = this.take(data, resource);
      else if (action === 'release') { control.owner = 'ai'; control.paused = false; control.epoch++; control.revision++;this.fenceRelated(data,resource); }
      else if (action === 'resolve') {
        if (!acknowledge) fail('ACKNOWLEDGEMENT_REQUIRED', 'inspect actual state and acknowledge unknown side effects explicitly');
        if (control.active) fail('OPERATION_RUNNING', 'a Host handler is still running; its later effects cannot be released');
        const unknowns = Object.values(data.operations).filter(op=>op.resource===resource&&op.mode==='write'&&op.state==='unknown'&&!op.resolvedAt);
        if (unknowns.some(op=>!op.settled&&data.hosts[op.host]?.active)) fail('OPERATION_RUNNING','a timed-out handler is still awaiting target completion');
        delete control.uncertain; control.epoch++; control.revision++;
        for(const uncertain of unknowns){uncertain.resolvedAt=Date.now();if(data.tasks[uncertain.taskId]?.state==='unknown'){data.tasks[uncertain.taskId].state='paused';touchTask(data.tasks[uncertain.taskId]);}}
      } else fail('INVALID_ACTION', 'control action must be takeover|pause|release|resolve');
      return { resource, ...control, hostEpoch: data.controls.host.epoch };
    });
    this.pump(); return out;
  }
  submit(spec: OperationSpec, args: any, principal: Principal, meta: OperationMeta, fn: () => Promise<any>) {
    if (this.closed) fail('HOST_CLOSED', 'operation coordinator is closed');
    const resource = this.resource(spec);
    const businessArgs={...args};delete businessArgs._operation;
    const fingerprint = createHash('sha256').update(canonical({ name: spec.name, resource, args:businessArgs })).digest('hex');
    const key = String(meta.idempotencyKey || randomUUID());
    if (key.length > 128) fail('INVALID_KEY', 'idempotency key too long');
    const operation = this.store.update(data => {
      const existing = Object.values(data.operations).find(op => op.owner === principal.role && op.key === key);
      if (existing) {
        if (existing.fingerprint !== fingerprint) fail('IDEMPOTENCY_CONFLICT', 'same key identifies different arguments/target');
        return existing;
      }
      if (Object.keys(data.operations).length >= 10000) fail('LEDGER_FULL', 'explicit archival required; nothing was executed');
      let expected = { expectedRevision:meta.expectedRevision, controlEpoch:meta.controlEpoch, hostEpoch:meta.hostEpoch };
      if (spec.mode === 'write') {
        this.assertVersion(data, resource, principal, expected);
        const control = data.controls[resource] ??= freshControl();
        if (principal.role === 'operator' && control.owner !== 'operator') {
          this.take(data, resource);
          expected = { ...expected, expectedRevision: control.revision, controlEpoch: control.epoch, hostEpoch: data.controls.host.epoch };
        }
      }
      if(meta.taskId && !Object.hasOwn(data.tasks,meta.taskId))fail('TASK_NOT_FOUND','task does not exist');
      let task = meta.taskId ? data.tasks[meta.taskId] : undefined;
      if (meta.taskId && !task) fail('TASK_NOT_FOUND', 'task does not exist');
      if (task && (task.owner !== principal.role && principal.role !== 'operator' || task.state !== 'active')) fail('TASK_PAUSED', 'task is not active or is owned by the operator');
      if (!task) {
        task = { id: randomUUID(), title: spec.name, owner: principal.role, state: 'active', createdAt: Date.now(), updatedAt: Date.now(), implicit: true,revision:0,createdBy:principal.id,source:principal.source };
        data.tasks[task.id] = task;
      }
      const timeout = meta.timeoutMs ?? defaultOperationTimeoutMs(spec.name);
      if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 600000) fail('INVALID_DEADLINE', 'timeoutMs must be 1..600000');
      const op: Operation = { id: randomUUID(), taskId: task.id, name: spec.name, resource, mode: spec.mode, owner: principal.role,
        actorId: principal.id, source: principal.source, host: this.host, state: 'queued', createdAt: Date.now(), updatedAt: Date.now(),
        deadline: Date.now() + timeout, ...expected, key, fingerprint, mayHaveExecuted: false, inFlight: 0,
        uncertainEffect: false, cancelRequested: false, settled: false,effects:[],effectsDropped:0,connectionOnly:spec.connectionOnly===true,securityOnly:spec.securityOnly===true,...(spec.readonlyProbe?{readonlyProbe:true}:{}) };
      data.operations[op.id] = op; return op;
    });
    if (operation.host === this.host && operation.state === 'queued' && !this.completions.has(operation.id)) {
      this.completions.set(operation.id, new Promise(resolve => this.waiters.set(operation.id, resolve)));
      this.queue.push({ id: operation.id, fn });
      queueMicrotask(() => this.pump());
    }
    return operation;
  }
  async execute(spec: OperationSpec, args: any, principal: Principal, meta: OperationMeta, fn: () => Promise<any>) {
    const op = this.submit(spec, args, principal, meta, fn);
    if (!terminal.has(op.state)) await this.completions.get(op.id);
    return this.getOperation(op.id, true);
  }
  getOperation(id: string, includeResult = false) {
    const data=this.store.read();
    const records=data.operations;
    let op = Object.hasOwn(records,id)?records[id]:undefined;
    let matchedByDeviceOperationId: string | undefined;
    if (!op && typeof id === 'string' && id) {
      // Allow lookup by an exact recorded child deviceOperationId (e.g. "<hostOpId>-d1") without suffix guessing.
      for (const candidate of Object.values(records)) {
        if (candidate.effects?.some(e => e.deviceOperationId === id)) {
          op = candidate;
          matchedByDeviceOperationId = id;
          break;
        }
      }
    }
    if (!op) {
      if (typeof id === 'string' && Object.hasOwn(data.tasks, id)) {
        fail('OPERATION_NOT_FOUND', `operation does not exist (${id} is a taskId; pass taskId="${id}" instead of id)`);
      }
      fail('OPERATION_NOT_FOUND', 'operation does not exist');
    }
    const out: any = structuredClone(op);
    if (matchedByDeviceOperationId) out.matchedByDeviceOperationId = matchedByDeviceOperationId;
    if (includeResult && op.resultFile) out.result = JSON.parse(readFileSync(op.resultFile, 'utf8'));
    if (includeResult && op.lateResultFile) out.lateResult = JSON.parse(readFileSync(op.lateResultFile, 'utf8'));
    if (includeResult && op.reconciliations) out.reconciliations=op.reconciliations.map(r=>({...r,evidence:JSON.parse(readFileSync(r.file,'utf8'))}));
    return out;
  }
  inferDeviceIdForOperations(ids: string[]): string | undefined {
    const records = this.store.read().operations;
    const allOps = Object.values(records);
    const found = new Set<string>();
    for (const id of ids) {
      let op = Object.hasOwn(records, id) ? records[id] : undefined;
      if (!op && typeof id === 'string' && id) {
        op = allOps.find(candidate => candidate.effects?.some(e => e.deviceOperationId === id));
      }
      if (!op) continue;
      for (const effect of op.effects ?? []) {
        if (typeof effect.deviceId === 'string' && effect.deviceId) found.add(effect.deviceId);
      }
      const scoped = declaredResourceScope(op.resource)?.deviceId;
      if (scoped) found.add(scoped);
    }
    return found.size === 1 ? [...found][0] : undefined;
  }
  recordDeviceReconciliation(id:string,deviceId:string,evidence:any){
    const canonicalId=this.getOperation(id).id;
    this.deviceSubOperations(canonicalId,deviceId);
    const file=this.saveResult(`${canonicalId}.reconcile.${randomUUID()}`,evidence);
    this.store.update(data=>{const current=data.operations[canonicalId];(current.reconciliations??=[]).push({at:Date.now(),deviceId,file});if(current.reconciliations.length>8)current.reconciliations.shift();current.updatedAt=Date.now();touchTask(data.tasks[current.taskId]);});
    return this.getOperation(canonicalId,true); // preserve unknown/error/control history
  }
  /** Exact recorded Device intents, not guessed suffixes or a PID/serial join. */
  deviceSubOperations(id:string,deviceId:string):string[]{
    if(typeof deviceId!=='string'||!deviceId.trim())fail('INVALID_ARGUMENT','deviceId is required for reconciliation');
    const op=this.getOperation(id);
    if(op.mode!=='write'||op.connectionOnly)fail('TARGET_CHANGED','reconciliation requires a recorded device mutation');
    const children=new Set<string>();
    for(const effect of op.effects??[])if(effect.deviceId===deviceId&&effect.deviceTarget?.deviceId===deviceId&&typeof effect.deviceOperationId==='string')children.add(effect.deviceOperationId);
    if(children.size)return [...children];
    // Original devices.call used the parent id directly. This is a recorded
    // protocol rule for those two entry points, never a heuristic for old UI writes.
    if(declaredResourceScope(op.resource)?.deviceId===deviceId.toLowerCase()&&['devices','hook_plans'].includes(op.name))return [op.id];
    fail('RECONCILIATION_UNAVAILABLE','this operation has no recorded Device child ids for the selected installation; no ids were inferred');
  }
  findOperation(key: string, principal: Principal, includeResult = false) {
    const op=Object.values(this.store.read().operations).find(op=>op.key===key && op.owner===principal.role);
    if(!op)fail('OPERATION_NOT_FOUND','no operation is recorded for this intent key; pending transport is not proof of non-execution');
    return this.getOperation(op.id,includeResult);
  }
  getTask(id: string) {
    const data=this.store.read(),task=Object.hasOwn(data.tasks,id)?data.tasks[id]:undefined;
    if(!task) {
      if (typeof id === 'string' && Object.hasOwn(data.operations, id)) {
        fail('TASK_NOT_FOUND', `task does not exist (${id} is an operationId belonging to taskId "${data.operations[id].taskId}"; pass id="${id}" instead of taskId)`);
      }
      fail('TASK_NOT_FOUND','task does not exist');
    }
    const ops=Object.values(data.operations).filter(op=>op.taskId===id),counts:Record<string,number>={};
    for(const op of ops)counts[op.state]=(counts[op.state]||0)+1;
    return {...task,revision:task.revision ?? 0,operationCounts:counts,totalOperations:ops.length,
      resources:[...new Set(ops.map(op=>op.resource))],unresolved:ops.filter(op=>op.state==='unknown'&&!op.resolvedAt).length};
  }
  list(taskId?: string, limit = 50, offset = 0, filters: {q?:string;state?:string;owner?:string;hideSettingSaves?:boolean} = {}) {
    const data = this.store.read();
    const query=String(filters.q||'').slice(0,256).toLowerCase();
    const recorded=Object.values(data.operations);
    const settingSaves=new Set<string>();
    const otherOperations=new Set<string>();
    if(filters.hideSettingSaves){
      for(const op of recorded){
        const saved=op.source==='panel' && op.name==='settings' && op.state==='succeeded';
        (saved?settingSaves:otherOperations).add(op.taskId);
      }
    }
    const tasks=Object.values(data.tasks)
      .filter(t=>!t.implicit || !settingSaves.has(t.id) || otherOperations.has(t.id))
      .filter(t=>(!taskId||t.id===taskId)&&(!query||[t.title,t.id,t.source,t.createdBy].join(' ').toLowerCase().includes(query))&&(!filters.state||t.state===filters.state)&&(!filters.owner||t.owner===filters.owner))
      .sort((a,b) => b.createdAt-a.createdAt || b.id.localeCompare(a.id)).map(t=>({...t,revision:t.revision ?? 0}));
    const selected=new Set(tasks.map(t=>t.id));
    const operations=recorded.filter(op => selected.has(op.taskId)).sort((a,b) => b.createdAt-a.createdAt || b.id.localeCompare(a.id));
    return {tasks:tasks.slice(offset,offset+limit),operations:operations.slice(offset,offset+limit),totalTasks:tasks.length,totalOperations:operations.length,
      nextTaskOffset:offset+limit<tasks.length?offset+limit:null,nextOperationOffset:offset+limit<operations.length?offset+limit:null,
      nextOffset:offset+limit<Math.max(tasks.length,operations.length)?offset+limit:null};
  }
  taskAction(id: string, action: string, principal: Principal, expectedRevision?: number) {
    const out = this.store.update(data => {
      const task = Object.hasOwn(data.tasks,id)?data.tasks[id]:undefined; if (!task) fail('TASK_NOT_FOUND', 'task does not exist');
      if(expectedRevision!==undefined && (!Number.isSafeInteger(expectedRevision)||expectedRevision<0))fail('INVALID_TASK_VERSION','expectedTaskRevision must be a non-negative integer');
      if(expectedRevision!==undefined && expectedRevision!==(task.revision ?? 0))fail('STALE_TASK','task version changed; reload and review before changing its state');
      if (principal.role !== 'operator' && task.owner !== principal.role) fail('OPERATOR_REQUIRED', 'task is owned by operator');
      if(principal.role!=='operator' && task.heldByOperator)fail('OPERATOR_REQUIRED','operator paused this task; explicit operator resume required');
      if(principal.role!=='operator' && Object.values(data.operations).some(op=>op.taskId===id && op.owner==='operator' && (!terminal.has(op.state)||op.state==='unknown'&&!op.resolvedAt)))fail('OPERATOR_REQUIRED','task contains unfinished operator work');
      if (task.state === 'completed' || task.state === 'cancelled') {
        if (action === 'cancel' || action === 'complete') return task;
        fail('TASK_TERMINAL', 'create a new task instead of reopening a completed/cancelled task');
      }
      if(task.state==='unknown' && ['pause','resume'].includes(action))fail('UNKNOWN_EXECUTION','resolve unknown operations first');
      if (action === 'pause') {task.state = 'paused';if(principal.role==='operator')task.heldByOperator=true;}
      else if (action === 'resume') { if (task.state === 'unknown') fail('UNKNOWN_EXECUTION', 'resolve unknown operations first'); task.state = 'active';if(principal.role==='operator')task.heldByOperator=false; }
      else if (action === 'complete') {
        if (Object.values(data.operations).some(op => op.taskId === id && (!terminal.has(op.state) || op.state === 'unknown' && !op.resolvedAt))) fail('OPERATION_RUNNING', 'task has unfinished/unknown operations');
        task.state = 'completed';
      } else if (action === 'cancel') {
        task.state = 'cancel_requested';
        for (const op of Object.values(data.operations)) {
          if (op.taskId !== id || terminal.has(op.state)) continue;
          op.cancelRequested = true;
          if (op.state === 'queued') { op.state = 'cancelled'; op.settled = true; }
          else op.state = 'cancel_requested';
        }
        if (Object.values(data.operations).some(op=>op.taskId===id && op.state==='unknown' && !op.resolvedAt))task.state='unknown';
        else if (!Object.values(data.operations).some(op => op.taskId === id && !terminal.has(op.state))) task.state = 'cancelled';
      } else fail('INVALID_ACTION', 'task action must be pause|resume|cancel|complete');
      touchTask(task); return task;
    });
    this.pump(); return out;
  }
  cancelOperation(id: string, principal: Principal) {
    const op = this.getOperation(id); if(terminal.has(op.state))return op;
    const opId = op.id;
    this.store.update(data=>{
      const current=data.operations[opId];
      if(principal.role!=='operator' && current.owner!==principal.role)fail('OPERATOR_REQUIRED','operation is operator-owned');
      if(terminal.has(current.state))return;
      current.cancelRequested=true;
      if(current.state==='queued'){current.state='cancelled';current.settled=true;}else current.state='cancel_requested';
      current.updatedAt=Date.now();
      if(data.tasks[current.taskId].implicit){data.tasks[current.taskId].state=current.state==='cancelled'?'cancelled':'cancel_requested';touchTask(data.tasks[current.taskId]);}
    });
    this.pump();return this.getOperation(opId);
  }
  private saveResult(id: string, value: any, late = false) {
    const text = JSON.stringify(value ?? null);
    const file = join(this.store.root, 'results', `${id}${late ? '.late' : ''}.json`);
    atomicWriteJson(file, Buffer.byteLength(text) > MAX_OPERATION_RESULT_BYTES
      ? { omitted: true, bytes: Buffer.byteLength(text), sha256: createHash('sha256').update(text).digest('hex') } : value ?? null);
    return file;
  }
  private notify(id: string) { this.waiters.get(id)?.(undefined); this.waiters.delete(id); this.completions.delete(id); }
  private finish(id: string, state: Operation['state'], result?: any, error?: Operation['error']) {
    let file: string | undefined;
    try { if (result !== undefined) file = this.saveResult(id,result); }
    catch (failure) { state = 'unknown'; error = { code: 'RESULT_PERSIST_FAILED', message: (failure as Error).message }; }
    this.store.update(data => {
      const op = data.operations[id]; op.state = state; op.updatedAt = Date.now(); op.error = error; op.resultFile = file;
      if(!this.running.has(id)&&!op.inFlight)op.settled=true;
      op.finishedAt=Date.now();
      if(state==='unknown')for(const effect of op.effects || [])if(effect.state==='dispatched'){effect.state='unknown';effect.uncertainAt=Date.now();}
      const control = data.controls[op.resource];
      if (control?.active === id) delete control.active;
      if (op.mode === 'write' && state === 'unknown') {const c=data.controls[op.resource]??=freshControl();c.uncertain ||= id;c.revision++;}
      const task = data.tasks[op.taskId];
      if (state === 'unknown') task.state = 'unknown';
      else if (task.state === 'cancel_requested' && !Object.values(data.operations).some(x => x.taskId === task.id && !terminal.has(x.state))) {
        task.state=Object.values(data.operations).some(x=>x.taskId===task.id && x.state==='unknown' && !x.resolvedAt)?'unknown':task.implicit && state==='succeeded'?'completed':'cancelled';
      }
      else if (task.implicit && task.state === 'active') task.state = 'completed';
      touchTask(task);
    });
    this.notify(id);
  }
  private pump() {
    if (this.closed) return;
    let rootWaiting = false;
    for (const item of [...this.queue]) {
      const data = this.store.read(), op = data.operations[item.id];
      if (terminal.has(op.state)) { this.queue = this.queue.filter(x => x.id !== item.id); this.notify(item.id); continue; }
      if (op.cancelRequested) { this.finish(op.id,'cancelled'); continue; }
      if (Date.now() >= op.deadline) { this.finish(op.id,'failed',undefined,{code:'DEADLINE_EXCEEDED',message:'deadline expired before dispatch'}); continue; }
      if (data.tasks[op.taskId].state === 'paused') continue;
      const busy = Object.entries(data.controls).some(([key,c]) => c.active && resourcesConflict(data,op.resource,key));
      if (op.mode === 'write' && (busy || rootWaiting)) { if(op.resource === 'host')rootWaiting=true; continue; }
      this.queue = this.queue.filter(x => x.id !== item.id);
      void this.run(item).catch(error => {
        if(!this.closed) {
          const op=this.getOperation(item.id);
          this.finish(item.id,op.mayHaveExecuted?'unknown':'failed',undefined,{code:(error as any).code || 'COORDINATOR_ERROR',message:String(error)});
        }
      });
    }
    if (this.queue.length && !this.poll) this.poll = setInterval(() => this.pump(),50).unref();
    if (!this.queue.length && this.poll) { clearInterval(this.poll); this.poll=undefined; }
  }
  private async run(item: { id: string; fn: () => Promise<any> }) {
    const op = this.store.update(data => {
      const op = data.operations[item.id];
      if (op.mode === 'write') {
        this.assertVersion(data,op.resource,{role:op.owner,id:op.actorId,source:op.source},op);
        const control = data.controls[op.resource] ??= freshControl();
        if(Object.entries(data.controls).some(([key,c])=>c.active && resourcesConflict(data,op.resource,key)))fail('OPERATION_BUSY','resource is in use by another Host operation');
        if (!op.connectionOnly && !op.securityOnly) {
          const blockingUncertain = Object.entries(data.controls).filter(([key, c]) => c.uncertain && resourcesConflict(data, op.resource, key));
          if (blockingUncertain.length) {
            fail('UNKNOWN_EXECUTION', `resource has unresolved side effects; inspect and resolve first [uncertain: ${blockingUncertain.map(([k, c]) => `${k}(${c.uncertain})`).join(', ')}; action: operator resolve]`);
          }
        }
        if(!op.readonlyProbe)control.revision++;
        control.active=op.id; op.appliedRevision=control.revision;
      }
      op.state='running'; op.startedAt=Date.now();op.updatedAt=Date.now(); return op;
    });
    this.running.add(op.id);
    const targetEpochs = new Map<string,{resource:string;epoch:number}>();
    const initial = this.store.read();
    const context: ExecutionContext = {
      operationId:op.id,resource:op.resource,connectionOnly:op.connectionOnly,securityOnly:op.securityOnly,principalRole:op.owner,remainingMs:()=>Math.max(1,op.deadline-Date.now()),
      checkpoint: session => {
        if(this.closed)fail('HOST_CLOSED','coordinator closed');
        const data=this.store.read(), current=data.operations[op.id];
        if(data.tasks[op.taskId].state==='paused')fail('TASK_PAUSED','task paused; later effects blocked');
        if(current.cancelRequested)fail('CANCEL_REQUESTED','operation cancellation requested; no further effects');
        if(Date.now()>=current.deadline || terminal.has(current.state))fail('DEADLINE_EXCEEDED','operation deadline/state no longer permits effects');
        if(op.mode==='write') {
          if(op.owner!=='operator'&&crossHeld(data,op.resource))fail('STALE_CONTROL','operator changed control of this device or APP');
          const control=data.controls[op.resource] ?? freshControl();
          if(control.epoch!==op.controlEpoch || control.revision!==op.appliedRevision || data.controls.host.epoch!==op.hostEpoch)fail('STALE_CONTROL','control changed during operation; later effects blocked');
          if(op.resource==='host' && op.owner!=='operator' && Object.values(data.controls).some(c=>c.owner==='operator'||c.paused))fail('STALE_CONTROL','operator took target control; later Host-wide effects blocked');
          if(session) {
            const resource=this.targetResource(session), prior=targetEpochs.get(session);
            if(op.resource!=='host' && resource!==op.resource) {
              const opScope = declaredResourceScope(op.resource);
              const tScope = this.targetScope?.(session);
              const covered = Boolean(
                opScope && tScope &&
                opScope.deviceId.toLowerCase() === tScope.deviceId.toLowerCase() &&
                (!opScope.package || opScope.package === tScope.package),
              );
              if (!covered) fail('TARGET_CHANGED','operation is bound to a different process generation');
            }
            if(prior && prior.resource!==resource)fail('TARGET_CHANGED','process generation changed');
            const target=data.controls[resource] ?? freshControl();
            const epoch=prior?.epoch ?? initial.controls[resource]?.epoch ?? target.epoch;
            targetEpochs.set(session,{resource,epoch});
            if(target.epoch!==epoch || op.owner!=='operator' && target.owner==='operator')fail('STALE_CONTROL','target control changed during operation');
          }
        }
      },
      dispatched: description => this.store.update(data => {
        const x=data.operations[op.id];x.mayHaveExecuted=true;x.inFlight++;
        if((x.effects?.length||0)>=64){x.effectsDropped=(x.effectsDropped||0)+1;return;}
        const id=randomUUID();(x.effects??=[]).push({id,kind:String(description?.kind||'external').slice(0,40),action:String(description?.action||'external request').slice(0,160),
          session:description?.session,...(description?.deviceId?{deviceId:description.deviceId,deviceOperationId:description.deviceOperationId,deviceTarget:description.deviceTarget,runtimeTarget:description.runtimeTarget}:{}),state:'dispatched',startedAt:Date.now()});return id;
      }),
      acknowledged: (uncertain,id,failed) => { if(!this.closed)this.store.update(data => {
        const x=data.operations[op.id];x.inFlight=Math.max(0,x.inFlight-1);x.uncertainEffect ||= uncertain;
        const effect=id&&x.effects?.find(effect=>effect.id===id);
        if(effect){effect.state=uncertain?'unknown':failed?'failed':'acknowledged';effect.completedAt=Date.now();if(uncertain)effect.uncertainAt=Date.now();}
      }); },
    };
    const timer=setTimeout(() => {
      if(this.closed)return;
      const current=this.getOperation(op.id);
      this.finish(op.id,current.mayHaveExecuted || current.inFlight ? 'unknown':'failed',undefined,{code:'DEADLINE_EXCEEDED',message:'deadline expired; target execution was not stopped or replayed'});
    },Math.max(1,op.deadline-Date.now()));
    try {
      context.checkpoint();
      const value=await executionContext.run(context,item.fn);
      if(this.closed)return;
      const current=this.getOperation(op.id);
      if(terminal.has(current.state)) {
        const file=this.saveResult(op.id,value,true); this.store.update(data => { data.operations[op.id].lateResultFile=file; });
      } else {
        const failed=value?.ok===false || Number(value?.httpStatus)>=400 || value?.body?.ok===false;
        this.finish(op.id,current.uncertainEffect?'unknown':failed?'failed':'succeeded',value);
      }
    } catch(error) {
      if(!this.closed && !terminal.has(this.getOperation(op.id).state)) {
        const current=this.getOperation(op.id);
        const errObj: Operation['error'] = {
          code: (error as any).code || 'OPERATION_FAILED',
          message: (error as Error).message,
          ...(Number.isSafeInteger((error as any)?.currentRevision) ? { currentRevision: (error as any).currentRevision } : {}),
          ...(typeof (error as any)?.currentRuntimeToken === 'string' && (error as any).currentRuntimeToken ? { currentRuntimeToken: (error as any).currentRuntimeToken } : {}),
          ...(Number.isSafeInteger((error as any)?.currentStateRevision) ? { currentStateRevision: (error as any).currentStateRevision } : {}),
          ...(typeof (error as any)?.bootId === 'string' && (error as any).bootId ? { bootId: (error as any).bootId } : {}),
          ...(typeof (error as any)?.daemonInstanceId === 'string' && (error as any).daemonInstanceId ? { daemonInstanceId: (error as any).daemonInstanceId } : {}),
          ...(Array.isArray((error as any)?.nextSteps) && (error as any).nextSteps.length ? { nextSteps: (error as any).nextSteps } : {}),
        };
        this.finish(op.id,current.uncertainEffect || current.inFlight?'unknown':current.cancelRequested?'cancelled':'failed',undefined,errObj);
      } else if (!this.closed) {
        const file=this.saveResult(op.id,operationFailure(error),true);
        this.store.update(data => { data.operations[op.id].lateResultFile=file; });
      }
    } finally {
      clearTimeout(timer); this.running.delete(op.id);
      if(!this.closed) {
        this.store.update(data => { const x=data.operations[op.id]; x.settled=true; x.partialEffects=x.mayHaveExecuted && (x.state==='cancelled'||x.state==='failed'); });
        this.pump();
      }
    }
  }
  close() {
    this.closed=true; if(this.poll)clearInterval(this.poll);
    this.store.update(data => { data.hosts[this.host].active=false; }); this.store.close();
  }
}
