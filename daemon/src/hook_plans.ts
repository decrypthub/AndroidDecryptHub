import {claimRuntimeController} from './runtime_gateway.ts';
import {existsSync,readdirSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {atomicWriteJson} from './storage.ts';
import {checkpoint,executionContext,localEffect,OperationError} from './execution_context.ts';
import {sessions} from "./session_store.ts";
import {agentCmd} from "./runtime_commands.ts";

export const FAMILY_KEYS=['digest','hmac','symmetric','asymmetric','tls','aead','system'] as const;
const SHORT=['d','h','s','a','t','e','y'];
const TOOLS=new Set(['native_hook','java_hook','jni_onload','module_watch','capture_start']);
export const canonical=(value:any):string=>Array.isArray(value)?'['+value.map(canonical).join(',')+']':value&&typeof value==='object'?'{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}':JSON.stringify(value);
export const digest=(value:any)=>createHash('sha256').update(canonical(value)).digest('hex');
const fail=(code:string,message:string):never=>{throw new OperationError(code,message);};
function object(value:any,keys:string[]){if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!keys.includes(k)))fail('INVALID_PLAN','invalid or unknown plan fields');}
export interface HookPlan {schemaVersion:1;id:string;title:string;package:string;families:Record<string,boolean>;steps:{id:string;tool:string;arguments:any;waitMs?:number}[];metadata?:any}
export interface PlanTool {inputSchema:any;handler:(args:any)=>Promise<any>}
type Lookup=(name:string)=>PlanTool|undefined;
export function validatePlan(value:any,lookup?:Lookup):HookPlan {
  object(value,['schemaVersion','id','title','package','families','steps','metadata']);
  if(value.schemaVersion!==1||!/^[a-z][a-z0-9_-]{0,63}$/.test(value.id)||typeof value.title!=='string'||value.title.length>160||!/^[A-Za-z][\w]*(\.[\w]+)+$/.test(value.package)||['com.adh.manager','com.adh.daemon'].includes(value.package))fail('INVALID_PLAN','schema/id/title/package invalid');
  object(value.families,[...FAMILY_KEYS]);if(!FAMILY_KEYS.every(k=>typeof value.families[k]==='boolean'))fail('INVALID_PLAN','all seven family decisions must be explicit');
  if(!Array.isArray(value.steps)||!value.steps.length||value.steps.length>32||Buffer.byteLength(canonical(value))>128*1024)fail('INVALID_PLAN','plan must have 1..32 steps and fit 128 KiB');
  const ids=new Set();for(const step of value.steps){
    object(step,['id','tool','arguments','waitMs']);if(!/^[a-z][\w-]{0,63}$/.test(step.id)||ids.has(step.id)||!TOOLS.has(step.tool))fail('INVALID_PLAN','step id/tool invalid');ids.add(step.id);
    if(step.waitMs!==undefined&&(!Number.isInteger(step.waitMs)||step.waitMs<0||step.waitMs>600000))fail('INVALID_PLAN','step wait must be 0..600000 ms');
    if(!step.arguments||Array.isArray(step.arguments)||typeof step.arguments!=='object'||['session','deviceId','connectionId','_operation','transport','__proto__','constructor','prototype'].some(k=>Object.hasOwn(step.arguments,k)))fail('INVALID_PLAN','step arguments cannot replace scope or authorization');
    if(step.tool==='capture_start'&&!['cryptoModule','fileModule','sysModule'].every(k=>typeof step.arguments[k]==='string'))fail('INVALID_PLAN','capture modules must all be explicit; empty cryptoModule deliberately scans all');
    if(step.tool!=='capture_start'&&!['hook','hookAll','start'].includes(step.arguments.action))fail('INVALID_PLAN','plan steps install only; observe and undo are separate actions');
    if(step.tool==='native_hook'&&step.arguments.action!=='hook'||step.tool==='java_hook'&&!['hook','hookAll'].includes(step.arguments.action)||step.tool==='jni_onload'&&step.arguments.action!=='hook'||step.tool==='module_watch'&&step.arguments.action!=='start')fail('INVALID_PLAN','tool action not supported by this plan version');
    const schema=lookup?.(step.tool)?.inputSchema;if(lookup&&!schema)fail('UNSUPPORTED_PLAN_TOOL','plan tool is unavailable');
    if(schema){for(const [key,arg]of Object.entries(step.arguments)){const spec=schema.properties[key];if(!spec)fail('INVALID_PLAN','unknown argument '+key+' for '+step.tool);
      if(spec.type==='string'&&typeof arg!=='string'||spec.type==='boolean'&&typeof arg!=='boolean'||spec.type==='number'&&typeof arg!=='number'||spec.type==='integer'&&!Number.isInteger(arg)||spec.enum&&!spec.enum.includes(arg))fail('INVALID_PLAN','argument type/enum invalid: '+key);}
      for(const key of schema.required||[])if(key!=='session'&&!Object.hasOwn(step.arguments,key))fail('INVALID_PLAN','missing argument '+key);
    }
  }return structuredClone(value);
}
const EARLY_SYSTEM_MODULES=new Set(['libc.so','libssl.so','libcrypto.so','libart.so','libjavacrypto.so','libdl.so','libz.so','liblog.so','libm.so','libandroid_runtime.so','libopenjdk.so']);
function validateEarlyModule(field:string,stepId:string,value:string,allowEmpty:boolean){
  if(allowEmpty&&value==='')return;
  if(!value)fail('UNSUPPORTED_EARLY_PLAN',`step ${stepId}: ${field} must be non-empty for early plans (empty ${field} means all-module scan, which early refuses)`);
  if(value.length>63)fail('UNSUPPORTED_EARLY_PLAN',`step ${stepId}: ${field} exceeds 63-character early wire limit (got ${value.length} chars)`);
  const parts=value.split(',');
  if(parts.length>8)fail('UNSUPPORTED_EARLY_PLAN',`step ${stepId}: ${field} exceeds 8-module early wire limit (got ${parts.length} modules)`);
  if(!/^[A-Za-z0-9_./+,-]+$/.test(value))fail('UNSUPPORTED_EARLY_PLAN',`step ${stepId}: ${field} contains characters not allowed by early wire`);
}
/** Mirror device EarlyPlanWire.kt validation on Host with actionable field-level errors + startup warnings. */
export function validateEarlyPlan(plan:HookPlan):{warnings:string[]}{
  if(plan.steps.length<1||plan.steps.length>16)fail('UNSUPPORTED_EARLY_PLAN',`early plan supports 1..16 steps (got ${plan.steps.length})`);
  const lateLoaded=new Set<string>();
  const collectModules=(csv:string)=>{
    for(const raw of csv.split(',').map(s=>s.trim()).filter(Boolean)){
      const base=raw.split('/').pop()||raw;
      if(!EARLY_SYSTEM_MODULES.has(base))lateLoaded.add(base);
    }
  };
  for(const step of plan.steps){
    if(step.waitMs&&step.waitMs!==0)fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: early plan does not support waitMs (got ${step.waitMs})`);
    const args=step.arguments||{};
    if(step.tool==='capture_start'){
      const unknown=Object.keys(args).filter(k=>!['cryptoModule','fileModule','sysModule'].includes(k));
      if(unknown.length)fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: unsupported capture_start keys for early plan: ${unknown.join(', ')}`);
      validateEarlyModule('cryptoModule',step.id,String(args.cryptoModule??''),false);
      validateEarlyModule('fileModule',step.id,String(args.fileModule??''),true);
      validateEarlyModule('sysModule',step.id,String(args.sysModule??''),true);
      collectModules(String(args.cryptoModule??''));collectModules(String(args.fileModule??''));collectModules(String(args.sysModule??''));
    }else if(step.tool==='native_hook'){
      const unknown=Object.keys(args).filter(k=>!['action','mode','module','symbol','mem'].includes(k));
      if(unknown.length)fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: unsupported native_hook keys for early plan: ${unknown.join(', ')}`);
      if(args.action!=='hook'||args.mode!=='got')fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: early native_hook only supports action="hook" and mode="got"`);
      validateEarlyModule('module',step.id,String(args.module??''),false);
      if(!/^[A-Za-z_][A-Za-z0-9_.$@]{0,126}$/.test(String(args.symbol??'')))fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: invalid early native_hook symbol "${String(args.symbol??'')}"`);
      if(!['','auto'].includes(String(args.mem??'')))fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: early native_hook mem must be "" or "auto"`);
      collectModules(String(args.module??''));
    }else{
      fail('UNSUPPORTED_EARLY_PLAN',`step ${step.id}: tool "${step.tool}" is unsupported in early plan (only capture_start and native_hook mode=got)`);
    }
  }
  const warnings:string[]=[];
  if(lateLoaded.size){
    warnings.push(`early plans run at post-specialize before Java System.loadLibrary(); app-private modules (${[...lateLoaded].join(', ')}) are typically not yet loaded at that phase and may install 0 GOT hooks`);
  }
  warnings.push('fresh-process GOT patching at early startup can trigger integrity checks or self-exit on protected apps; verify live receipts or prefer post-startup capture_controls(confirmRisk=true)');
  return {warnings};
}
export function summarizeEarlyReceipt(earlyPlan:any){
  if(!earlyPlan||typeof earlyPlan!=='object')return null;
  const steps=Array.isArray(earlyPlan.steps)?earlyPlan.steps:[];
  const installed=steps.reduce((acc:number,s:any)=>acc+Math.max(0,Number(s?.installed)||0),0);
  const attempted=Number(earlyPlan.attempted??steps.length)||0;
  const confirmed=Number(earlyPlan.confirmed??0)||0;
  const state=String(earlyPlan.state||'unknown');
  return {state,deploymentId:earlyPlan.deploymentId??null,digest:earlyPlan.digest??null,attempted,confirmed,installed,error:earlyPlan.error||null,steps};
}
export function familyFlags(families:Record<string,boolean>){return SHORT.map((key,n)=>key+'='+(families[FAMILY_KEYS[n]]?'1':'0')).join(',');}

/** Immutable bodies + CAS heads; no import/startup I/O or automatic application. */
export class HookPlans {
  readonly root:string;
  constructor(root:string){this.root=root;}
  private index(){const file=join(this.root,'library.json');if(!existsSync(file))return {schemaVersion:1,revision:0,heads:{}} as any;const data=JSON.parse(readFileSync(file,'utf8'));if(data.schemaVersion!==1||!Number.isSafeInteger(data.revision)||!data.heads||Array.isArray(data.heads))fail('PLAN_LIBRARY_CORRUPT','plan index cannot be rebuilt automatically');return data;}
  list(){const index=this.index();return {ok:true,revision:index.revision,plans:Object.entries(index.heads).map(([id,entry]:any)=>({id,...entry})),automaticApply:false};}
  /** Sessions whose plan run is still in force. An undone run no longer owns the session. */
  heldSessions(){const dir=join(this.root,'runs');if(!existsSync(dir))return new Set<string>();const held=new Set<string>();
    for(const name of readdirSync(dir)){if(!name.endsWith('.json'))continue;let run:any;try{run=JSON.parse(readFileSync(join(dir,name),'utf8'));}catch{continue;}
      if(run&&run.state!=='undone'&&typeof run.session==='string')held.add(run.session);}return held;}
  get(hash:string){if(!/^[a-f0-9]{64}$/.test(hash||''))fail('PLAN_VERSION_REQUIRED','select an immutable plan digest');const value=JSON.parse(readFileSync(join(this.root,'versions',hash+'.json'),'utf8'));if(digest(value)!==hash)fail('PLAN_LIBRARY_CORRUPT','plan body digest differs');return {ok:true,digest:hash,plan:validatePlan(value)};}
  put(value:any,expectedRevision:number,lookup?:Lookup){const plan=validatePlan(value,lookup),index=this.index();if(expectedRevision!==index.revision)throw Object.assign(new OperationError('STALE_PLAN_LIBRARY',`library changed (expected revision ${expectedRevision}, current revision ${index.revision}); preserve draft and re-plan`),{currentRevision:index.revision});
    const hash=digest(plan),file=join(this.root,'versions',hash+'.json');
    localEffect(()=>{if(existsSync(file)){if(digest(JSON.parse(readFileSync(file,'utf8')))!==hash)fail('PLAN_LIBRARY_CORRUPT','immutable body differs');}else atomicWriteJson(file,plan);
      index.heads[plan.id]={digest:hash,title:plan.title,package:plan.package,updatedAt:Date.now()};index.revision++;atomicWriteJson(join(this.root,'library.json'),index);},{kind:'host',action:'hook-plan.version.save'});
    return {ok:true,digest:hash,revision:index.revision,applied:false};
  }
  preflight(hash:string,sid:string,lookup:Lookup){const {plan}=this.get(hash);validatePlan(plan,lookup);const s=sessions.get(sid);if(!s?.online||s.package!==plan.package)fail('PLAN_TARGET_MISMATCH','select an explicit online generation of the plan package');
    const required=['capture_policy',...plan.steps.map(x=>x.tool)];const absent=[...new Set(required)].filter(op=>!s.caps?.ops?.includes(op));return {ok:!absent.length,digest:hash,session:sid,package:s.package,process:s.process,pid:s.pid,uid:s.uid,starttimeTicks:s.starttimeTicks,missingCapabilities:absent,willApply:false,steps:plan.steps.map(x=>({id:x.id,tool:x.tool,waitMs:x.waitMs||0})),sideEffects:['changes future capture-family eligibility',...plan.steps.filter(x=>x.tool==='capture_start').map(()=>'replaces the session persistent capture set')]};}
  async apply(hash:string,sid:string,lookup:Lookup){const preflight=this.preflight(hash,sid,lookup);if(!preflight.ok)fail('UNSUPPORTED_AGENT','required agent operations missing: '+preflight.missingCapabilities.join(','));
    const {plan}=this.get(hash),ctx=executionContext.getStore();if(!ctx?.operationId)fail('OPERATION_REQUIRED','plan execution needs the shared coordinator');checkpoint(sid);
    const run:any={id:ctx.operationId,digest:hash,session:sid,generation:preflight,state:'running',receipts:[],createdAt:Date.now(),previousPolicy:sessions.get(sid)?.policy};const file=join(this.root,'runs',run.id+'.json');
    const persist=()=>atomicWriteJson(file,run);localEffect(persist,{kind:'host',action:'hook-plan.run.reserve'});
    try{
      if(sessions.get(sid)?.route?.kind==='device-runtime')await claimRuntimeController(sid);
      const before=await agentCmd(sid,'capture_policy',{action:'status'});if(before.ok!==true||!/^d=[01],h=[01],s=[01],a=[01],t=[01],e=[01],y=[01]$/.test(before.policy))fail('UNSUPPORTED_AGENT','agent did not confirm the previous family policy');run.previousPolicy=before.policy;persist();
      const flags=familyFlags(plan.families),reply=await agentCmd(sid,'capture_policy',{families:flags});run.receipts.push({id:'families',tool:'capture_policy',reply});persist();if(reply.ok!==true)fail('PLAN_STEP_FAILED','agent refused explicit family policy');sessions.get(sid)!.policy=flags;
      for(const step of plan.steps){checkpoint(sid);if(step.waitMs){if(step.waitMs>=(ctx.remainingMs?.()||0))fail('PLAN_BUDGET','wait exceeds remaining operation budget');await new Promise(r=>setTimeout(r,step.waitMs));checkpoint(sid);}
        const reply=await lookup(step.tool)!.handler({...step.arguments,session:sid});run.receipts.push({id:step.id,tool:step.tool,arguments:step.arguments,reply});if(step.tool==='capture_start')run.captureFingerprint=digest(sessions.get(sid)?.captureHooks||{});persist();if(reply.ok!==true||reply.partial===true&&step.tool!=='capture_start')fail('PLAN_STEP_FAILED','step '+step.id+' did not confirm the requested installation');
      }
      run.captureFingerprint=digest(sessions.get(sid)?.captureHooks||{});run.state='applied';run.finishedAt=Date.now();persist();return {ok:true,run,applied:true};
    }catch(error){run.state=(error as any).uncertain?'unknown':'partial-or-failed';run.error={code:(error as any).code||'PLAN_FAILED',message:(error as Error).message};persist();throw error;}
  }
  run(id:string){if(!/^[\w-]{1,128}$/.test(id||''))fail('INVALID_ARGUMENT','invalid run id');return JSON.parse(readFileSync(join(this.root,'runs',id+'.json'),'utf8'));}
  async observe(id:string,lookup:Lookup){const run=this.run(id),s=sessions.get(run.session);if(!s?.online||s.pid!==run.generation.pid||s.uid!==run.generation.uid||s.starttimeTicks!==run.generation.starttimeTicks)fail('PLAN_TARGET_MISMATCH','run belongs to another or offline process generation');
    const observed:any={};for(const tool of new Set(run.receipts.map((r:any)=>r.tool))){if(tool==='native_hook'||tool==='java_hook')observed[String(tool)]=await lookup(String(tool))!.handler({action:'status',session:run.session});}
    const policy=await agentCmd(run.session,'capture_policy',{action:'status'});
    return {ok:true,run,observed,policy,appliedIsHistorical:true,earlyReport:s.earlyPlan||null};
  }
  async undo(id:string,lookup:Lookup){const recorded=this.run(id);if(!['applied','undone','undoing','partial_undo'].includes(recorded.state))fail('UNSUPPORTED_UNDO','partial/unknown run can contain unacknowledged effects; inspect and remove explicitly');if(recorded.state!=='undone'&&recorded.receipts.some((r:any)=>r.tool==='capture_start'))fail('UNSUPPORTED_UNDO','persistent capture ownership cannot be verified from a historical Host reply; inspect and explicitly capture_stop');
    const file=join(this.root,'runs',id+'.json');
    if((recorded.undoReceipts??[]).some((r:any)=>r.state==='dispatched'||r.state==='unknown')||['dispatched','unknown'].includes(recorded.undoPolicy?.state)){recorded.state='unknown';atomicWriteJson(file,recorded);fail('UNSUPPORTED_UNDO','an undo effect has no confirmed receipt; inspect the original operation, never replay');}
    const {run,observed,policy}=await this.observe(id,lookup);checkpoint(run.session);if(run.state==='undone')return {ok:true,alreadyUndone:true,run};
    if(run.undoPolicy?.state==='acknowledged'){run.state='undone';atomicWriteJson(file,run);return {ok:true,run};}
    const installedPolicy=familyFlags(this.get(run.digest).plan.families);
    if(policy.policy!==installedPolicy)fail('STALE_RUNTIME','agent family policy changed; re-plan undo explicitly');
    const removed=new Set((run.undoReceipts??[]).filter((r:any)=>r.state==='acknowledged'||r.state===undefined&&r.reply?.ok===true).map((r:any)=>r.id));
    // Only owned, verifiable single hooks can be removed; never remove all hooks after an ambiguous batch.
    for(const r of run.receipts){if(r.tool==='capture_policy'||removed.has(r.id))continue;
      if(!['native_hook','java_hook'].includes(r.tool)||!Number.isInteger(r.reply.hookId))fail('UNSUPPORTED_UNDO','step lacks an individually owned hook id; inspect and remove explicitly');
      const reply=observed[r.tool],rows=reply?.status?.hooks||reply?.hooks||reply?.status;
      if(!Array.isArray(rows)||!rows.some((h:any)=>Number(h.id??h.hookId)===r.reply.hookId&&(r.tool!=='native_hook'||h.module===r.arguments.module&&h.symbol===r.arguments.symbol)))fail('STALE_RUNTIME','hook ownership is not verified');
    }
    run.undoReceipts??=[];run.state='undoing';const persist=()=>atomicWriteJson(file,run);persist();
    let pending:any;
    try{
      for(const r of [...run.receipts].reverse()){checkpoint(run.session);if(r.tool==='capture_policy'||removed.has(r.id))continue;
        pending={id:r.id,tool:r.tool,hookId:r.reply.hookId,state:'dispatched',at:Date.now()};run.undoReceipts.push(pending);persist();
        const reply=await lookup(r.tool)!.handler({action:'unhook',hookId:r.reply.hookId,session:run.session});pending.reply=reply;
        pending.state=reply?.uncertain===true||reply?._operation?.state==='unknown'||reply?.code==='UNKNOWN_EXECUTION'?'unknown':reply?.ok===true?'acknowledged':'rejected';persist();
        if(pending.state!=='acknowledged')fail('PLAN_UNDO_UNCONFIRMED','undo step did not confirm');pending=undefined;
      }
      // Policy restoration is also a fenced, journaled effect, not an unrecorded final step.
      checkpoint(run.session);if(sessions.get(run.session)?.policy!==installedPolicy)fail('STALE_RUNTIME','family policy changed; old policy not restored');
      const previous=run.previousPolicy&&run.previousPolicy!=='default'?run.previousPolicy:'d=1,h=1,s=1,a=1,t=1,e=1,y=0';
      pending=run.undoPolicy={state:'dispatched',at:Date.now(),policy:previous};persist();
      const reply=await agentCmd(run.session,'capture_policy',{families:previous});pending.reply=reply;pending.state=reply?.uncertain===true?'unknown':reply.ok===true?'acknowledged':'rejected';persist();if(pending.state!=='acknowledged')fail('PLAN_UNDO_UNCONFIRMED','family restore unconfirmed');pending=undefined;sessions.get(run.session)!.policy=previous;
      run.state='undone';persist();return {ok:true,run};
    }catch(error){if(pending?.state==='dispatched')pending.state=(error instanceof OperationError&&!error.uncertain)?'rejected':'unknown';run.state=pending?.state==='unknown'||(error as any).uncertain?'unknown':'partial_undo';run.undoError={code:(error as any).code||'UNDO_FAILED',message:(error as Error).message};persist();throw error;}
  }
}

export function legacyPlan(scope:any,settings:any,pkg:string,id:string):HookPlan {
  if(!scope?.packages?.includes(pkg))fail('INVALID_PLAN','legacy package is not in scope');const c=scope.policy?.[pkg]?.c||{},families=Object.fromEntries(FAMILY_KEYS.map((k,n)=>[k,typeof c[SHORT[n]]==='boolean'?c[SHORT[n]]:k!=='system']));
  const capture=settings?.capture||{},steps:any[]=[];const startup=settings?.startup||{};
  if(startup.antiDebug&&(!startup.packages?.length||startup.packages.includes(pkg)))for(const symbol of ['ptrace',...(startup.extraTargets||[])])steps.push({id:'startup-'+steps.length,tool:'native_hook',arguments:{action:'hook',mode:'inline',module:startup.module||'libc.so',symbol,skipOriginal:true,returnValue:'-1',errno:13}});
  steps.push({id:'capture',tool:'capture_start',arguments:{cryptoModule:capture.cryptoModule??'',fileModule:capture.fileModule??'',sysModule:capture.sysModule??''}});
  if(startup.antiDebug&&startup.widenAfterMs>0&&(!startup.packages?.length||startup.packages.includes(pkg)))for(const symbol of startup.widenTargets||[])steps.push({id:'widen-'+steps.length,tool:'native_hook',waitMs:steps.some(x=>x.id.startsWith('widen'))?0:startup.widenAfterMs,arguments:{action:'hook',mode:'inline',module:startup.module||'libc.so',symbol,skipOriginal:true,returnValue:'-1',errno:13}});
  return validatePlan({schemaVersion:1,id,title:'Migrated '+pkg,package:pkg,families,steps,metadata:{legacy:{scope:structuredClone(scope),settings:structuredClone(settings),scopeDigest:digest(scope)},automaticApply:false,warning:'Snapshot preserves unknown/retired fields; capture output filters and retired bypass are not installed by this plan.'}});
}
