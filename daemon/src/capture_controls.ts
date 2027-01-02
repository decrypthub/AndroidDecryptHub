import {observeCaptureSession} from './capture_observation.ts';
import {CAPTURE_BOARDS, BOARD_MASK, captureBoards, featureBoard, featureCaptureEnabled, captureMethodActive, captureMethodActivationKnown, type CaptureBoard} from "../../shared/capture_boards.ts";
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {atomicWriteJson} from './storage.ts';
import {localEffect,OperationError} from './execution_context.ts';
import {assertRequestedTarget,assertSessionScope,verifyAgentBinding,validDeviceSerial,validPackage,deviceRequestScope,captureDeviceKey} from './agent_scope.ts';
import {claimRuntimeController,recoverRuntimeController,runtimeControllerView} from './runtime_gateway.ts';
import {DATA_DIR} from "./host_environment.ts";
import {sessions} from "./session_store.ts";
import {sendCmd} from "./runtime_commands.ts";
import {drainSession, startCaptureLoop, pauseCaptureDrains, resumeCaptureDrains, clearCaptureEchoMemo, recordCaptureHooks} from "./capture_service.ts";
import {getHookPlans} from './hook_plan_host.ts';

export const CAPTURE_FEATURES=[['digest','摘要',1],['hmac','HMAC',2],['symmetric','对称加密',4],['asymmetric','非对称签名',8],['tls','TLS 明文',16],['aead','AEAD',32],['system','系统检测',64],['file','文件访问',128]] as const;
const hash=(s:string)=>createHash('sha256').update(s).digest('hex');
const canonical=(x:any):string=>Array.isArray(x)?'['+x.map(canonical).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}':JSON.stringify(x);
function fail(code:string,message:string,extra?:Record<string,unknown>):never{throw Object.assign(new OperationError(code,message),extra);}
// Explicitly retired native methods; All crypto is Java-only; native TLS/system/file remain supported.
const RETIRED_NATIVE_METHODS=new Set(["native.EVP_AEAD_CTX_seal", "native.EVP_AEAD_CTX_open", "native.EVP_CipherUpdate", "native.EVP_DigestUpdate", "native.HMAC_Update", "native.EVP_DigestSignUpdate", "native.EVP_CipherInit_ex", "native.EVP_CIPHER_CTX_free", "native.ECDSA_sign", "native.ECDSA_verify", "native.EVP_PKEY_encrypt", "native.EVP_PKEY_decrypt", "native.EVP_DigestSignInit", "native.EVP_DigestVerifyInit", "native.EVP_DigestSignFinal", "native.EVP_DigestVerifyUpdate", "native.EVP_DigestVerifyFinal"]);
export function pruneRetiredNativeMethods(config:any){return {...config,features:Object.fromEntries(Object.entries(config.features).map(([key,value]:[string,any])=>[key,{...value,methods:value.methods.filter((id:string)=>!RETIRED_NATIVE_METHODS.has(id))}]))};}
export function emptyCaptureConfig(){return {schemaVersion:1,features:Object.fromEntries(CAPTURE_FEATURES.map(([key])=>[key,{enabled:false,methods:[] as string[]}])),modules:{crypto:'',file:'',system:''},boards:captureBoards()};}
function exact(value:any,keys:string[]){if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!keys.includes(k)))fail('INVALID_CAPTURE_CONFIG','配置包含未知字段或不是对象');}
export function mergeCaptureConfigPatch(base: ReturnType<typeof emptyCaptureConfig>, patch: any, catalogMethods?: any[]) {
  exact(patch, ['schemaVersion', 'features', 'modules', 'boards']);
  if (patch.schemaVersion !== undefined && patch.schemaVersion !== 1) fail('INVALID_CAPTURE_CONFIG', '配置版本不支持');
  const next = {
    schemaVersion: 1,
    features: { ...base.features },
    modules: { ...base.modules },
    boards: captureBoards(base.boards),
  };
  if (patch.features !== undefined) {
    exact(patch.features, CAPTURE_FEATURES.map(([k]) => k));
    for (const [key, , bit] of CAPTURE_FEATURES) {
      if (!Object.hasOwn(patch.features, key)) continue;
      const pf = patch.features[key];
      exact(pf, ['enabled', 'methods']);
      const prev = base.features[key] ?? { enabled: false, methods: [] as string[] };
      const enabled = Object.hasOwn(pf, 'enabled') ? pf.enabled : prev.enabled;
      const hasMethodsProp = Object.hasOwn(pf, 'methods') && pf.methods !== undefined;
      let methods: any = hasMethodsProp ? pf.methods : [...prev.methods];
      const wantsAutoDefault =
        enabled === true &&
        Array.isArray(catalogMethods) &&
        catalogMethods.length > 0 &&
        prev.methods.length === 0 &&
        (!hasMethodsProp || (Array.isArray(pf.methods) && pf.methods.length === 0));
      if (wantsAutoDefault) {
        methods = catalogMethods
          .filter((m: any) => typeof m?.id === 'string' && (Number(m.families) & bit) !== 0)
          .map((m: any) => m.id);
      }
      next.features[key] = { enabled, methods };
    }
  }
  if (patch.modules !== undefined) {
    exact(patch.modules, ['crypto', 'file', 'system']);
    for (const key of ['crypto', 'file', 'system'] as const) {
      if (Object.hasOwn(patch.modules, key)) next.modules[key] = patch.modules[key];
    }
  }
  if (patch.boards !== undefined) {
    exact(patch.boards, [...CAPTURE_BOARDS]);
    next.boards = { ...next.boards, ...patch.boards };
  }
  return next;
}
export function validateCaptureConfig(value:any,methods:any[],previousBoards?:ReturnType<typeof captureBoards>){
 exact(value,['schemaVersion','features','modules','boards']);
 if(value.schemaVersion===undefined)fail('INVALID_CAPTURE_CONFIG','config requires schemaVersion: 1 — pass `patch: {features:{...}}` for partial updates, or include `schemaVersion: 1` for full config');
 if(value.schemaVersion!==1)fail('INVALID_CAPTURE_CONFIG',`unsupported schemaVersion (${JSON.stringify(value.schemaVersion)}) — pass \`patch: {features:{...}}\` for partial updates, or include \`schemaVersion: 1\` for full config`);
 exact(value.features,CAPTURE_FEATURES.map(([k])=>k));exact(value.modules,['crypto','file','system']);
 if(value.boards!==undefined){exact(value.boards,[...CAPTURE_BOARDS]);if(CAPTURE_BOARDS.some(k=>typeof value.boards[k]!=='boolean'))fail('INVALID_CAPTURE_CONFIG','板块总开关需要完整的布尔状态');}
 const byId=new Map(methods.map(m=>[m.id,m]));const config=emptyCaptureConfig();config.boards=captureBoards(value.boards??previousBoards);
 for(const [key,,bit]of CAPTURE_FEATURES){const f=value.features[key];exact(f,['enabled','methods']);if(typeof f.enabled!=='boolean'||!Array.isArray(f.methods)||f.methods.length>128||f.methods.some((id:any)=>typeof id!=='string'||!byId.has(id)||!(byId.get(id).families&bit)))fail('INVALID_CAPTURE_SELECTION',`功能 ${key} 含有不属于当前目录的方法`);config.features[key]={enabled:f.enabled,methods:[...new Set(f.methods)] as string[]};}
 for(const key of ['crypto','file','system']as const){const v=value.modules[key];if(typeof v!=='string'||v.length>(key==='system'?500:63)||v&&!/^[A-Za-z0-9_.,+@/:-]+$/.test(v))fail('INVALID_CAPTURE_MODULE','模块名无效或过长');config.modules[key]=v;}
 return config;
}
export function desiredCaptureMethods(config:ReturnType<typeof emptyCaptureConfig>,methods:any[],chosenOverride?:ReadonlySet<string>){
 const chosen=new Set<string>(chosenOverride);if(!chosenOverride)for(const [key]of CAPTURE_FEATURES)if(featureCaptureEnabled(config,key))for(const id of config.features[key].methods)chosen.add(id);
 const by=new Map(methods.map(m=>[m.id,m]));const effective=new Set(chosen),dependencies=new Map<string,string[]>();
 for(let pass=0;pass<methods.length;pass++){let changed=false;for(const id of [...effective])for(const dep of by.get(id)?.requires??[]){if(!by.has(dep))fail('DEPENDENCY_UNAVAILABLE',`缺少必要方法 ${dep}`);if(!effective.has(dep)){effective.add(dep);changed=true;}const parents=dependencies.get(dep)??[];if(!parents.includes(id))parents.push(id);dependencies.set(dep,parents);}if(!changed)break;}
 return {chosen,effective,dependencies};
}
interface Dependencies {
 observe?:(target:any)=>Promise<any>;
 target:(session:string)=>any;
 command:(session:string,op:string,args?:any)=>Promise<any>;
 verify:(target:any)=>Promise<void>;
 held:(session:string)=>boolean;
 drain:(session:string)=>Promise<any>;
 pause:(session:string)=>void;resume:(session:string)=>void;ensureDrain:(session:string)=>void;
 clearMemo?:(session:string)=>void;
 recordHooks?:(session:string,reply:any)=>void;
}
export class CaptureControls {
 root:string;deps:Dependencies;private jobs=new Set<string>();
 constructor(root:string,deps:Dependencies){this.root=root;this.deps=deps;}
 private identity(a:any){assertRequestedTarget(a.serial||undefined,a.package);const scope=deviceRequestScope(),deviceId=a.deviceId??scope?.deviceId,serial=a.serial||scope?.serial;
  if(!validPackage(a.package??'')||!deviceId&&!validDeviceSerial(serial??''))fail('TARGET_REQUIRED','需要明确认证设备或旧串号，以及应用');
  if(deviceId&&(!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(deviceId)||scope?.deviceId&&deviceId!==scope.deviceId))fail('TARGET_SCOPE_CONFLICT','配置设备与请求中的认证身份不一致');
  return {serial,deviceId,connectionId:a.connectionId??scope?.connectionId,package:a.package as string,deviceKey:deviceId??serial};}
 private file(a:any){const id=this.identity(a);return join(this.root,hash(id.deviceKey+'\n'+id.package)+'.json');}
 private read(a:any){const file=this.file(a);if(!existsSync(file))return {schemaVersion:1,...this.identity(a),revision:0,config:emptyCaptureConfig(),catalogs:null,lastApplied:null,history:[],pending:true};const r=JSON.parse(readFileSync(file,'utf8'));if(r.schemaVersion!==1||!this.identity(a).deviceId&&r.serial!==this.identity(a).serial||r.deviceId!==this.identity(a).deviceId||r.package!==a.package||!Number.isSafeInteger(r.revision)||r.revision<1)fail('CAPTURE_STORE_CORRUPT','配置文件损坏；未覆盖已有记录');if(r.catalogs?.methods)r.catalogs={...r.catalogs,methods:r.catalogs.methods.filter((m:any)=>!RETIRED_NATIVE_METHODS.has(m.id))};const projected=pruneRetiredNativeMethods(r.config);if(JSON.stringify(projected)!==JSON.stringify(r.config)){r.config=projected;r.pending=true;}r.config={...r.config,boards:captureBoards(r.config.boards)};return r;}
 private write(a:any,value:any){localEffect(()=>atomicWriteJson(this.file(a),value));}
 private target(a:any){if(!a.session)return null;const target=this.deps.target(a.session);if(!target?.online)fail('TARGET_OFFLINE','所选进程已离线，未执行');assertSessionScope(target);const id=this.identity(a);if(target.package!==a.package||captureDeviceKey(target.deviceBinding)!==id.deviceKey)fail('TARGET_SCOPE_CONFLICT','会话不属于所选设备和应用');return target;}
 private async runtime(a:any,target:any,opts:{includePolicy?:boolean}={}){
  if(!target)return null;await this.deps.verify(target);const ops=target.caps?.ops??[];
  const domain=async(op:string)=>{if(!ops.includes(op))return {supported:false,methods:[],error:'当前 Agent 未声明此能力'};const r=await this.deps.command(a.session,op,{action:'status'});if(r.ok!==true)return {supported:false,methods:[],error:r.error??'状态读取失败'};return {supported:true,...r};};
  const wantPolicy=opts.includePolicy!==false&&ops.includes('capture_policy');
  const [native,java,policy]=await Promise.all([domain('capture_methods'),domain('java_capture'),wantPolicy?this.deps.command(a.session,'capture_policy',{action:'status'}):Promise.resolve({ok:false})]);
  const methods=[...native.methods.map((m:any)=>({...m,authorized:native.authorized===false?false:m.authorized??native.authorized,backend:'native'})),...java.methods.map((m:any)=>({...m,backend:'java'}))];
  const baseId=this.identity(a);
  const identity={session:a.session,pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks,...baseId};
  // Token binds only to target process generation, verified device/package identity, and live hook/policy state.
  // Transport-ephemeral connectionId, connection-derived sessionId (when agentInstanceId exists), and redundant
  // serial are excluded so get/discover/apply stay aligned even after an ADB forward / connection rotation.
  const agentInstanceId=target.route?.kind==='device-runtime'?target.route.target?.agentInstanceId:undefined;
  const tokenIdentity={...(agentInstanceId?{agentInstanceId}:{session:a.session}),pid:target.pid,uid:target.uid,starttimeTicks:target.starttimeTicks,deviceKey:baseId.deviceKey,package:baseId.package};
  const stamp=(d:any)=>({supported:d.supported,catalog:d.catalog,revision:d.revision,on:d.on,authorized:d.authorized,settling:d.settling,methods:d.methods.map((m:any)=>({id:m.id,requested:m.requested,active:m.active,authorized:m.authorized,ownedSlots:m.ownedSlots,changedSlots:m.changedSlots,unreadableSlots:m.unreadableSlots,state:m.state}))});
  return {identity,native,java,policy:policy.policy??'',methods,token:hash(canonical({identity:tokenIdentity,native:stamp(native),java:stamp(java),policy:policy.policy??''}))};
 }
 async status(a:any,observationOnly=false){const record=this.read(a),target=this.target(a),controller=target?.route?.kind==='device-runtime'?runtimeControllerView(a.session):null,required=!!controller&&(!controller.heldByThisHost||controller.unknown||!controller.expiresAt||controller.expiresAt<=Date.now()),runtime=required||observationOnly?null:await this.runtime(a,target),observation=target?.route?.kind==='device-runtime'&&this.deps.observe?await this.deps.observe(target):null,applied=record.appliedBySession?.[a.session]??record.lastApplied;
  const sameGen=!!applied&&!!target&&(applied.session===a.session||!!target.route?.target?.agentInstanceId&&applied.identity?.agentInstanceId===target.route.target.agentInstanceId);
  const configMatches=!!applied&&canonical(applied.config)===canonical(record.config);
  const tokenMatches=!!applied&&!!runtime&&applied.runtimeToken===runtime.token;
  const pending=record.pending||!target||!sameGen||!tokenMatches||!configMatches;
  const pendingReason=!pending?null:!target?'no-online-session':record.intent?.state==='partial'?'partial-apply':record.intent?.state==='failed'?'failed-apply':record.intent?.state==='unknown'?'unknown-apply':!applied||!configMatches?'draft-unapplied':!sameGen?'session-changed':!runtime?'runtime-unobserved':'runtime-changed';
  return {ok:true,...this.identity(a),observation,session:a.session??null,revision:record.revision,config:record.config,history:record.history,lastApplied:applied,lastIntent:record.intent??null,pending,pendingReason,automaticApply:false,foreignOwner:target?this.deps.held(a.session):false,controller:controller?{...controller,required}:null,runtime,catalogs:runtime?{native:runtime.native,java:runtime.java,methods:runtime.methods,historical:false}:record.catalogs?{...record.catalogs,historical:true}:null};}
 async changeBoard(a:any){exact(a.config,['kind','enabled']);const {kind,enabled}=a.config;if(!CAPTURE_BOARDS.includes(kind)||typeof enabled!=='boolean')fail('INVALID_CAPTURE_BOARD','需要明确板块和开关状态');const r=this.read(a),config={...r.config,boards:{...captureBoards(r.config.boards),[kind]:enabled}};return this.change({...a,config},true,kind);}
 async discover(a:any){const target=this.target(a);if(!target)fail('TARGET_REQUIRED','读取 Java 目录需要明确在线进程');await this.deps.verify(target);if(!(target.caps?.ops??[]).includes('java_capture'))fail('UNSUPPORTED_CAPTURE_CONTROL','当前 Agent 不支持 Java 方法目录');if(this.deps.held(a.session))fail('CAPTURE_OWNER_CONFLICT','此进程由已有 Hook 计划持有，请先结束该计划');const r=await this.deps.command(a.session,'java_capture',{action:'discover'});if(r.ok!==true)fail('CAPTURE_DISCOVERY_FAILED',r.error??'目录读取失败');await this.waitSettled(a);return this.status(a);}
 private async waitSettled(a:any){for(let i=0;i<80;i++){const r=await this.deps.command(a.session,'java_capture',{action:'status'});if(!r.ok)fail('CAPTURE_READBACK_FAILED',r.error??'Java 状态读取失败');if(!r.settling)return r;await new Promise(r=>setTimeout(r,75));}throw Object.assign(new Error('Java 状态仍在变更，结果未确认；请只读刷新'),{uncertain:true,code:'CAPTURE_SETTLING_TIMEOUT'});}
 async change(a:any,apply:boolean,board?:CaptureBoard){
  const id=this.identity(a),key=id.deviceKey+'\n'+id.package;if(this.jobs.has(key))fail('CAPTURE_CONTROL_BUSY','此应用正在应用配置，请勿重复提交');this.jobs.add(key);
  let record:any,target:any,stage='preflight',paused=false,wrote=false;const receipts:any[]=[];
  const startedAt=Date.now();let stageStart=startedAt;const timingsMs:Record<string,number>={};
  const enterStage=(next:string)=>{const now=Date.now();timingsMs[stage]=(timingsMs[stage]??0)+(now-stageStart);stage=next;stageStart=now;};
  const finishTimings=()=>{const now=Date.now();timingsMs[stage]=(timingsMs[stage]??0)+(now-stageStart);timingsMs.total=now-startedAt;return timingsMs;};
  const command=async(op:string,args?:any)=>{await this.deps.verify(target);let r:any;
   try{r=await this.deps.command(a.session,op,args);}catch(error){const e=error as any;receipts.push({op,args,error:e.message,code:e.code,uncertain:e.uncertain===true,deviceOperationId:e.deviceOperationId,runtimeOperationId:e.runtimeOperationId,...(typeof e.mayHaveExecuted==='boolean'?{mayHaveExecuted:e.mayHaveExecuted}:{})});throw error;}
   receipts.push({op,args,result:r});if(r.ok!==true)fail('CAPTURE_APPLY_FAILED',`${op}: ${r.error??'目标拒绝操作'}`);return r;};
  try{
   record=this.read(a);
   if(a.expectedRevision===undefined||a.expectedRevision===null)fail('STALE_CAPTURE_CONFIG',`expectedRevision is required (currentRevision=${record.revision}); pass expectedRevision: ${record.revision} (or call capture_controls(action="get") first)`,{currentRevision:record.revision});
   if(a.expectedRevision!==record.revision)fail('STALE_CAPTURE_CONFIG',`配置版本不匹配（expectedRevision=${a.expectedRevision}, currentRevision=${record.revision}）；配置已被其他页面修改，请保留草稿后刷新`,{currentRevision:record.revision});
   target=this.target(a);
   if(apply&&!target)fail('TARGET_REQUIRED','应用配置必须选择明确的在线进程');
   const before=await this.runtime(a,target),catalogs=before?{native:before.native,java:before.java,methods:before.methods,historical:false}:record.catalogs;
   const rawConfig=a.config!==undefined?a.config:a.patch!==undefined?mergeCaptureConfigPatch(record.config,a.patch,catalogs?.methods??[]):apply?record.config:undefined;
   const config=validateCaptureConfig(rawConfig,catalogs?.methods??[],record.config.boards),configured=desiredCaptureMethods(config,catalogs?.methods??[]);
   let desired=configured,modules={...config.modules};const previousApplied=record.appliedBySession?.[a.session]??record.lastApplied;
   if(board&&before){
    const mask=BOARD_MASK[board],otherNative=before.methods.some((m:any)=>m.backend==='native'&&!(m.families&mask)&&captureMethodActive(m));
    if(otherNative&&previousApplied?.runtimeToken!==before.token)fail('CAPTURE_BOARD_UNCONFIRMED_OTHER','其他板块的 Native 状态已变化；请先在设置中核对并应用，未更改采集');
    const chosen=new Set<string>([...configured.chosen].filter(id=>before.methods.some((m:any)=>m.id===id&&(m.families&mask))));
    for(const m of before.methods)if(!(m.families&mask)&&captureMethodActive(m))chosen.add(m.id);
    desired=desiredCaptureMethods(config,before.methods,chosen);
    if(otherNative){const old=previousApplied.modules??previousApplied.config.modules;if(board==='crypto')modules={...old};else if(board==='system')modules.crypto=old.crypto;else{modules.file=old.file;modules.system=old.system;}}
   }
   const previousFlags=new Map<string,string>(String(before?.policy??'').split(',').map((p:string)=>p.split('=') as [string,string]));const flags=CAPTURE_FEATURES.slice(0,7).map(([key],i)=>{const flag='dhsatey'[i];if(board&&featureBoard(key)!==board){const value=previousFlags.get(flag);if(value!=='0'&&value!=='1')fail('CAPTURE_POLICY_UNCONFIRMED','其他板块策略未确认');return flag+'='+value;}return flag+'='+(featureCaptureEnabled(config,key)?'1':'0');}).join(',');

   if(apply){
    if(!before||!a.runtimeToken)fail('STALE_CAPTURE_RUNTIME',`缺少 runtimeToken (currentRevision=${record.revision}${before?.token?`, currentRuntimeToken=${before.token}`:''})；请先调用 capture_controls(action="discover"|"get", session=...) 读取最新的 revision 与 runtimeToken，再在 apply 中传入 expectedRevision 与 runtimeToken`,{currentRevision:record.revision,...(before?.token?{currentRuntimeToken:before.token}:{})});
    if(a.runtimeToken!==before.token)fail('STALE_CAPTURE_RUNTIME',`进程或运行时版本已改变，未执行 (currentRevision=${record.revision}, currentRuntimeToken=${before.token})；请重新调用 capture_controls(action="discover"|"get", session=...) 获取最新 revision 与 runtimeToken 后再 apply`,{currentRevision:record.revision,currentRuntimeToken:before.token});
    if(this.deps.held(a.session))fail('CAPTURE_OWNER_CONFLICT','此进程由已有 Hook 计划持有，不能覆盖其他计划');
    if(!before.native.supported||!(target.caps?.ops??[]).includes('capture_stop')||!(target.caps?.ops??[]).includes('capture_policy'))fail('UNSUPPORTED_CAPTURE_CONTROL','Agent 缺少安全停止/方法配置能力，请升级后重试');
    if([...desired.chosen].some(x=>x.startsWith('java.'))&&(!before.java.supported||!before.java.discovered||before.java.truncated))fail('JAVA_CATALOG_REQUIRED','请先读取完整 Java 方法目录');
    if([...desired.chosen].some(x=>x.startsWith('native.'))&&a.confirmRisk!==true)fail('CAPTURE_CONFIRM_REQUIRED','Native Hook 会改变目标进程，请确认模块范围及开销');
   }
   record={...record,revision:record.revision+1,config,catalogs,pending:true,history:record.revision?[{revision:record.revision,config:record.config,at:Date.now()},...(record.history??[])].slice(0,10):[],intent:apply?{id:randomUUID(),session:a.session,state:'applying',at:Date.now()}:null};this.write(a,record);wrote=true;
   if(!apply)return {ok:true,state:'saved-pending',persisted:true,applied:false,revision:record.revision,automaticApply:false};
   this.deps.ensureDrain(a.session);this.deps.pause(a.session);paused=true;enterStage('drain');const drain=await this.deps.drain(a.session);if(!drain?.ok)fail('CAPTURE_DRAIN_FAILED',drain?.error??'未能确认旧记录已排空');receipts.push({op:'host-drain',result:drain});
   enterStage('stop');const stopReply=await command('capture_stop');this.deps.recordHooks?.(a.session,stopReply);this.deps.clearMemo?.(a.session);if(before.java.supported&&(before.java.on||before.java.settling))await this.waitSettled(a);
   const stopped=await this.runtime(a,target,{includePolicy:false});for(const name of ['native','java']as const)if(before[name].supported&&(stopped![name].catalog!==before[name].catalog||stopped![name].revision!==before[name].revision))fail('STALE_CAPTURE_RUNTIME','停止期间方法目录或选项被其他控制方修改，未继续覆盖',{currentRevision:record.revision,...(stopped?.token?{currentRuntimeToken:stopped.token}:{})});
   enterStage('select');const selected=(methods:any[])=>methods.map((m:any)=>desired.chosen.has(m.id)?'1':'0').join('');
   const ns=await command('capture_methods',{action:'set',catalog:before.native.catalog,revision:before.native.revision,selection:selected(before.native.methods)});
   const js=before.java.supported&&before.java.discovered?await command('java_capture',{action:'set',catalog:before.java.catalog,revision:before.java.revision,selection:selected(before.java.methods)}):null;
   enterStage('policy');const changed=before.policy!==flags?1:0;
   if(changed)await command('capture_policy',{families:flags});
   const policyState=await this.runtime(a,target,{includePolicy:Boolean(changed)});const observedPolicy=changed?policyState!.policy:before.policy;
   if(observedPolicy!==flags||String(Number(ns.revision)+changed)!==policyState!.native.revision||(js&&String(Number(js.revision)+changed)!==policyState!.java.revision))fail('CAPTURE_READBACK_CONFLICT','策略或版本读回不一致，未继续启动');
   enterStage('start');let startReply:any=null;if([...desired.effective].some(id=>id.startsWith('native.'))){startReply=await command('capture_start',{cryptoModule:modules.crypto,fileModule:[...desired.effective].some(id=>before.methods.some((m:any)=>m.id===id&&(m.families&128)))?modules.file:'',sysModule:[...desired.effective].some(id=>before.methods.some((m:any)=>m.id===id&&(m.families&64)))?modules.system:''});this.deps.recordHooks?.(a.session,startReply);}
   if([...desired.effective].some(id=>id.startsWith('java.'))){await command('java_capture',{action:'start'});await this.waitSettled(a);}
   enterStage('readback');const after=await this.runtime(a,target);if(after!.native.revision!==policyState!.native.revision||after!.java.revision!==policyState!.java.revision)fail('CAPTURE_READBACK_CONFLICT','启动期间运行时选项改变，请只读核查');
   // For named native system/file modules, a symbol the module simply does not import (state=not-found,
   // zero slots, no conflict) is marked not-applicable whenever at least one requested method in that
   // family installed cleanly. If zero methods in that family installed, it remains a partial failure.
   const familyHasActive=(bit:number)=>after!.methods.some((m:any)=>m.backend==='native'&&(m.families&bit)&&desired.effective.has(m.id)&&captureMethodActivationKnown(m)&&captureMethodActive(m)&&!(Number(m.changedSlots)>0||Number(m.unreadableSlots)>0));
   const sysModuleNamed=!!modules.system&&familyHasActive(64);
   const fileModuleNamed=!!modules.file&&familyHasActive(128);
   const results=after!.methods.map((m:any)=>{
    const expected=desired.effective.has(m.id),active=captureMethodActive(m),activationKnown=captureMethodActivationKnown(m);
    const conflict=Number(m.changedSlots)>0||Number(m.unreadableSlots)>0||!activationKnown&&Number(m.ownedSlots)>0;
    const notApplicable=expected&&!active&&!conflict&&m.backend==='native'&&m.state==='not-found'&&Number(m.ownedSlots||0)===0&&!m.error&&(((m.families&64)&&sysModuleNamed)||((m.families&128)&&fileModuleNamed));
    return {id:m.id,expected,active,activationKnown,authorized:m.authorized,dependency:desired.dependencies.has(m.id),state:m.state,notApplicable:!!notApplicable,ok:expected?(notApplicable||(activationKnown&&active&&!conflict)):!active&&!conflict,error:m.error||null,retainedPatch:m.patched===true||Number(m.ownedSlots)>0};
   });
   const notApplicable=results.filter(r=>r.notApplicable).map(r=>r.id);
   const activeMethods=results.filter(r=>r.expected&&r.active).map(r=>r.id);
   const totalOwnedSlots=after!.methods.reduce((sum:number,m:any)=>sum+(Number(m.ownedSlots)||0),0);
   const tlsResolvedFromProvider=startReply?.tlsResolvedFromProvider===true;
   const tlsNote=tlsResolvedFromProvider?`${modules.crypto} exports SSL_write/SSL_read; hooked caller importer GOT slots instead of provider self-slots`:undefined;
   const armedSummary={activeCount:activeMethods.length,activeMethods,totalOwnedSlots,tlsActive:activeMethods.some(id=>id==='native.SSL_write'||id==='native.SSL_read'),javaActive:activeMethods.some(id=>id.startsWith('java.'))};
   const finalTimings=finishTimings();
   const complete=results.every(r=>r.ok);record.pending=!complete||[...configured.effective].some(id=>!desired.effective.has(id))||[...desired.effective].some(id=>!configured.effective.has(id));record.intent={...record.intent,state:complete?'applied':'partial',stage,results,receipts,armedSummary,timingsMs:finalTimings,...(notApplicable.length?{notApplicable}:{}),...(tlsResolvedFromProvider?{tlsResolvedFromProvider:true,tlsNote}:{}),at:Date.now()};
   if(complete){const appliedIdentity={...after!.identity,...(target.route?.kind==='device-runtime'&&target.route.target?.agentInstanceId?{agentInstanceId:target.route.target.agentInstanceId}:{})};record.lastApplied={session:a.session,identity:appliedIdentity,config,modules,revision:record.revision,runtimeToken:after!.token,at:Date.now()};record.appliedBySession=Object.fromEntries(Object.entries({...record.appliedBySession,[a.session]:record.lastApplied}).sort(([,x]:any,[,y]:any)=>y.at-x.at).slice(0,32));}this.write(a,record);
   return {ok:complete,state:complete?'applied':'partial',persisted:true,applied:complete,revision:record.revision,results,receipts,runtime:after,armedSummary,timingsMs:finalTimings,automaticApply:false,...(notApplicable.length?{notApplicable}:{}),...(tlsResolvedFromProvider?{tlsResolvedFromProvider:true,tlsNote}:{}),...(!complete?{code:'CAPTURE_PARTIAL_METHODS',error:'some capture methods did not return a confirmed active receipt; inspect per-method results (not auto-retried)'}:{})};
  }catch(e){if(!wrote)throw e;const error=e as any,unknown=error.uncertain===true||['COMMAND_TIMEOUT','TARGET_OFFLINE','DEVICE_ROUTE_EXPIRED'].includes(error.code);const finalTimings=finishTimings();record.pending=true;record.intent={...record.intent,state:unknown?'unknown':'failed',stage,receipts,timingsMs:finalTimings,error:error.message,code:error.code,at:Date.now()};this.write(a,record);return {ok:false,state:record.intent.state,persisted:true,applied:false,revision:record.revision,stage,receipts,timingsMs:finalTimings,error:error.message,code:error.code,automaticRetry:false};}
  finally{if(paused)this.deps.resume(a.session);this.jobs.delete(key);}
 }
 has(serial:string,pkg:string){return existsSync(this.file({serial,package:pkg}));}
}
export function summarizeCaptureReceipts(receipts: any[]) {
  let okCount = 0;
  let failedCount = 0;
  const items = receipts.map((r: any) => {
    const ok = !r?.error && r?.result?.ok !== false;
    if (ok) okCount++; else failedCount++;
    return {
      op: r?.op ?? 'unknown',
      ok,
      ...(r?.code ? { code: r.code } : {}),
      ...(r?.error ? { error: r.error } : {}),
      ...(r?.uncertain === true ? { uncertain: true } : {}),
      ...(r?.deviceOperationId ? { deviceOperationId: r.deviceOperationId } : {}),
      ...(typeof r?.mayHaveExecuted === 'boolean' ? { mayHaveExecuted: r.mayHaveExecuted } : {}),
    };
  });
  return { total: receipts.length, okCount, failedCount, items };
}

export function summarizeCaptureResults(results: any[]) {
  const failed = results.filter((r: any) => !r?.ok);
  const activeIds = results.filter((r: any) => r?.expected && r?.active).map((r: any) => r.id);
  const notApplicableCount = results.filter((r: any) => r?.notApplicable).length;
  return {
    total: results.length,
    okCount: results.length - failed.length,
    activeCount: activeIds.length,
    notApplicableCount,
    failedCount: failed.length,
    activeIds,
    ...(failed.length ? { failed } : {}),
  };
}

export function compactCaptureControlsReply(reply: any): any {
  if (!reply || typeof reply !== 'object' || Array.isArray(reply)) return reply;
  const hasBloat = Boolean(
    reply.runtime ||
    reply.catalogs ||
    Array.isArray(reply.receipts) ||
    Array.isArray(reply.results) ||
    Array.isArray(reply.lastIntent?.receipts) ||
    Array.isArray(reply.lastIntent?.results),
  );
  if (!hasBloat) return reply;

  const {
    runtime,
    catalogs,
    receipts,
    results,
    lastIntent,
    ...rest
  } = reply;

  const methods: any[] = Array.isArray(runtime?.methods)
    ? runtime.methods
    : Array.isArray(catalogs?.methods)
      ? catalogs.methods
      : [];
  const byFeature: Record<string, string[]> = {};
  for (const [key, , bit] of CAPTURE_FEATURES) {
    const ids = methods
      .filter((m: any) => typeof m?.id === 'string' && (Number(m.families) & bit) !== 0)
      .map((m: any) => m.id);
    if (ids.length > 0) byFeature[key] = ids;
  }
  const activeMethodIds = methods.filter((m: any) => captureMethodActive(m)).map((m: any) => m.id);
  const javaCount = methods.filter((m: any) => m?.backend === 'java' || String(m?.id ?? '').startsWith('java.')).length;
  const nativeCount = methods.length - javaCount;
  const catalogSummary = methods.length > 0 || runtime || catalogs ? {
    total: methods.length,
    javaCount,
    nativeCount,
    ...(catalogs?.historical === true && !runtime ? { historical: true } : {}),
    ...(runtime?.native ? { nativeSupported: runtime.native.supported === true, nativeOn: runtime.native.on === true, nativeRevision: runtime.native.revision ?? null } : {}),
    ...(runtime?.java ? { javaSupported: runtime.java.supported === true, javaDiscovered: runtime.java.discovered === true, javaOn: runtime.java.on === true, javaTruncated: runtime.java.truncated === true, javaRevision: runtime.java.revision ?? null } : {}),
    ...(typeof runtime?.policy === 'string' ? { policy: runtime.policy } : {}),
    byFeature,
    activeMethodIds,
  } : null;

  let compactLastIntent = lastIntent;
  if (lastIntent && typeof lastIntent === 'object') {
    const { receipts: liReceipts, results: liResults, ...liRest } = lastIntent;
    compactLastIntent = {
      ...liRest,
      ...(Array.isArray(liResults) ? { resultsSummary: summarizeCaptureResults(liResults) } : {}),
      ...(Array.isArray(liReceipts) ? { receiptsSummary: summarizeCaptureReceipts(liReceipts) } : {}),
    };
  }

  return {
    ...rest,
    ...(typeof runtime?.token === 'string' && runtime.token ? { runtimeToken: runtime.token } : {}),
    ...(compactLastIntent !== undefined ? { lastIntent: compactLastIntent } : {}),
    ...(catalogSummary !== null ? { catalogSummary } : {}),
    ...(Array.isArray(results) ? { resultsSummary: summarizeCaptureResults(results) } : {}),
    ...(Array.isArray(receipts) ? { receiptsSummary: summarizeCaptureReceipts(receipts) } : {}),
    compactNote: 'Full method catalog omitted to keep response bounded; pass verbose:true for complete runtime/catalogs/receipts.',
  };
}

let controller:CaptureControls|undefined;
export function getCaptureControls(){return controller??=new CaptureControls(join(DATA_DIR,'capture-controls'),{target:id=>sessions.get(id),observe:observeCaptureSession,command:sendCmd,verify:verifyAgentBinding,held:id=>getHookPlans().heldSessions().has(id),drain:drainSession,pause:pauseCaptureDrains,resume:resumeCaptureDrains,ensureDrain:id=>startCaptureLoop(id),clearMemo:clearCaptureEchoMemo,recordHooks:recordCaptureHooks});}
export async function captureControlAction(a:any){const c=getCaptureControls();const withSessionTarget=(input:any)=>{const s=input?.session?sessions.get(input.session):undefined;return s?{...input,package:input.package??s.package,deviceId:input.deviceId??s.route?.target?.deviceId,connectionId:input.connectionId??(s.route?.kind==='device-runtime'?s.route.connectionId:undefined),serial:input.serial??s.deviceBinding?.serial}:input;};switch(a.action??'get'){case'get':return c.status(withSessionTarget(a));case'observe':return c.status(withSessionTarget(a),true);case'claim':{await claimRuntimeController(a.session);return c.status(withSessionTarget(a));}case'recover':{const disposition=a.disposition==='cleanup'?'cleanup':'retain';const rec=await recoverRuntimeController(a.session,disposition);const target=withSessionTarget(a);const status=target.package&&(target.deviceId||target.serial)?await c.status(target):{ok:true,session:a.session};return {...status,ok:true,recovery:rec};}case'discover':return c.discover(withSessionTarget(a));case'save':return c.change(withSessionTarget(a),false);case'apply':return c.change(withSessionTarget(a),true);case'board':return c.changeBoard(withSessionTarget(a));default:return fail('INVALID_ACTION','未知的 Hook 管理动作');}}
