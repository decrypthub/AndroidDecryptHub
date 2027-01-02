import {join} from 'node:path';
import {DATA_DIR} from "./host_environment.ts";
import {settings} from "./host_settings.ts";
import {HookPlans,validatePlan,validateEarlyPlan,summarizeEarlyReceipt,legacyPlan,hookPlanSchemaDoc,canonical,type PlanTool} from './hook_plans.ts';
import {getDevices} from './device_host.ts';
import {OperationError} from './execution_context.ts';
import {getOperations} from './operation_host.ts';
import {sessions} from './session_store.ts';
import {readScopeFile} from './scope_list.ts';
let library:HookPlans|undefined;
export const getHookPlans=()=>library??=new HookPlans(join(DATA_DIR,'hook-plans'));
type Lookup=(name:string)=>PlanTool|undefined;
export async function hookPlanAction(a:any,lookup:Lookup){
  const plans=getHookPlans();
  switch(a.action||'list'){
    case 'list':return plans.list();
    case 'schema':return hookPlanSchemaDoc();
    case 'get':return plans.get(a.digest);
    case 'validate':return {ok:true,plan:validatePlan(a.plan,lookup),applied:false};
    case 'put':return plans.put(a.plan,a.expectedLibraryRevision,lookup);
    case 'import-legacy':{
      let scopeDoc=a.scope;
      if(scopeDoc===undefined||scopeDoc===null){
        try{
          if(a.deviceId)scopeDoc=await getDevices().call({...a,method:'scope.get',params:{}});
          else{const live=await readScopeFile();if(!live.error)scopeDoc=live;}
        }catch{/* let legacyPlan report clear missing-scope diagnostics */}
      }
      return plans.put(legacyPlan(scopeDoc,a.settings||structuredClone(settings),a.package,a.id),a.expectedLibraryRevision,lookup);
    }
    case 'preflight':return plans.preflight(a.digest,a.session,lookup);
    case 'apply':return plans.apply(a.digest,a.session,lookup);
    case 'run':return {ok:true,run:plans.run(a.runId),operation:getOperations().getOperation(a.runId),recordedStateIsHistorical:true};
    case 'observe':return {...await plans.observe(a.runId,lookup),operation:getOperations().getOperation(a.runId)};
    case 'undo':if(plans.run(a.runId).session!==a.session)throw new OperationError('PLAN_TARGET_MISMATCH','undo must name the original session');return plans.undo(a.runId,lookup);
    case 'early-prepare':{
      const res=await getDevices().call({...a,method:'early.prepare',params:{package:a.package}});
      const inner=res?.result??res;
      const warnings:string[]=[];
      if(inner?.migrationRequired===true)warnings.push('migration required before early-stage: run hook_plans(action="migration-preview" -> "migration-apply") first');
      warnings.push('early plans execute at post-specialize before Java System.loadLibrary(); only already-mapped system libraries have GOT slots at that phase');
      return {...res,warnings};
    }
    case 'early-status':{
      const res=await getDevices().call({...a,method:'early.status',params:{package:a.package}});
      const inner=res?.result??res;
      const entry=inner?.entry??null;
      const pkg=String(a.package||'');
      const matching=[...sessions.values()].filter(s=>s.package===pkg&&s.earlyPlan).sort((x,y)=>(y.lastSeen||0)-(x.lastSeen||0));
      const matched=matching.find(s=>entry?.deploymentId&&s.earlyPlan?.deploymentId===entry.deploymentId)||matching.find(s=>entry?.digest&&s.earlyPlan?.digest===entry.digest)||matching[0];
      const receipt=matched?summarizeEarlyReceipt(matched.earlyPlan):null;
      let consumptionStatus:'none'|'revoked'|'expired'|'never-consumed'|'consumed-none-installed'|'applied'='none';
      if(!entry)consumptionStatus='none';
      else if(entry.state==='revoked')consumptionStatus='revoked';
      else if(entry.state==='expired')consumptionStatus='expired';
      else if(!receipt)consumptionStatus='never-consumed';
      else if(receipt.state==='applied'&&receipt.confirmed>0&&receipt.installed>0)consumptionStatus='applied';
      else consumptionStatus='consumed-none-installed';
      return {...res,consumptionStatus,earlyReceipt:receipt,receiptSession:matched?.sessionId??null};
    }
    case 'early-stage':{
      const {plan}=plans.get(a.digest);validatePlan(plan,lookup);
      const {warnings}=validateEarlyPlan(plan);
      const res=await getDevices().call({...a,method:'early.stage',params:{plan,canonicalPlan:canonical(plan),digest:a.digest,binding:a.binding,expiresAt:a.expiresAt,offline:a.offline,expectedCacheRevision:a.expectedCacheRevision}});
      return {...res,warnings};
    }
    case 'early-revoke':return getDevices().call({...a,method:'early.revoke',params:{package:a.package,deploymentId:a.deploymentId,expectedCacheRevision:a.expectedCacheRevision}});
    case 'migration-preview':return getDevices().call({...a,method:'hooks.migration.preview',params:{package:a.package}});
    case 'migration-apply':return getDevices().call({...a,method:'hooks.migration.apply',params:{package:a.package,scopeRevision:a.scopeRevision,planDigest:a.digest}});
    case 'migration-rollback':return getDevices().call({...a,method:'hooks.migration.rollback',params:{migrationId:a.migrationId,scopeRevision:a.scopeRevision}});
    default:throw new OperationError('INVALID_ACTION',`unknown hook plan action "${String(a.action??'')}"; allowed actions: schema, list, get, validate, put, import-legacy, preflight, apply, run, observe, undo, early-prepare, early-status, early-stage, early-revoke, migration-preview, migration-apply, migration-rollback (plans are immutable content-addressed digests)`);
  }
}
