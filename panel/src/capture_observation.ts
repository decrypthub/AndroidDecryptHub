import {BOARD_MASK,type CaptureBoard} from '../../shared/capture_boards';
import type {CaptureControlsView} from './api';
/** Display three independent facts. Neither a state match nor a missing receipt settles an operation. */
export function captureObservationView(views:CaptureControlsView[],board:CaptureBoard,disconnected=false,now=Date.now()){
 const rows=views.map(v=>v.observation),mask=BOARD_MASK[board];
 const historical=disconnected||rows.some(o=>o?.freshness==='historical'||o?.receivedAt!==undefined&&now-o.receivedAt+(o.ageMs??0)>5000);
 const known=rows.length>0&&rows.every(o=>o?.snapshot?.switches);
 const changing=rows.some(o=>o?.snapshot?.changing);
 const active=rows.map(o=>Object.values(o?.snapshot?.switches??{}).some(d=>!!(d.activeFamilies&mask)));
 const uncertain=!known||rows.some(o=>Object.values(o?.snapshot?.switches??{}).some(d=>!!(d.uncertainFamilies&mask)));
 const checked=active.some(Boolean),partial=checked&&(active.some(v=>!v)||uncertain);
 const authority=disconnected||historical?'readonly':rows.length&&rows.every(o=>o?.authority==='owned')?'owned':rows.some(o=>o?.authority==='readonly-other')?'readonly-other':'readonly';
 const operationUnknown=views.some(v=>v.lastIntent?.state==='unknown'||(v.control as any)?.uncertainOperations?.length);
 const operation=operationUnknown?'上次操作：未知':views.some(v=>v.lastIntent)?'上次操作：'+(views.every(v=>!v.lastIntent||v.lastIntent.state==='applied')?'已确认':views.find(v=>v.lastIntent?.state!=='applied')?.lastIntent?.state==='failed'?'失败':'未全部确认'):'上次操作：无记录';
 const status=!known?'采集实况不可用':changing?'采集变更中':uncertain?'采集覆盖待核查':partial?'部分进程采集中':checked?'采集中':'未采集';
 return {checked,partial,uncertain,changing,historical,authority,operation,operationUnknown,
  label:(historical?'历史 · ':'')+status,authorityLabel:authority==='owned'?'可控制':authority==='readonly-other'?'只读，其他控制者持有':'只读',
  writable:known&&!historical&&!changing&&!uncertain&&authority==='owned'&&!operationUnknown};
}
