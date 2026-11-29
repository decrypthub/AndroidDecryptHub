<script setup lang="ts">
import {computed,ref,watch,onScopeDispose} from 'vue';
import {store,appSessions,selectedSerial,selectedIdentity,selectedStorageKey,matchesSelectedDevice,toast} from '../store';
import {getCaptureControls,type CaptureControlsView} from '../api';
import {setBoardCapture} from '../board_capture';
import {BOARD_LABEL,type CaptureBoard} from '../../../shared/capture_boards';
import {captureObservationView} from '../capture_observation';
const props=defineProps<{kind:CaptureBoard}>();
const views=ref<CaptureControlsView[]>([]),loading=ref(false),busy=ref(false),error=ref('');let request=0,disposed=false;
const connectionLost=computed(()=>{const d=store.devices.find(d=>d.key===store.selectedDeviceKey);return !!d?.deviceId&&(d.online===false||d.rpc===false);});
const ids=computed(()=>connectionLost.value?[]:[...new Set(appSessions.value.filter(s=>s.online&&s.package===store.chosenPkg&&matchesSelectedDevice(s.deviceBinding)).map(s=>s.sessionId))].sort());
const identity=()=>selectedStorageKey()+'\n'+(selectedIdentity().connectionId??'')+'\n'+store.chosenPkg+'\n'+props.kind+'\n'+ids.value.join(',');
const clock=ref(Date.now());
const state=computed(()=>captureObservationView(views.value,props.kind,connectionLost.value,clock.value));
const disabled=computed(()=>loading.value||busy.value||!ids.value.length||!state.value.writable||views.value.some(v=>v.foreignOwner));
const hint=computed(()=>error.value||(connectionLost.value?'连接已断开；':'')+[state.value.label,state.value.authorityLabel,state.value.operation,'仅读取采集快照；不会自动接管、续租或重放写入'].join('；'));
async function load(){const key=identity(),n=++request,serial=selectedSerial(),pkg=store.chosenPkg,sessions=[...ids.value];loading.value=false;error.value='';if(!selectedStorageKey()||!pkg||!sessions.length)return;loading.value=true;try{const result=await Promise.all(sessions.map(id=>getCaptureControls(serial,pkg,id,selectedIdentity(),true)));if(!disposed&&n===request&&key===identity())views.value=result;}catch(e){if(n===request)error.value=(e as Error).message;}finally{if(n===request)loading.value=false;}}
async function toggle(enabled:boolean){if(disabled.value)return;const target={...selectedIdentity(),serial:selectedSerial(),package:store.chosenPkg,kind:props.kind,sessions:[...ids.value]},key=identity();busy.value=true;error.value='';try{await setBoardCapture(target,enabled);toast(target.package+' 的'+BOARD_LABEL[target.kind]+'采集已'+(enabled?'开启':'停止'));}catch(e){error.value=(e as Error).message;toast('采集状态未全部确认：'+error.value);}finally{if(!disposed&&key===identity())await load();busy.value=false;}}
watch(()=>identity(),()=>{if(!connectionLost.value)views.value=[];void load();},{immediate:true});watch(()=>store.settingsOpen,open=>{if(!open&&!busy.value)void load();});watch(()=>store.wsState,s=>{if(s==='live'&&!busy.value)void load();});const timer=setInterval(()=>{clock.value=Date.now();if(!disposed&&!busy.value&&!loading.value&&!connectionLost.value)void load();},2000);(timer as any).unref?.();onScopeDispose(()=>{disposed=true;request++;clearInterval(timer);});
</script>
<template><n-tooltip trigger="hover"><template #trigger><div class="board-capture-control"><div class="board-capture-facts" role="status"><span class="board-capture-label">{{ busy?'正在更新采集状态…':loading&&!views.length?'正在读取采集快照…':state.label }}</span><span class="board-capture-authority">{{ state.authorityLabel }}</span><span class="board-capture-operation">{{ state.operation }}</span></div><n-switch :value="state.checked" :loading="busy||loading&&!views.length" :disabled="disabled" :aria-label="BOARD_LABEL[kind]+'采集总开关'" @update:value="toggle" /></div></template>{{ hint }}</n-tooltip></template>
<style scoped>.board-capture-control{display:flex;align-items:center;gap:9px;white-space:nowrap}.board-capture-facts{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px;font-size:12px;color:var(--muted)}.board-capture-authority,.board-capture-operation{font-size:11px}.board-capture-authority{color:var(--text-secondary,var(--muted))}@media(max-width:760px){.board-capture-facts{max-width:210px;justify-content:flex-end}.board-capture-operation{font-size:10px}}</style>
