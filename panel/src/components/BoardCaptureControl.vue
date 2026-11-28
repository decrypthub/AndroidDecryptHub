<script setup lang="ts">
import {computed,ref,watch,onBeforeUnmount} from 'vue';
import {store,appSessions,selectedSerial,selectedIdentity,selectedStorageKey,matchesSelectedDevice,toast} from '../store';
import {getCaptureControls,type CaptureControlsView} from '../api';
import {setBoardCapture} from '../board_capture';
import {BOARD_LABEL,boardCaptureState,type CaptureBoard} from '../../../shared/capture_boards';
const props=defineProps<{kind:CaptureBoard}>();
const views=ref<CaptureControlsView[]>([]),loading=ref(false),busy=ref(false),error=ref('');let request=0,disposed=false;
const connectionLost=computed(()=>{const d=store.devices.find(d=>d.key===store.selectedDeviceKey);return !!d?.deviceId&&(d.online===false||d.rpc===false);});
const ids=computed(()=>connectionLost.value?[]:[...new Set(appSessions.value.filter(s=>s.online&&s.package===store.chosenPkg&&matchesSelectedDevice(s.deviceBinding)).map(s=>s.sessionId))].sort());
const identity=()=>selectedStorageKey()+'\n'+(selectedIdentity().connectionId??'')+'\n'+store.chosenPkg+'\n'+props.kind+'\n'+ids.value.join(',');
const unconfirmed=computed(()=>!connectionLost.value&&ids.value.length>0&&(!views.value.length||views.value.some(v=>!v.runtime)));
const state=computed(()=>({...boardCaptureState(connectionLost.value?[]:views.value,props.kind),...(unconfirmed.value?{uncertain:true}:{} )}));
const disabled=computed(()=>loading.value||busy.value||!ids.value.length||!views.value.length||state.value.uncertain||views.value.some(v=>v.foreignOwner||v.lastIntent?.state==='unknown'||(v.control as any)?.uncertainOperations?.length));
const hint=computed(()=>connectionLost.value?'连接已断开，请在设备窗口显式选择已连接项；不会自动切换或恢复采集':error.value||(!ids.value.length?'连接当前 APP 后可控制本板块采集':unconfirmed.value?'尚未取得当前进程的运行时控制权，采集状态未确认；请在设置中核查':views.value.some(v=>v.foreignOwner)?'此 APP 有进程由其他 Hook 计划控制':state.value.uncertain?'运行状态待确认，请先在设置中核查':'只控制当前设备、APP 的'+BOARD_LABEL[props.kind]+'采集，细分选择保留'));
async function load(){const key=identity(),n=++request,serial=selectedSerial(),pkg=store.chosenPkg,sessions=[...ids.value];views.value=[];loading.value=false;error.value='';if(!selectedStorageKey()||!pkg||!sessions.length)return;loading.value=true;try{const result=await Promise.all(sessions.map(id=>getCaptureControls(serial,pkg,id,selectedIdentity())));if(!disposed&&n===request&&key===identity())views.value=result;}catch(e){if(n===request)error.value=(e as Error).message;}finally{if(n===request)loading.value=false;}}
async function toggle(enabled:boolean){if(disabled.value)return;const target={...selectedIdentity(),serial:selectedSerial(),package:store.chosenPkg,kind:props.kind,sessions:[...ids.value]},key=identity();busy.value=true;error.value='';try{await setBoardCapture(target,enabled);toast(target.package+' 的'+BOARD_LABEL[target.kind]+'采集已'+(enabled?'开启':'停止'));}catch(e){error.value=(e as Error).message;toast('采集状态未全部确认：'+error.value);}finally{if(!disposed&&key===identity())await load();busy.value=false;}}
watch(()=>identity(),()=>void load(),{immediate:true});watch(()=>store.settingsOpen,open=>{if(!open&&!busy.value)void load();});watch(()=>store.wsState,s=>{if(s==='live'&&!busy.value)void load();});onBeforeUnmount(()=>{disposed=true;request++;});
</script>
<template><n-tooltip trigger="hover"><template #trigger><div class="board-capture-control"><span class="board-capture-label" role="status">{{ connectionLost?'连接已断开':busy?'正在更新采集状态…':loading?'正在确认采集状态…':state.uncertain?'状态未确认':state.partial?'部分采集':state.checked?'采集中':'未采集' }}</span><n-switch :value="state.checked" :loading="busy||loading" :disabled="disabled" :aria-label="BOARD_LABEL[kind]+'采集总开关'" @update:value="toggle" /></div></template>{{ hint }}</n-tooltip></template>
<style scoped>.board-capture-control{display:flex;align-items:center;gap:9px;white-space:nowrap}.board-capture-label{font-size:12px;color:var(--muted)}@media(max-width:600px){.board-capture-label{display:none}}</style>
