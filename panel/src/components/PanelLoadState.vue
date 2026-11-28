<script setup lang="ts">
import {ref,watch,onBeforeUnmount} from 'vue';
const props=defineProps<{loading:boolean;label:string;hasContent?:boolean;rowHeight?:number}>();
const slow=ref(false);let timer:ReturnType<typeof setTimeout>|undefined;
watch(()=>props.loading,loading=>{clearTimeout(timer);slow.value=false;if(loading)timer=setTimeout(()=>{slow.value=true;},2500);},{immediate:true});
onBeforeUnmount(()=>clearTimeout(timer));
</script>

<template>
  <div v-if="loading" class="panel-load-state" :class="{'is-inline':hasContent}" role="status" aria-live="polite" aria-atomic="true">
    <div class="load-message"><span class="load-indicator" aria-hidden="true"></span><span>{{ label }}</span><span v-if="slow" class="load-slow">读取较慢，仍在等待响应</span></div>
    <div v-if="!hasContent" class="load-skeleton" :style="{'--load-row-height':(rowHeight??64)+'px'}" aria-hidden="true">
      <div v-for="n in 6" :key="n" class="load-skeleton-row"><i></i><i></i><i></i><i></i></div>
    </div>
  </div>
</template>

<style scoped>
.panel-load-state{padding:20px 22px;color:var(--muted);font-size:12px}.load-message{display:flex;align-items:center;flex-wrap:wrap;gap:9px;min-height:22px}.load-indicator{width:12px;height:12px;border:2px solid var(--line);border-top-color:var(--ink-2);border-radius:50%;animation:load-turn .9s linear infinite}.load-slow{color:var(--ink-2)}.load-skeleton{margin-top:16px}.load-skeleton-row{height:var(--load-row-height);display:grid;grid-template-columns:44px minmax(70px,.9fr) minmax(100px,2fr) minmax(60px,.7fr);align-items:center;gap:22px;border-bottom:1px solid var(--line-soft)}.load-skeleton-row i{height:8px;border-radius:3px;background:var(--line);opacity:.65;animation:load-pulse 1.6s ease-in-out infinite}.load-skeleton-row:nth-child(even) i:nth-child(3){width:72%}.is-inline{padding:7px 22px;background:var(--surface-2);border-bottom:1px solid var(--line-soft)}@keyframes load-turn{to{transform:rotate(360deg)}}@keyframes load-pulse{50%{opacity:.3}}@media(prefers-reduced-motion:reduce){.load-indicator,.load-skeleton-row i{animation:none}}@media(max-width:600px){.panel-load-state{padding-inline:14px}.load-skeleton-row{grid-template-columns:34px 70px 1fr;gap:14px}.load-skeleton-row i:last-child{display:none}}
</style>
