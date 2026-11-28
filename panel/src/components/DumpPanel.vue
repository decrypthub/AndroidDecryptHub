<script setup lang="ts">
import { computed, ref, watch, onMounted, onUnmounted } from 'vue';
import { store, liveSession, selectedIdentity } from '../store';
import { unpackRun, unpackInventory, unpackHistory, getDumpEvents, unpackPullSo, unpackDumpSoOne, dumpDownloadUrl, moduleWatch } from '../api';
import type { ApiScope, ModuleLoadRec } from '../api';
import { unpackFeedback } from '../unpack_feedback';
import { fmtSize, fmtTime } from '../capview';
import MemoryMaps from './MemoryMaps.vue';
import { NTabs, NTab, NCollapse, NCollapseItem, NAlert } from 'naive-ui';
import { SearchOutline, RefreshOutline, DownloadOutline, CodeSlashOutline } from '@vicons/ionicons5';

// 三块内容是一件事的三个面：脱壳产物、模块（SO）、地址空间。
// 共享工作区；二级导航不再重复占用左侧栏，长列表在各自内容区滚动。
const section = ref<'unpack' | 'so' | 'mem'>('unpack');
const soTab = ref<'loaded' | 'pkg'>('loaded');
const status = ref('');
const running = ref(false);
const statusKind = ref<'info' | 'success' | 'partial' | 'error' | 'unknown'>('info');
const statusDetails = ref<string[]>([]);
interface UnpackTarget { key: string; package: string; scope: ApiScope }
const restartTarget = ref<UnpackTarget | null>(null);
function targetKey() {
  const scope = selectedIdentity();
  return JSON.stringify([scope.deviceId || '', scope.connectionId || '', scope.serial || '', store.chosenPkg]);
}
function snapshotTarget(): UnpackTarget {
  return { key: targetKey(), package: store.chosenPkg, scope: { ...selectedIdentity(), package: store.chosenPkg } };
}

interface SoItem { name?: string; path?: string; base?: string; size?: number; savedSize?: number; sha256?: string }
const loaded = ref<SoItem[]>([]);
const packaged = ref<SoItem[]>([]);
const invError = ref('');
const records = ref<Array<Record<string, unknown>>>([]);
const history = ref<Array<Record<string, unknown>>>([]);
const invMs = ref(0);
const recordQuery = ref('');
const recordKind = ref('all');
const soQuery = ref('');
const soStatus = ref('');
const soBusy = ref(false);
const soStatusKind = ref<'info' | 'success' | 'error' | 'unknown'>('info');
const soExport = ref<{ sha256: string; name: string; size?: number } | null>(null);
const soExports = ref<Record<string, { sha256: string; savedSize?: number }>>({});
const soExportKey = (item: SoItem, source = soTab.value) => `${source}:${source === 'loaded' ? item.base : item.path}`;
const filteredSo = computed(() => {
  const query = soQuery.value.trim().toLowerCase();
  const rows = (soTab.value === 'loaded' ? loaded.value : packaged.value).map(m => ({ ...m, ...soExports.value[soExportKey(m)] }));
  return query ? rows.filter(m => `${m.name ?? ''} ${m.path ?? ''} ${m.base ?? ''}`.toLowerCase().includes(query)) : rows;
});

// ---- so 加载监视（dlopen / android_dlopen_ext） ----
const watching = ref(false);
const watchInstalled = ref(false);
const watchBusy = ref(false);
const loadEvents = ref<ModuleLoadRec[]>([]);

async function refreshWatch() {
  if (!sid.value) { watching.value = false; loadEvents.value = []; return; }
  try {
    const [st, li] = await Promise.all([
      moduleWatch(sid.value, 'status'),
      moduleWatch(sid.value, 'list', 200),
    ]);
    watching.value = st.watching === true;
    watchInstalled.value = st.installed === true;
    const mods = (li.modules ?? []).filter(m => !m.unparsed);
    mods.sort((a, b) => (b.at ?? 0) - (a.at ?? 0));
    loadEvents.value = mods;
  } catch { /* 保旧 */ }
}
async function toggleWatch() {
  if (!sid.value || watchBusy.value) return;
  watchBusy.value = true;
  try {
    const r = await moduleWatch(sid.value, watching.value ? 'stop' : 'start');
    if (r.error) soStatus.value = `监视失败：${r.error}`;
    watching.value = r.watching === true;
    watchInstalled.value = r.installed === true;
    void refreshWatch();
  } catch { soStatus.value = '监视请求失败。'; }
  watchBusy.value = false;
}

const sid = computed(() => liveSession.value?.sessionId ?? '');
function soTargetKey() { return `${targetKey()}\n${sid.value}`; }

async function refreshInventory() {
  const key = targetKey();
  if (!sid.value) { loaded.value = []; packaged.value = []; invError.value = '没有在线会话。'; return; }
  const t0 = performance.now();
  try {
    const r = await unpackInventory(sid.value);
    if (key !== targetKey()) return;
    invMs.value = performance.now() - t0;
    if (r.error) { invError.value = r.error; return; }
    loaded.value = r.loaded ?? [];
    packaged.value = r.packaged ?? [];
    invError.value = '';
  } catch {
    if (key === targetKey()) invError.value = 'SO 清单读取失败。';
  }
}
async function refreshRecords() {
  if (!store.chosenPkg) { records.value = []; history.value = []; return; }
  const key = targetKey(), pkg = store.chosenPkg;
  try {
    const [ev, hi] = await Promise.all([getDumpEvents(pkg), unpackHistory(pkg)]);
    if (key !== targetKey()) return;
    records.value = (ev.events ?? ev.items ?? []).map(e => ((e as { data?: Record<string, unknown> }).data ?? e));
    history.value = hi.runs ?? hi.records ?? hi.items ?? [];
  } catch { /* 保旧 */ }
}

// ---- 脱壳记录：run 与独立转储产物合并成可下载行 ----
interface RecRow {
  key: string; at: number; kind: string; label: string; sub?: string;
  size?: number; sha?: string; name?: string;
}
interface UnpackRunFile { sha256?: string; name?: string; size?: number; carrier?: boolean }
interface UnpackRun {
  runId?: string; capturedAt?: number; dexCount?: number; size?: number; processes?: number;
  bundleSha256?: string; files?: UnpackRunFile[];
}
const base = (p?: string) => (p ?? '').split(/[\\/]/).pop() ?? '';

const recRows = computed<RecRow[]>(() => {
  const rows: RecRow[] = [];
  const inRuns = new Set<string>();
  for (const r of history.value as unknown as UnpackRun[]) {
    const runId = r.runId ?? '';
    const at = r.capturedAt ?? 0;
    const files = r.files ?? [];
    for (const f of files) if (f.sha256) inRuns.add(f.sha256);
    if (r.bundleSha256) {
      inRuns.add(r.bundleSha256);
      const names = files.map(f => base(f.name)).filter(Boolean);
      rows.push({
        key: `run_${runId}`, at, kind: '脱壳包',
        label: `${r.dexCount ?? files.length} 个 DEX${r.processes ? ` · ${r.processes} 进程` : ''}`,
        sub: names.length ? `${names.slice(0, 2).join('、')}${names.length > 2 ? ` 等 ${names.length} 个文件` : ''}` : undefined,
        size: r.size, sha: r.bundleSha256,
        name: `${store.chosenPkg || 'unpack'}-${runId}-bundle.zip`,
      });
    } else {
      for (const f of files) {
        rows.push({
          key: `runf_${f.sha256}`, at, kind: 'DEX',
          label: base(f.name) || `${(f.sha256 ?? '').slice(0, 8)}.dex`,
          sub: runId ? `脱壳 ${runId}` : undefined,
          size: f.size, sha: f.sha256, name: base(f.name) || undefined,
        });
      }
    }
  }
  for (const r of records.value) {
    const sha = String(r.sha256 ?? '');
    const tag = String(r.tag ?? '');
    if (!sha || inRuns.has(sha) || tag === 'unpack-dex' || tag === 'unpack-bundle') continue;
    const kind = String(r.kind ?? '');
    const path = String(r.path ?? '');
    const size = Number(r.size) || undefined;
    // 面板的「转储」带 tag=panel，所以它的产物记成「内存」并把地址放进副标题；
    // 模型的 memory_dump 带 tag=mcp，走下面的一般分支（不同来源不混成一类）。
    if (tag === 'panel') {
      const addr = String(r.addr ?? '').replace(/^0x/i, '');
      rows.push({
        key: `ev_${sha}_${Number(r.capturedAt ?? r.ts ?? 0) || 0}`, at: Number(r.capturedAt ?? r.ts ?? 0) || 0, kind: '内存',
        label: `内存转储 ${size ? fmtSize(size) : ''}`.trim() + (addr ? ` @ 0x${addr}` : ''),
        sub: base(path).replace(/\.bin$/i, '') || undefined,
        size, sha, name: base(path) ? `${base(path).replace(/\.bin$/, '')}-${sha.slice(0, 8)}.bin` : undefined,
      });
      continue;
    }
    const label = String(r.note ?? '') || base(path) || `${sha.slice(0, 8)}`;
    rows.push({
      key: `ev_${sha}_${Number(r.capturedAt ?? r.ts ?? 0) || 0}`, at: Number(r.capturedAt ?? r.ts ?? 0) || 0,
      kind: kind === 'so' ? 'SO' : kind === 'dex' ? 'DEX' : kind === 'zip' ? 'ZIP' : (kind || '转储').toUpperCase(),
      label, size, sha,
      name: `${sha.slice(0, 12)}.${kind || 'bin'}`,
    });
  }
  rows.sort((a, b) => b.at - a.at);
  return rows;
});

const filteredRecords = computed(() => {
  const query = recordQuery.value.trim().toLowerCase();
  return recRows.value.filter(r => (recordKind.value === 'all' || r.kind === recordKind.value)
    && (!query || `${r.label} ${r.sub ?? ''} ${r.sha ?? ''}`.toLowerCase().includes(query)));
});
const recordKinds = computed(() => [{ label: '全部类型', value: 'all' },
  ...[...new Set(recRows.value.map(r => r.kind))].map(kind => ({ label: kind, value: kind }))]);

async function run(forceRestart = false, target = snapshotTarget()) {
  if (!target.package || running.value || statusKind.value === 'unknown') return;
  if (target.key !== targetKey()) return;
  running.value = true;
  restartTarget.value = null;
  statusDetails.value = [];
  statusKind.value = 'info';
  status.value = forceRestart === true ? `正在重启 ${target.package} 并导出 DEX…` : '正在导出 DEX，请等待执行回执…';
  try {
    const r = await unpackRun(target.package, forceRestart === true ? { forceRestart: true } : {}, target.scope);
    if (target.key !== targetKey()) return;
    const feedback = unpackFeedback(r);
    status.value = feedback.message;
    statusKind.value = feedback.kind;
    statusDetails.value = feedback.details;
    if (feedback.restartAllowed && (!r.package || r.package === target.package)) restartTarget.value = target;
    await refreshRecords();
  } catch (error) {
    if (target.key !== targetKey()) return;
    statusKind.value = 'unknown';
    status.value = '脱壳请求未确认，请先核对记录，勿重复提交。';
    statusDetails.value = [error instanceof Error ? error.message : String(error)];
  } finally {
    running.value = false;
  }
}
async function restartAndRun() {
  const target = restartTarget.value;
  if (!target || running.value || target.key !== targetKey()) return;
  if (!window.confirm(`将终止并重新打开当前设备上 ${target.package} 的所有进程，再导出 DEX。此 APP 当前运行状态与 Hook 会丢失；不会重启其他 APP。是否继续？`)) return;
  if (target.key !== targetKey()) return;
  await run(true, target);
}
async function pullSo(item: SoItem) {
  if (!item.path || soBusy.value || soStatusKind.value === 'unknown') return;
  const key = soTargetKey(), pkg = store.chosenPkg;
  soBusy.value = true; soExport.value = null; soStatusKind.value = 'info';
  soStatus.value = `正在提取 ${item.name || item.path}…`;
  try {
    const r = await unpackPullSo(pkg, item.path) as SoExportReply;
    if (key !== soTargetKey()) return;
    acceptSoExport(r, item, 'pkg');
  } catch (e) { if (key === soTargetKey()) { soStatusKind.value = 'unknown'; soStatus.value = `提取请求未确认：${e instanceof Error ? e.message : String(e)}；请核对原操作，勿重复提交。`; } }
  finally { soBusy.value = false; }
}
async function dumpOne(item: SoItem) {
  if (!item.name || !item.base || !sid.value || soBusy.value || soStatusKind.value === 'unknown') return;
  const key = soTargetKey(), session = sid.value;
  soBusy.value = true; soExport.value = null; soStatusKind.value = 'info';
  soStatus.value = `正在转储 ${item.name}…`;
  try {
    const r = await unpackDumpSoOne(session, item.base, item.name) as SoExportReply;
    if (key !== soTargetKey()) return;
    acceptSoExport(r, item, 'loaded');
  } catch (e) { if (key === soTargetKey()) { soStatusKind.value = 'unknown'; soStatus.value = `转储请求未确认：${e instanceof Error ? e.message : String(e)}；请核对原操作，勿重复提交。`; } }
  finally { soBusy.value = false; }
}
interface SoExportReply { saved?: boolean; sha256?: string; size?: number; error?: string; code?: string; _operation?: { state?: string } }
function acceptSoExport(r: SoExportReply, item: SoItem, source: 'pkg' | 'loaded') {
  if (r._operation?.state === 'unknown' || r.code === 'UNKNOWN_EXECUTION') { soStatusKind.value = 'unknown'; soStatus.value = 'SO 导出结果未确认，请核对原操作，勿重复提交。'; return; }
  if (r.saved === true && /^[a-f0-9]{64}$/i.test(r.sha256 ?? '')) {
    const name = item.name || base(item.path) || 'module.so';
    soExport.value = { sha256: r.sha256!, name, size: r.size };
    soExports.value = { ...soExports.value, [soExportKey(item, source)]: { sha256: r.sha256!, savedSize: r.size } };
    soStatusKind.value = 'success'; soStatus.value = `已${source === 'pkg' ? '提取' : '转储'} ${name}`;
    void refreshInventory(); void refreshRecords();
  } else {
    const unknown = r._operation?.state === 'unknown' || r.code === 'UNKNOWN_EXECUTION' || r.saved !== false && !r.error;
    soStatusKind.value = unknown ? 'unknown' : 'error';
    soStatus.value = unknown ? 'SO 导出结果未确认，请核对原操作，勿重复提交。' : `SO 导出失败：${r.error || r.code || '未返回有效产物'}`;
  }
}

function onDumpNew(ev?: Event) {
  void refreshRecords(); void refreshInventory();
  // Notifications refresh the scoped history; only this request's receipt may settle its state.
}
let poll = 0;
onMounted(() => {
  void refreshRecords(); void refreshInventory(); void refreshWatch();
  window.addEventListener('adh:dump-new', onDumpNew);
  window.addEventListener('adh:unpack-done', onDumpNew);
  poll = window.setInterval(() => {
    // 内存映射有自己的刷新按钮和一张会变的表，别让 10s 轮询去动它
    if (section.value === 'mem') return;
    void refreshInventory();
    if (watching.value) void refreshWatch();
  }, 10000);
});
onUnmounted(() => {
  window.removeEventListener('adh:dump-new', onDumpNew);
  window.removeEventListener('adh:unpack-done', onDumpNew);
  clearInterval(poll);
});
watch(() => targetKey(), () => {
  recordQuery.value = ''; recordKind.value = 'all'; soQuery.value = ''; soStatus.value = ''; soStatusKind.value = 'info'; soExport.value = null; soExports.value = {};
  restartTarget.value = null; statusDetails.value = []; statusKind.value = 'info';
  status.value = running.value ? '原目标的脱壳请求仍在进行，切换不会自动取消；结果保留在原 APP 记录中。' : '';
  records.value = []; history.value = [];
  void refreshRecords(); void refreshInventory();
});
watch(sid, () => { soExports.value = {}; soExport.value = null; soStatus.value = ''; soStatusKind.value = 'info'; void refreshInventory(); void refreshWatch(); });
const paneEl = ref<HTMLElement | null>(null);
watch(section, (s) => {
  // 三段内容高低差很大（记录表可以很长，内存表有滚动区）：切段后回到顶部，
  // 否则从记录页底部切过去会直接落在空白处。
  if (paneEl.value) paneEl.value.scrollTop = 0;
  if (s === 'so') void refreshInventory();
});
</script>

<template>
  <div ref="paneEl" class="dumppane artifact-workspace">
    <header class="artifact-nav">
      <n-tabs v-model:value="section" type="line" size="medium" :animated="false" aria-label="脱壳、SO 与内存">
        <n-tab name="unpack">DEX 脱壳</n-tab>
        <n-tab name="so">SO 模块</n-tab>
        <n-tab name="mem">内存映射</n-tab>
      </n-tabs>
    </header>

    <section v-if="section === 'unpack'" class="artifact-panel" aria-label="DEX 脱壳与导出记录">
      <header class="artifact-toolbar">
        <n-input v-model:value="recordQuery" size="small" clearable placeholder="搜索产物、文件名或 SHA" aria-label="搜索导出记录" class="artifact-search"><template #prefix><n-icon :component="SearchOutline" /></template></n-input>
        <n-select v-model:value="recordKind" size="small" :options="recordKinds" aria-label="导出记录类型" class="artifact-kind" />
        <span class="artifact-summary">{{ filteredRecords.length }} 条记录</span>
        <div class="artifact-toolbar-actions">
          <n-button size="small" :disabled="running" aria-label="刷新导出记录" @click="refreshRecords(); refreshInventory()"><template #icon><n-icon :component="RefreshOutline" /></template>刷新</n-button>
          <n-button size="small" type="primary" :loading="running" :aria-busy="running" :disabled="running || !store.chosenPkg || statusKind === 'unknown'" @click="run()"><template #icon><n-icon :component="CodeSlashOutline" /></template>{{ running ? '正在导出 DEX…' : '一键脱壳' }}</n-button>
        </div>
      </header>
      <div v-if="status" class="artifact-feedback" :data-kind="statusKind" :role="statusKind === 'error' || statusKind === 'unknown' ? 'alert' : 'status'" aria-atomic="true">
        <div><strong>{{ status }}</strong><ul v-if="statusDetails.length"><li v-for="detail in statusDetails" :key="detail">{{ detail }}</li></ul></div>
        <n-button v-if="restartTarget" size="small" :disabled="running" @click="restartAndRun">重启此 APP 并脱壳</n-button>
      </div>
      <div class="artifact-table-scroll">
        <table class="artifact-table" aria-label="导出记录">
          <colgroup><col class="col-time"><col class="col-kind"><col><col class="col-size"><col class="col-action"></colgroup>
          <thead><tr><th>时间</th><th>类型</th><th>产物</th><th class="numeric">大小</th><th class="action-cell">操作</th></tr></thead>
          <tbody><tr v-for="r in filteredRecords" :key="r.key">
            <td class="artifact-time">{{ fmtTime(r.at) }}</td>
            <td><n-tag size="small" :bordered="false">{{ r.kind }}</n-tag></td>
            <td class="artifact-name"><strong>{{ r.label }}</strong><small v-if="r.sub" :title="r.sub">{{ r.sub }}</small></td>
            <td class="numeric">{{ fmtSize(r.size) }}</td>
            <td class="action-cell"><n-button v-if="r.sha" tag="a" :href="dumpDownloadUrl(r.sha, r.name)" text size="small"><template #icon><n-icon :component="DownloadOutline" /></template>下载</n-button><span v-else class="muted">—</span></td>
          </tr></tbody>
        </table>
        <n-empty v-if="!filteredRecords.length" class="artifact-empty" :description="recRows.length ? '没有匹配的导出记录' : '暂无导出记录'"><template v-if="!recRows.length" #extra><n-button size="small" :disabled="running || !store.chosenPkg || statusKind === 'unknown'" @click="run()">导出已加载 DEX</n-button></template></n-empty>
      </div>
      <footer class="artifact-footer"><span>共 {{ recRows.length }} 条导出记录</span></footer>
    </section>

    <section v-else-if="section === 'so'" class="artifact-panel" aria-label="SO 模块">
      <header class="artifact-toolbar">
        <n-input v-model:value="soQuery" size="small" clearable placeholder="搜索模块名、路径或基址" aria-label="搜索 SO" class="artifact-search"><template #prefix><n-icon :component="SearchOutline" /></template></n-input>
        <span class="artifact-summary">{{ filteredSo.length }} 个模块</span>
        <div class="artifact-toolbar-actions"><n-button size="small" aria-label="刷新 SO 清单" @click="refreshInventory(); refreshWatch()"><template #icon><n-icon :component="RefreshOutline" /></template>刷新</n-button></div>
      </header>
      <div class="artifact-sourcebar">
        <n-radio-group v-model:value="soTab" size="small" aria-label="SO 来源">
          <n-radio-button value="loaded">已加载 · {{ loaded.length }}</n-radio-button>
          <n-radio-button value="pkg">包内 / 私有目录 · {{ packaged.length }}</n-radio-button>
        </n-radio-group>
        <label v-if="soTab === 'loaded'" class="artifact-watch"><n-switch size="small" :value="watching" :loading="watchBusy" :disabled="watchBusy || !sid" aria-label="监视 SO 加载" @update:value="toggleWatch" /><span>监视加载</span></label>
      </div>
      <n-alert v-if="invError" type="warning" :show-icon="false" class="artifact-inline-alert">{{ invError }}</n-alert>
      <div v-if="soStatus" class="artifact-so-status" :data-kind="soStatusKind" :role="soStatusKind === 'error' || soStatusKind === 'unknown' ? 'alert' : 'status'"><span>{{ soStatus }}</span><n-button v-if="soExport" tag="a" :href="dumpDownloadUrl(soExport.sha256, soExport.name)" text size="small"><template #icon><n-icon :component="DownloadOutline" /></template>下载 {{ soExport.name }}</n-button></div>
      <div class="artifact-table-scroll">
        <n-collapse v-if="soTab === 'loaded' && (watching || loadEvents.length)" class="artifact-load-events">
          <n-collapse-item :title="`加载事件 · ${loadEvents.length}`" name="events">
            <table class="artifact-table" aria-label="SO 加载事件"><colgroup><col class="col-time"><col><col class="col-address"><col class="col-size"></colgroup>
              <thead><tr><th>时间</th><th>模块路径</th><th>基址</th><th class="numeric">大小</th></tr></thead>
              <tbody><tr v-for="(e, i) in loadEvents" :key="e.captureId ?? i"><td class="artifact-time">{{ fmtTime(e.at) }}</td><td class="artifact-name"><span class="mono">{{ e.path }}</span></td><td class="mono">{{ e.base || '—' }}</td><td class="numeric">{{ fmtSize(e.size) }}</td></tr></tbody>
            </table>
            <n-empty v-if="!loadEvents.length" size="small" description="暂无加载事件" />
          </n-collapse-item>
        </n-collapse>
        <table class="artifact-table" aria-label="SO 清单">
          <colgroup><col><col class="col-address" v-if="soTab === 'loaded'"><col class="col-kind"><col class="col-size"><col class="col-action"></colgroup>
          <thead><tr><th>模块 / 路径</th><th v-if="soTab === 'loaded'">基址</th><th>状态</th><th class="numeric">大小</th><th class="action-cell">操作</th></tr></thead>
          <tbody><tr v-for="m in filteredSo" :key="m.path ?? m.name">
            <td class="artifact-name"><strong class="mono">{{ m.name || base(m.path) }}</strong><small class="mono" v-if="m.path" :title="m.path">{{ m.path }}</small></td>
            <td v-if="soTab === 'loaded'" class="mono artifact-address">{{ m.base || '—' }}</td>
            <td><span :class="m.sha256 ? 'artifact-saved' : 'muted'">{{ m.sha256 ? '已导出' : soTab === 'loaded' ? '内存中' : '未提取' }}</span></td>
            <td class="numeric">{{ fmtSize(m.savedSize ?? m.size) }}</td>
            <td class="action-cell">
              <n-button v-if="m.sha256" tag="a" :href="dumpDownloadUrl(m.sha256, m.name || base(m.path))" text size="small"><template #icon><n-icon :component="DownloadOutline" /></template>下载</n-button>
              <n-button v-else-if="soTab === 'loaded'" size="tiny" :disabled="soBusy || soStatusKind === 'unknown' || !m.base || !sid" @click="dumpOne(m)">转储</n-button>
              <n-button v-else size="tiny" :disabled="soBusy || soStatusKind === 'unknown' || !m.path" @click="pullSo(m)">提取</n-button>
            </td>
          </tr></tbody>
        </table>
        <n-empty v-if="!filteredSo.length" class="artifact-empty" :description="soQuery ? '没有匹配的 SO' : soTab === 'loaded' ? '暂无已加载的应用 SO' : '包内 / 私有目录暂无 SO'" />
      </div>
      <footer class="artifact-footer"><span>{{ soTab === 'loaded' ? '已加载' : '包内 / 私有目录' }} · {{ filteredSo.length }} / {{ soTab === 'loaded' ? loaded.length : packaged.length }} 个模块</span><span v-if="invMs">读取 {{ Math.round(invMs) }}ms</span></footer>
    </section>

    <section v-else class="artifact-panel artifact-memory" aria-label="内存映射"><MemoryMaps :session="sid" /></section>
  </div>
</template>

<style scoped>
.artifact-workspace{display:flex;flex-direction:column;min-width:0;min-height:0;height:100%;overflow:hidden}
.artifact-nav{flex:none;padding:0 20px;border-bottom:1px solid var(--line-soft)}
.artifact-nav :deep(.n-tabs-nav__suffix){margin-left:auto}
.artifact-nav :deep(.n-tabs-nav .n-tabs-tab){padding-block:16px}
.artifact-panel{display:flex;flex:1;flex-direction:column;min-width:0;min-height:0;overflow:hidden}
.artifact-toolbar{display:flex;align-items:center;flex-wrap:wrap;gap:10px;padding:14px 20px;border-bottom:1px solid var(--line-soft)}
.artifact-search{flex:1;min-width:180px;max-width:440px}.artifact-kind{width:126px}
.artifact-summary{color:var(--muted);font-size:11px;white-space:nowrap}.artifact-toolbar-actions{margin-left:auto;display:flex;align-items:center;gap:8px}
.artifact-feedback{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding:12px 20px;border-bottom:1px solid var(--line-soft);font-size:12px;line-height:1.7;overflow-wrap:anywhere}
.artifact-feedback strong{font-weight:500}.artifact-feedback ul{margin:4px 0 0;padding-left:18px;color:var(--muted)}
.artifact-feedback[data-kind="success"]{color:var(--green)}.artifact-feedback[data-kind="error"],.artifact-feedback[data-kind="unknown"]{color:var(--amber)}
.artifact-sourcebar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;padding:12px 20px;border-bottom:1px solid var(--line-soft)}
.artifact-watch{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted)}
.artifact-inline-alert{margin:10px 20px;width:auto}.artifact-so-status{padding:8px 20px;font-size:12px;color:var(--ink-2);border-bottom:1px solid var(--line-soft)}
.artifact-table-scroll{flex:1;min-height:0;overflow:auto}.artifact-table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:12px}
.artifact-table th{position:sticky;top:0;z-index:1;color:var(--muted);background:var(--bg);font-weight:500;font-size:11px}
.artifact-table th,.artifact-table td{text-align:left;padding:12px 16px;border-bottom:1px solid var(--line-soft);vertical-align:middle}
.artifact-table th:first-child,.artifact-table td:first-child{padding-left:20px}.artifact-table th:last-child,.artifact-table td:last-child{padding-right:20px}
.artifact-table tbody tr:hover{background:var(--surface-2)}.artifact-table .numeric{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;color:var(--muted)}.artifact-table .action-cell{text-align:right;white-space:nowrap}
.artifact-name{min-width:0;overflow:hidden}.artifact-name strong{display:block;color:var(--ink);font-weight:500;overflow-wrap:anywhere}.artifact-name small{display:block;font-size:10px;color:var(--muted);margin-top:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.artifact-name>span{overflow-wrap:anywhere}
.artifact-time{color:var(--muted);font-size:11px;white-space:nowrap}.artifact-address{font-size:11px}.artifact-saved{color:var(--green)}
.artifact-table .col-time{width:96px}.artifact-table .col-kind{width:90px}.artifact-table .col-size{width:84px}.artifact-table .col-action{width:94px}.artifact-table .col-address{width:138px}
.artifact-empty{padding:80px 20px}.artifact-footer{display:flex;justify-content:space-between;gap:12px;flex:none;padding:10px 20px;border-top:1px solid var(--line-soft);font-size:11px;color:var(--muted)}
.artifact-load-events{padding:12px 20px;border-bottom:1px solid var(--line-soft)}
.artifact-so-status{display:flex;align-items:center;flex-wrap:wrap;gap:12px}.artifact-so-status[data-kind="success"]{color:var(--green)}.artifact-so-status[data-kind="error"],.artifact-so-status[data-kind="unknown"]{color:var(--amber)}
@media(max-width:760px){.artifact-toolbar{padding:12px;gap:8px}.artifact-nav{padding:0 12px}.artifact-sourcebar{padding:10px 12px}.artifact-summary{display:none}.artifact-search{min-width:160px}.artifact-table .col-address{width:108px}.artifact-table .col-kind{width:74px}.artifact-table th,.artifact-table td{padding:10px 8px}.artifact-table th:first-child,.artifact-table td:first-child{padding-left:12px}.artifact-table th:last-child,.artifact-table td:last-child{padding-right:12px}.artifact-feedback{padding:10px 12px;flex-wrap:wrap}.artifact-footer{padding-inline:12px}}
@media(max-width:480px){.artifact-toolbar-actions{width:100%;justify-content:flex-end}.artifact-kind{width:110px}.artifact-table{min-width:520px}.artifact-sourcebar .n-radio-group{max-width:100%}}
</style>
