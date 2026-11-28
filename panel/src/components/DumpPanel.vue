<script setup lang="ts">
import { computed, ref, watch, onMounted, onUnmounted } from 'vue';
import { store, liveSession, selectedIdentity } from '../store';
import { unpackRun, unpackInventory, unpackHistory, getDumpEvents, unpackPullSo, unpackDumpSoOne, dumpDownloadUrl, moduleWatch } from '../api';
import type { ApiScope, ModuleLoadRec } from '../api';
import { unpackFeedback } from '../unpack_feedback';
import { fmtSize, fmtTime } from '../capview';
import MemoryMaps from './MemoryMaps.vue';

// 三块内容是一件事的三个面：脱壳产物、模块（SO）、地址空间。
// 菜单把它们并列，而不是塞进同一个页面的两组 tab —— 「内存映射」自己有一整张表和范围转储。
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
    if (r.error) status.value = `监视失败：${r.error}`;
    watching.value = r.watching === true;
    watchInstalled.value = r.installed === true;
    void refreshWatch();
  } catch { status.value = '监视请求失败。'; }
  watchBusy.value = false;
}

const sid = computed(() => liveSession.value?.sessionId ?? '');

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
  if (!item.path) return;
  status.value = `正在提取 ${item.name || item.path}…`;
  try {
    const r = await unpackPullSo(store.chosenPkg, item.path) as { saved?: boolean; error?: string };
    status.value = r?.saved === false ? (r.error ?? '提取失败') : `已提取 ${item.name || item.path}`;
    void refreshInventory();
  } catch { status.value = '提取失败。'; }
}
async function dumpOne(item: SoItem) {
  if (!item.name || !item.base || !sid.value) return;
  status.value = `正在转储 ${item.name}…`;
  try {
    const r = await unpackDumpSoOne(sid.value, item.base, item.name) as { saved?: boolean; error?: string };
    status.value = r?.saved === false ? (r.error ?? '转储失败') : `已转储 ${item.name}`;
    void refreshInventory();
  } catch { status.value = '转储失败。'; }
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
  restartTarget.value = null; statusDetails.value = []; statusKind.value = 'info';
  status.value = running.value ? '原目标的脱壳请求仍在进行，切换不会自动取消；结果保留在原 APP 记录中。' : '';
  records.value = []; history.value = [];
  void refreshRecords(); void refreshInventory();
});
watch(sid, () => { void refreshInventory(); void refreshWatch(); });
const paneEl = ref<HTMLElement | null>(null);
watch(section, (s) => {
  // 三段内容高低差很大（记录表可以很长，内存表有滚动区）：切段后回到顶部，
  // 否则从记录页底部切过去会直接落在空白处。
  if (paneEl.value) paneEl.value.scrollTop = 0;
  if (s === 'so') void refreshInventory();
});
</script>

<template>
  <div ref="paneEl" class="dumppane">
    <div class="dumpwrap">
      <nav class="dump-menu ui-nav" aria-label="脱壳、SO 与内存">
        <button type="button" class="ui-nav-item" :aria-pressed="section === 'unpack'" @click="section = 'unpack'">
          <span class="dump-menu-main">脱壳</span><span class="dump-menu-sub">记录与产物</span>
        </button>
        <button type="button" class="ui-nav-item" :aria-pressed="section === 'so'" @click="section = 'so'">
          <span class="dump-menu-main">SO</span><span class="dump-menu-sub">已加载 / 包内</span>
        </button>
        <button type="button" class="ui-nav-item" :aria-pressed="section === 'mem'" @click="section = 'mem'">
          <span class="dump-menu-main">内存映射</span><span class="dump-menu-sub">maps 与范围转储</span>
        </button>
      </nav>

      <section v-if="section === 'unpack'" class="dump-col">
        <div v-if="invError" class="dump-callout">{{ invError }}</div>
        <div class="dump-actions">
          <button type="button" class="primary" :aria-busy="running" :disabled="running || !store.chosenPkg || statusKind === 'unknown'" @click="run()">{{ running ? '正在导出 DEX…' : '一键脱壳' }}</button>
          <button v-if="restartTarget" type="button" :disabled="running" @click="restartAndRun">重启此 APP 并脱壳</button>
          <button type="button" @click="refreshRecords(); refreshInventory()">刷新</button>
        </div>
        <div v-if="status" class="dump-callout" :data-kind="statusKind" :role="statusKind === 'error' || statusKind === 'unknown' ? 'alert' : 'status'" aria-atomic="true">
          <strong>{{ status }}</strong>
          <ul v-if="statusDetails.length"><li v-for="detail in statusDetails" :key="detail">{{ detail }}</li></ul>
        </div>
        <table class="dump-table">
          <thead><tr><th>时间</th><th>类型</th><th>产物</th><th class="dump-size">大小</th><th></th></tr></thead>
          <tbody>
            <tr v-for="r in recRows" :key="r.key">
              <td class="dump-time">{{ fmtTime(r.at) }}</td>
              <td><span class="rec-kind" :data-k="r.kind">{{ r.kind }}</span></td>
              <td class="dump-path full" :title="r.sub ? `${r.label} · ${r.sub}` : r.label">
                {{ r.label }}<span v-if="r.sub" class="muted rec-sub">{{ r.sub }}</span>
              </td>
              <td class="dump-size">{{ fmtSize(r.size) }}</td>
              <td><a v-if="r.sha" :href="dumpDownloadUrl(r.sha, r.name)" class="dl-link">下载</a><span v-else
                  class="muted">—</span></td>
            </tr>
          </tbody>
        </table>
        <div v-if="!recRows.length" class="empty">还没有脱壳记录。一键脱壳和内存转储的产物都会出现在这里。</div>
      </section>

      <section v-else-if="section === 'so'" class="dump-col">
        <div v-if="invError" class="dump-callout">{{ invError }}</div>
        <div class="dump-actions">
          <button type="button" @click="refreshInventory(); refreshWatch()">刷新</button>
          <span class="muted">{{ status || (invMs ? `SO 清单 ${Math.round(invMs)}ms` : '') }}</span>
        </div>
        <div class="dump-subtabs system-kinds ui-nav ui-nav-row">
          <button type="button" class="ui-nav-item" :aria-pressed="soTab === 'loaded'" @click="soTab = 'loaded'">
            已加载 SO<span v-if="loaded.length" class="muted"> {{ loaded.length }}</span>
          </button>
          <button type="button" class="ui-nav-item" :aria-pressed="soTab === 'pkg'" @click="soTab = 'pkg'">
            包内 / 私有目录 SO<span v-if="packaged.length" class="muted"> {{ packaged.length }}</span>
          </button>
        </div>

        <template v-if="soTab === 'loaded'">
          <div class="watch-bar">
            <button type="button" class="compact-action" :disabled="watchBusy || !sid" @click="toggleWatch">
              {{ watching ? '停止监视' : '监视 so 加载' }}
            </button>
            <span class="muted watch-state" :class="{ on: watching }">
              {{ watching ? `监视中 · 已记录 ${loadEvents.length} 次加载` : '未监视' }}
            </span>
          </div>
          <table v-if="watching || loadEvents.length" class="dump-table watch-events">
            <thead><tr><th>时间</th><th>路径</th><th>基址</th><th class="dump-size">大小</th></tr></thead>
            <tbody>
              <tr v-for="(e, i) in loadEvents" :key="e.captureId ?? i">
                <td class="dump-time">{{ fmtTime(e.at) }}</td>
                <td class="dump-path full" :title="e.path">{{ e.path }}</td>
                <td class="mono muted">{{ e.base || '—' }}</td>
                <td class="dump-size">{{ fmtSize(e.size) }}</td>
              </tr>
            </tbody>
          </table>
          <table class="dump-table">
            <thead><tr><th>状态</th><th>模块</th><th class="dump-size">大小</th><th></th><th></th></tr></thead>
            <tbody>
              <tr v-for="m in loaded" :key="m.path ?? m.name">
                <td><span :class="m.sha256 ? 'dump-status ok' : 'muted'">{{ m.sha256 ? '已导出' : '内存中' }}</span></td>
                <td class="dump-path full" :title="m.path ?? m.name">
                  {{ m.name }}<span v-if="m.path && m.path !== m.name" class="muted rec-sub">{{ m.path }}</span>
                </td>
                <td class="dump-size">{{ fmtSize(m.savedSize ?? m.size) }}</td>
                <td><a v-if="m.sha256" :href="dumpDownloadUrl(m.sha256, m.name)" class="dl-link">下载</a><span v-else
                    class="muted">—</span></td>
                <td><button v-if="!m.sha256" type="button" class="compact-action" @click="dumpOne(m)">转储</button></td>
              </tr>
            </tbody>
          </table>
          <div v-if="!loaded.length" class="empty">没有已加载的应用 SO。</div>
        </template>

        <template v-else>
          <table class="dump-table pkg-so">
            <thead><tr><th>文件</th><th class="dump-size">大小</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="m in packaged" :key="m.path ?? m.name">
                <td class="dump-path full" :title="m.path">
                  {{ m.name || base(m.path) }}<span v-if="m.path" class="muted rec-sub">{{ m.path }}</span>
                </td>
                <td class="dump-size">{{ fmtSize(m.size) }}</td>
                <td>
                  <a v-if="m.sha256" :href="dumpDownloadUrl(m.sha256, m.name || base(m.path))" class="dl-link">下载</a>
                  <button v-else type="button" class="compact-action" @click="pullSo(m)">提取</button>
                </td>
              </tr>
            </tbody>
          </table>
          <div v-if="!packaged.length" class="empty">包内没有 SO。</div>
        </template>
      </section>

      <section v-else class="dump-col">
        <MemoryMaps :session="sid" />
      </section>
    </div>
  </div>
</template>

<style scoped>
.dump-callout[data-kind="info"],.dump-callout[data-kind="success"]{border-color:var(--line);background:transparent;color:var(--ink-2)}
.dump-callout[data-kind="success"]{color:var(--green)}
.dump-callout ul{margin:6px 0 0;padding-left:18px;overflow-wrap:anywhere}
</style>
