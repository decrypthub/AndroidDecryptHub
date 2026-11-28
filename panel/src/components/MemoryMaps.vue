<script lang="ts">
// 模块作用域（不是 setup）：切走再切回来时组件会重新挂载，上一次的 maps 快照必须还留着，
// 否则「新增」对比永远从零开始。用容器对象而不是 let，是为了能从 setup 里改它。
export const mapBaseline: { current: { session: string; rows: Map<string, string> } | null } = { current: null };
</script>

<script setup lang="ts">
// 内存映射：/proc/self/maps 的可操作视图。
//
// 设计取舍（2026-11-27 用户明确批评后重做）：
//  1. 统计不是装饰：一行 chips 里每个数字都可点，点哪个就是筛哪个（全部/可执行/匿名/匿名可执行/新增）。
//  2. 左右分栏：左边表格单行紧凑，右边固定详情——点行立刻看到地址、权限、偏移和操作，不用往下滚。
//  3. 「新增」是核心能力：每次刷新自动和上一次加载比，新出现的段标 NEW，
//     触发一次目标行为再刷新就能看到新映射（解密载荷、VMP 解释器通常就是这么冒出来的）。
//  4. 不做行内盲转储：转储在右侧，事前明确写出「将转储多少字节」，产物落「脱壳 → 记录」。
import { computed, nextTick, onMounted, ref, watch } from 'vue';
import { memoryMaps, memoryRead, memoryDump, dumpDownloadUrl } from '../api';
import type { MapsRegion, MapsStats } from '../api';
import { fmtSize } from '../capview';
import { NPagination, NAlert } from 'naive-ui';
import { SearchOutline, RefreshOutline, CloseOutline } from '@vicons/ionicons5';
import PanelLoadState from './PanelLoadState.vue';

const props = defineProps<{ session: string }>();

const regions = ref<MapsRegion[]>([]);
const stats = ref<MapsStats | null>(null);
const truncated = ref(false);
const loading = ref(false);
const loadMs = ref(0);
const error = ref('');

// ---- 与上一次加载的对比（模块作用域：切走再切回来仍保留基线，才能对比「刚才那一刻」） ----
interface MapsDiff { added: number; gone: number }
const newStarts = ref(new Set<string>());
const diff = ref<MapsDiff | null>(null);

// ---- 视图筛选 ----
type Mode = 'all' | 'exec' | 'anon' | 'anonExec' | 'new';
const mode = ref<Mode>('all');
const q = ref('');
const minSize = ref(0);
const sort = ref<'addr' | 'size'>('addr');
const page = ref(1);
const pageSize = ref(100);

function isAnon(path: string): boolean { return !path || path.startsWith('['); }
const isExec = (perms: string) => perms.length > 2 && perms[2] === 'x';
const isWritable = (perms: string) => perms.length > 1 && perms[1] === 'w';
const isAppModule = (path: string) => /^\/data\/(app|user)/.test(path);

const queryText = computed(() => q.value.trim().toLowerCase());
const queryAddr = computed<bigint | null>(() => {
  const raw = q.value.trim();
  const prefixed = /^0x/i.test(raw);
  const t = raw.replace(/^0x/i, '');
  if (!/^[0-9a-f]{1,16}$/i.test(t)) return null;
  // 裸 hex 要够长才当地址：4 位的 "dead"、"cafe" 更像模块名/路径片段
  if (!prefixed && t.length < 8) return null;
  try { return BigInt(`0x${t}`); } catch { return null; }
});

const counts = computed(() => ({
  all: regions.value.length,
  exec: stats.value?.executable ?? 0,
  anon: stats.value?.anonymous ?? 0,
  anonExec: stats.value?.anonymousExecutable ?? 0,
  new: diff.value?.added ?? 0,
}));

const filtered = computed<MapsRegion[]>(() => {
  const text = queryText.value;
  const addr = queryAddr.value;
  const m = mode.value;
  const min = minSize.value;
  const rows = regions.value.filter((r) => {
    if (m === 'exec' && !isExec(r.perms)) return false;
    if (m === 'anon' && !isAnon(r.path)) return false;
    if (m === 'anonExec' && (!isExec(r.perms) || !isAnon(r.path))) return false;
    if (m === 'new' && !newStarts.value.has(r.start)) return false;
    if (min > 0 && r.size < min) return false;
    if (addr !== null) return containsAddr(r, addr);
    if (text && !r.path.toLowerCase().includes(text)) return false;
    return true;
  });
  return sort.value === 'size' ? [...rows].sort((a, b) => b.size - a.size) : rows;
});

function containsAddr(r: MapsRegion, addr: bigint): boolean {
  try { return addr >= BigInt(r.start) && addr < BigInt(r.end); } catch { return false; }
}

const pageCount = computed(() => Math.max(1, Math.ceil(filtered.value.length / pageSize.value)));
const pageRows = computed(() => {
  const p = Math.min(page.value, pageCount.value);
  const from = (p - 1) * pageSize.value;
  return filtered.value.slice(from, from + pageSize.value);
});
watch([q, mode, minSize, sort, pageSize], () => { page.value = 1; });
watch(pageCount, (n) => { if (page.value > n) page.value = n; });

// ---- 选中与操作 ----
const selected = ref<MapsRegion | null>(null);
const addrInput = ref('');
const sizeInput = ref('');
const busy = ref(false);
const actionStatus = ref('');
const noteKind = ref<'info' | 'ok'>('info');
const hexdump = ref('');
const previewBase = ref<bigint | null>(null);
const previewBytes = ref(0);
const lastDump = ref<{ sha: string; size: number; complete: boolean; dedup: boolean; recorded: boolean; name: string } | null>(null);
const detailEl = ref<HTMLElement | null>(null);

const DEFAULT_SPAN = 64 * 1024;
const PREVIEW_MAX = 16 * 1024;
const DUMP_CAP = 512 * 1024 * 1024;

const wholeTooBig = computed(() => !!selected.value && selected.value.size > DUMP_CAP);
const plannedSpan = computed(() => parseSpan(sizeInput.value));

function note(text: string, kind: 'info' | 'ok' = 'info') {
  actionStatus.value = text;
  noteKind.value = kind;
}

function selectRegion(r: MapsRegion) {
  selected.value = r;
  addrInput.value = r.start;
  // 默认取该段头部 1MB 以内：dalvik 单段 2GB，默认填整段一按就撞上限
  sizeInput.value = String(Math.min(r.size || 4096, 1024 * 1024));
  hexdump.value = '';
  previewBase.value = null;
  previewBytes.value = 0;
  lastDump.value = null;
  actionStatus.value = '';
  void nextTick(() => {
    if (detailEl.value && detailEl.value.getBoundingClientRect().top > window.innerHeight - 80) {
      detailEl.value.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  });
}
function closeDetail() {
  selected.value = null;
  hexdump.value = ''; previewBase.value = null; previewBytes.value = 0;
  lastDump.value = null; actionStatus.value = '';
}

function useWhole() {
  if (!selected.value) return;
  if (wholeTooBig.value) {
    note(`该区域 ${fmtSize(selected.value.size)}，超过 ${fmtSize(DUMP_CAP)} 的转储上限。`);
    return;
  }
  sizeInput.value = String(selected.value.size);
  actionStatus.value = '';
}

function parseAddr(text: string): bigint | null {
  const t = String(text ?? '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-f]{1,16}$/i.test(t)) return null;
  try { return BigInt(`0x${t}`); } catch { return null; }
}

function parseSpan(text: string): number | null {
  const m = String(text ?? '').trim().toLowerCase().match(/^(0x[0-9a-f]+|[0-9]+)([km])?$/);
  if (!m) return null;
  let n = m[1].startsWith('0x') ? parseInt(m[1], 16) : Number(m[1]);
  if (m[2] === 'k') n *= 1024;
  if (m[2] === 'm') n *= 1024 * 1024;
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

const hexAddr = (v: bigint) => `0x${v.toString(16)}`;

function permClass(r: MapsRegion): string {
  if (isExec(r.perms) && isWritable(r.perms)) return 'perm-hot';
  if (isAnon(r.path) && isExec(r.perms)) return 'perm-anon-exec';
  return '';
}

// ---- 读取 / 转储 ----
async function preview(base?: bigint) {
  if (busy.value) { note('正在处理上一个请求，请稍候…'); return; }
  const from = base ?? parseAddr(addrInput.value);
  const span = parseSpan(sizeInput.value);
  if (from === null) { note('地址无效：需要十六进制，如 0x7f3a2c0000。'); return; }
  if (span === null) { note('长度无效：填字节数，或 64K / 1M。'); return; }
  const want = Math.min(span, PREVIEW_MAX);
  busy.value = true;
  hexdump.value = '';
  if (span > want) note(`预览一次最多 ${fmtSize(PREVIEW_MAX)}；要更多请转储。`);
  try {
    const r = await memoryRead(props.session, hexAddr(from), want);
    if (r.ok !== true) { note(r.error || '读取失败。'); return; }
    const bytes = base64ToBytes(r.b64 ?? '');
    if (!bytes.length) { note(r.error || '这一段读不到内容。'); return; }
    hexdump.value = hexdumpOf(bytes, from);
    previewBase.value = from;
    previewBytes.value = bytes.length;
    if (bytes.length < want) note(`只读到 ${fmtSize(bytes.length)}（请求 ${fmtSize(want)}），后面可能已不可读。`);
    else if (actionStatus.value.startsWith('预览一次最多')) note(actionStatus.value);
    else actionStatus.value = '';
  } catch (e) {
    note(e instanceof Error ? `读取失败：${e.message}` : '读取失败。');
  } finally { busy.value = false; }
}

function previewPage(dir: -1 | 1) {
  if (previewBase.value === null) return;
  const step = BigInt(Math.max(1, previewBytes.value || PREVIEW_MAX));
  const next = previewBase.value + (dir > 0 ? step : -step);
  if (next < 0n) return;
  addrInput.value = hexAddr(next);
  void preview(next);
}

async function dumpRange() {
  if (busy.value) { note('正在处理上一个请求，请稍候…'); return; }
  const addr = parseAddr(addrInput.value);
  const span = parseSpan(sizeInput.value);
  if (addr === null) { note('地址无效：需要十六进制，如 0x7f3a2c0000。'); return; }
  if (span === null) { note('长度无效：填字节数，或 64K / 1M。'); return; }
  if (span > DUMP_CAP) { note(`${fmtSize(span)} 超过 ${fmtSize(DUMP_CAP)} 的转储上限，请缩小长度。`); return; }
  busy.value = true;
  lastDump.value = null;
  note(`正在转储 ${fmtSize(span)}…`);
  try {
    const r = await memoryDump(props.session, hexAddr(addr), span);
    if (r.error || !r.sha256) { note(`转储失败：${r.error || '没有返回产物'}。`); return; }
    lastDump.value = {
      sha: r.sha256, size: r.size ?? 0, complete: r.complete !== false, dedup: r.dedup === true,
      // recorded=false：内容与已有产物相同，daemon 没有新增记录行——不能提示「已写入记录」
      recorded: r.recorded !== false,
      name: `${r.kind || 'bin'}-${hexAddr(addr).slice(2, 10)}-${r.sha256.slice(0, 8)}.${r.kind || 'bin'}`,
    };
    actionStatus.value = '';
    noteKind.value = 'ok';
    window.dispatchEvent(new CustomEvent('adh:dump-new', { detail: { ok: true, dump: r } }));
  } catch (e) {
    note(e instanceof Error ? `转储失败：${e.message}` : '转储失败。');
  } finally { busy.value = false; }
}

function base64ToBytes(b64: string): Uint8Array {
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return new Uint8Array(0); }
}

function hexdumpOf(bytes: Uint8Array, base: bigint): string {
  const lines: string[] = [];
  const per = 16;
  for (let i = 0; i < bytes.length; i += per) {
    const addr = (base + BigInt(i)).toString(16);
    let hex = '';
    let ascii = '';
    for (let j = 0; j < per; j++) {
      if (i + j < bytes.length) {
        const b = bytes[i + j];
        hex += `${b.toString(16).padStart(2, '0')} `;
        ascii += b >= 32 && b < 127 ? String.fromCharCode(b) : '.';
      } else {
        hex += '   ';
        ascii += ' ';
      }
      if (j === 7) hex += ' ';
    }
    lines.push(`${addr}  ${hex}|${ascii}|`);
  }
  return lines.join('\n');
}

/** maps 的偏移是定宽 hex（00000000），显示成 0x0 就够。 */
function compactOffset(offset: string): string {
  const m = String(offset ?? '').match(/^0x0*([0-9a-f]+)$/i);
  return m ? `0x${m[1]}` : offset;
}

/** 虚拟大小累加会到 G 级，用 M 显示读起来没有尺度感。 */
function fmtBig(n: number): string {
  return n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(1)}G` : fmtSize(n);
}

// ---- 加载（含与上次的对比） ----
function regionKey(r: MapsRegion): string { return `${r.size}:${r.perms}:${r.path}`; }

// 请求代次：会话变化后旧请求可能晚到，不能让它把新进程的地址空间覆盖回旧的。
let loadToken = 0;

function clearRows() {
  regions.value = [];
  stats.value = null;
  truncated.value = false;
  diff.value = null;
  newStarts.value = new Set();
}

async function load() {
  const token = ++loadToken;
  if (!props.session) {
    loading.value = false;
    clearRows();
    error.value = '没有在线会话：先让目标应用注入并连上 agent。';
    return;
  }
  loading.value = true;
  error.value = '';
  const t0 = performance.now();
  try {
    const r = await memoryMaps(props.session);
    if (token !== loadToken) return;
    loadMs.value = performance.now() - t0;
    if (r.ok === false) { clearRows(); error.value = r.error || '内存映射读取失败。'; return; }
    const rows = r.regions ?? [];
    regions.value = rows;
    stats.value = r.stats ?? null;
    truncated.value = r.truncated === true;

    const now = new Map<string, string>();
    for (const row of rows) now.set(row.start, regionKey(row));
    const base = mapBaseline.current;
    if (base && base.session === props.session) {
      const added = [...now.keys()].filter((k) => !base.rows.has(k));
      const gone = [...base.rows.keys()].filter((k) => !now.has(k)).length;
      newStarts.value = new Set(added);
      diff.value = { added: added.length, gone };
    } else {
      newStarts.value = new Set();
      diff.value = null;
    }
    mapBaseline.current = { session: props.session, rows: now };

    if (selected.value) {
      const current = rows.find((x) => x.start === selected.value!.start && x.path === selected.value!.path);
      if (current) selected.value = current;
      else closeDetail();
    }
  } catch (e) {
    if (token !== loadToken) return;
    // 读失败就把旧进程的地址空间清掉：留着它会让用户对着上一个进程的段继续转储。
    clearRows();
    error.value = e instanceof Error ? `内存映射读取失败：${e.message}` : '内存映射读取失败。';
  } finally {
    if (token === loadToken) loading.value = false;
  }
}

onMounted(() => { void load(); });
watch(() => props.session, () => {
  mapBaseline.current = null;
  clearRows();
  selected.value = null;
  hexdump.value = '';
  lastDump.value = null;
  actionStatus.value = '';
  void load();
});

const loadLabel = computed(() => (loading.value ? '读取中' : loadMs.value ? `${Math.round(loadMs.value)}ms` : '—'));
const hasBaseline = computed(() => diff.value !== null);
const EMPTY_HINT = computed(() => {
  if (!error.value && !regions.value.length) return 'agent 返回的 maps 是空的（进程可能刚开始启动，或读取被拒）。';
  if (queryAddr.value !== null) return '没有映射包含这个地址。';
  if (mode.value === 'new') return '和上一次相比没有新增的映射。';
  return '没有匹配的区域。';
});
</script>

<template>
  <div class="mempane">
    <header class="mem-toolbar">
      <n-input v-model:value="q" size="small" clearable class="mem-search" aria-label="筛选路径或定位地址" placeholder="搜索路径或输入 0x 地址"><template #prefix><n-icon :component="SearchOutline" /></template></n-input>
      <n-select v-model:value="sort" size="small" class="mem-sort" aria-label="排序" :options="[{label:'按地址排序',value:'addr'},{label:'按大小排序',value:'size'}]" />
      <n-select v-model:value="minSize" size="small" class="mem-min-size" aria-label="最小大小" :options="[{label:'不限大小',value:0},{label:'≥ 4K',value:4096},{label:'≥ 64K',value:65536},{label:'≥ 1M',value:1048576},{label:'≥ 16M',value:16777216}]" />
      <n-button size="small" :loading="loading" :disabled="loading" aria-label="刷新内存映射" @click="load()"><template #icon><n-icon :component="RefreshOutline" /></template>刷新</n-button>
    </header>
    <div class="mem-filterbar">
      <div class="mem-chips" role="group" aria-label="按类别筛选">
        <n-button size="tiny" :tertiary="mode === 'all'" :quaternary="mode !== 'all'" :aria-pressed="mode === 'all'" @click="mode = 'all'">全部 <span class="mem-count">{{ counts.all }}</span></n-button>
        <n-button size="tiny" :tertiary="mode === 'exec'" :quaternary="mode !== 'exec'" :aria-pressed="mode === 'exec'" @click="mode = 'exec'">可执行 <span class="mem-count">{{ counts.exec }}</span></n-button>
        <n-button size="tiny" :tertiary="mode === 'anon'" :quaternary="mode !== 'anon'" :aria-pressed="mode === 'anon'" @click="mode = 'anon'">匿名 <span class="mem-count">{{ counts.anon }}</span></n-button>
        <n-button size="tiny" :tertiary="mode === 'anonExec'" :quaternary="mode !== 'anonExec'" :aria-pressed="mode === 'anonExec'" @click="mode = 'anonExec'">匿名可执行 <span class="mem-count">{{ counts.anonExec }}</span></n-button>
        <n-button size="tiny" :type="counts.new ? 'success' : 'default'" :tertiary="mode === 'new'" :quaternary="mode !== 'new'" :aria-pressed="mode === 'new'" :disabled="!hasBaseline" :title="hasBaseline ? `新增 ${diff?.added ?? 0} 段 · 消失 ${diff?.gone ?? 0} 段` : '刷新后与上次快照对比'" @click="mode = 'new'">新增 <span class="mem-count">{{ hasBaseline ? counts.new : '—' }}</span></n-button>
      </div>
      <span class="mem-meta">{{ fmtBig(stats?.mappedBytes ?? 0) }}<template v-if="stats"> · W+X {{ stats.writableExecutable }}</template><template v-if="truncated"> · 已截断</template></span>
    </div>
    <n-alert v-if="error" type="error" :show-icon="false" class="mem-error">{{ error }} <n-button text size="tiny" :disabled="loading || !session" @click="load()">重试读取</n-button></n-alert>
    <div class="mem-main" :class="{ 'with-detail': !!selected }">
      <section class="mem-left" aria-label="内存区域列表">
        <div class="mem-scroll" :aria-busy="loading">
          <PanelLoadState :loading="loading" :has-content="!!pageRows.length" label="正在读取内存映射…" />
          <table class="mem-table" aria-label="内存映射">
            <colgroup><col class="w-new"><col class="w-range"><col class="w-size"><col class="w-perm"><col></colgroup>
            <thead><tr><th></th><th>起始地址</th><th class="numeric">大小</th><th>权限</th><th>映射 / 路径</th></tr></thead>
            <tbody><tr v-for="r in pageRows" :key="`${r.start}-${r.path}`" tabindex="0" :aria-selected="!!selected && selected.start === r.start && selected.path === r.path"
              :class="{ selected: selected && selected.start === r.start && selected.path === r.path }"
              @click="selectRegion(r)" @keydown.enter.prevent="selectRegion(r)" @keydown.space.prevent="selectRegion(r)">
              <td><span v-if="newStarts.has(r.start)" class="mem-new" title="新增区域">+</span></td>
              <td class="mono mem-range">{{ r.start }}</td><td class="mono numeric">{{ fmtSize(r.size) }}</td><td class="mono" :class="permClass(r)">{{ r.perms }}</td><td class="mem-path" :title="r.path || '(匿名映射)'"><span>{{ r.path || '(匿名映射)' }}</span><small v-if="selected" class="mem-compact-meta">{{ r.perms }} · {{ fmtSize(r.size) }}</small></td>
            </tr></tbody>
          </table>
          <n-empty v-if="!pageRows.length && !loading" class="mem-empty" :description="error ? '内存映射不可用' : EMPTY_HINT" />
        </div>
        <footer class="mem-pager" aria-label="内存映射分页">
          <span>共 {{ filtered.length }} 段<template v-if="filtered.length !== regions.length"> / {{ regions.length }}</template><span class="mem-read-time"> · {{ loadLabel }}</span></span>
          <n-pagination v-model:page="page" v-model:page-size="pageSize" :item-count="filtered.length" :page-sizes="[{label:'50 行',value:50},{label:'100 行',value:100},{label:'200 行',value:200}]" :page-slot="3" size="small" show-size-picker />
        </footer>
      </section>
      <aside v-if="selected" ref="detailEl" class="mem-right" aria-label="选中区域与转储">
        <div class="capture-detail-nav"><n-button quaternary size="small" aria-label="关闭区域详情" @click="closeDetail">‹ 返回列表</n-button></div>
        <header class="mem-detail-head"><h3>区域详情</h3></header>
        <div class="mem-detail-body">
          <div class="mem-right-head"><n-tag size="small" :bordered="false" class="mono">{{ selected.perms }}</n-tag><span class="mono">{{ fmtSize(selected.size) }}</span></div>
          <dl class="mem-facts"><dt>起始</dt><dd class="mono">{{ selected.start }}</dd><dt>结束</dt><dd class="mono">{{ selected.end }}</dd><dt>偏移</dt><dd class="mono">{{ compactOffset(selected.offset) }}</dd><dt>路径</dt><dd class="mono mem-detail-path">{{ selected.path || '(匿名映射)' }}</dd></dl>
          <div class="mem-fields"><label>地址<n-input v-model:value="addrInput" size="small" aria-label="转储起始地址" @keyup.enter="preview()" /></label><label>长度<n-input v-model:value="sizeInput" size="small" aria-label="转储长度" @keyup.enter="preview()" /></label></div>
          <div class="mem-btns"><n-button size="small" :disabled="busy || !session" @click="preview()">预览</n-button><n-button size="small" type="primary" :disabled="busy || !session" :loading="busy" @click="dumpRange()">转储{{ plannedSpan ? ` ${fmtSize(plannedSpan)}` : '' }}</n-button><n-button size="small" text :disabled="busy || wholeTooBig" :title="wholeTooBig ? '超过转储上限' : '长度设为整段'" @click="useWhole()">整段</n-button></div>
          <span v-if="wholeTooBig" class="mem-note">该段超过 {{ fmtSize(DUMP_CAP) }} 上限，请缩小长度。</span>
          <div v-if="noteKind === 'ok' && lastDump" class="mem-note ok" role="status">已转储 {{ fmtSize(lastDump.size) }}<template v-if="!lastDump.complete">（读取不完整）</template><n-button tag="a" :href="dumpDownloadUrl(lastDump.sha, lastDump.name)" text size="small">下载</n-button><span>{{ lastDump.recorded ? '已写入导出记录' : '内容相同，未新增记录' }}</span></div>
          <div v-else-if="actionStatus" class="mem-note" role="status">{{ actionStatus }}</div>
          <section v-if="hexdump" class="mem-hex-wrap"><div class="mem-hex-head"><b>内存预览</b><span class="mono">{{ fmtSize(previewBytes) }}</span></div><div class="mem-hex-nav"><n-button size="tiny" :disabled="busy" @click="previewPage(-1)">上一块</n-button><n-button size="tiny" :disabled="busy" @click="previewPage(1)">下一块</n-button><n-button size="tiny" text @click="hexdump = ''">收起</n-button></div><pre class="mem-hex">{{ hexdump }}</pre></section>
        </div>
      </aside>
    </div>
  </div>
</template>

<style scoped>
.mempane{display:flex;flex-direction:column;flex:1;min-width:0;min-height:0;height:100%;container:memory / inline-size}
.mem-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:14px 20px;border-bottom:1px solid var(--line-soft)}
.mem-search{flex:1;min-width:180px}.mem-sort{width:128px}.mem-min-size{width:116px}
.mem-filterbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:10px 20px;border-bottom:1px solid var(--line-soft)}
.mem-chips{display:flex;align-items:center;flex-wrap:wrap;gap:4px}.mem-count{font-variant-numeric:tabular-nums;margin-left:6px;color:var(--muted)}
.mem-meta{margin-left:auto;color:var(--muted);font-size:11px;white-space:nowrap;font-variant-numeric:tabular-nums}
.mem-error{margin:10px 20px;width:auto;flex:none}
.mem-main{display:grid;grid-template-columns:minmax(0,1fr);flex:1;min-height:0;min-width:0;overflow:hidden}
.mem-main.with-detail{grid-template-columns:minmax(260px,.8fr) minmax(360px,1.2fr)}
.mem-left{display:flex;flex-direction:column;min-width:0;min-height:0;overflow:hidden}
.mem-scroll{flex:1;min-height:0;overflow:auto}
.mem-table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:12px}
.mem-table th,.mem-table td{text-align:left;padding:10px 10px;border-bottom:1px solid var(--line-soft);vertical-align:middle}
.mem-table th{position:sticky;top:0;z-index:1;background:var(--bg);color:var(--muted);font-size:11px;font-weight:500}
.mem-table tr{height:38px}.mem-table tbody tr{cursor:pointer}.mem-table tbody tr:hover{background:var(--surface-2)}.mem-table tbody tr.selected{background:var(--surface-2);box-shadow:inset 2px 0 0 var(--ink)}
.mono{font-family:var(--mono);font-size:11px;font-variant-numeric:tabular-nums}.numeric{text-align:right!important;white-space:nowrap;color:var(--muted)}
.mem-range{white-space:nowrap}.mem-path{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink-2);font-family:var(--mono);font-size:11px}
.w-new{width:26px}.w-range{width:142px}.w-size{width:82px}.w-perm{width:64px}.mem-table th:first-child,.mem-table td:first-child{padding:0 0 0 12px}.mem-new{color:var(--green);font-weight:600;font-size:14px}
.mem-empty{padding:80px 20px}.mem-pager{flex:none;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:10px 16px;border-top:1px solid var(--line-soft);color:var(--muted);font-size:11px}
.mem-right{display:flex;flex-direction:column;min-width:0;min-height:0;overflow:auto;background:var(--bg);border-left:1px solid var(--line-soft)}
.mem-right .capture-detail-nav{display:flex;align-items:center;flex:none;padding:10px 15px;border-bottom:1px solid var(--line-soft);background:var(--surface)}
.mem-compact-meta{display:block;font-family:var(--sans);font-size:10px;color:var(--muted);margin-top:5px}
.mem-path>span{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.with-detail .mem-table :is(col,th,td):is(:first-child,:nth-child(3),:nth-child(4)){display:none}
.with-detail .mem-table .w-range{width:140px}.with-detail .mem-table th,.with-detail .mem-table td{padding-block:12px}
.with-detail .mem-table{min-width:0!important}
.mem-detail-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:12px 16px;border-bottom:1px solid var(--line-soft)}.mem-detail-head h3{font-size:13px;font-weight:500;margin:0}
.mem-detail-body{display:flex;flex-direction:column;gap:16px;padding:16px}.mem-right-head{display:flex;align-items:center;justify-content:space-between;gap:8px;color:var(--muted)}
.mem-facts{display:grid;grid-template-columns:32px minmax(0,1fr);gap:10px 12px;margin:0;font-size:11px}.mem-facts dt{color:var(--muted)}.mem-facts dd{margin:0;overflow-wrap:anywhere;color:var(--ink-2)}.mem-detail-path{line-height:1.7}
.mem-fields{display:flex;gap:10px}.mem-fields label{display:flex;flex:1;min-width:0;flex-direction:column;gap:6px;color:var(--muted);font-size:11px}.mem-fields :deep(input){font-family:var(--mono);font-size:11px}
.mem-btns{display:flex;align-items:center;flex-wrap:wrap;gap:8px}.mem-note{color:var(--muted);font-size:11px;line-height:1.7}.mem-note.ok{color:var(--green);display:flex;flex-wrap:wrap;align-items:center;gap:8px}.mem-note.ok>span{width:100%;color:var(--muted)}
.mem-hex-wrap{display:flex;flex-direction:column;gap:10px;min-width:0;border-top:1px solid var(--line-soft);padding-top:16px}.mem-hex-head{display:flex;justify-content:space-between;font-size:12px}.mem-hex-head b{font-weight:500}.mem-hex-head span{color:var(--muted)}.mem-hex-nav{display:flex;gap:8px}
.mem-hex{max-height:320px;overflow:auto;margin:0;padding:10px;border:1px solid var(--line-soft);border-radius:6px;background:var(--surface);color:var(--ink-2);white-space:pre;font:11px/1.65 var(--mono)}
.perm-hot{color:var(--amber)}.perm-anon-exec{color:var(--green)}
@container memory (max-width:780px){.mem-meta{display:none}.mem-pager{padding:10px 12px}.mem-main.with-detail{grid-template-columns:minmax(220px,.8fr) minmax(300px,1.2fr)}}
@container memory (max-width:540px){.mem-main.with-detail{grid-template-columns:minmax(0,1fr);grid-template-rows:minmax(180px,.8fr) minmax(0,1.2fr)}.mem-right{border-left:0;border-top:1px solid var(--line-soft)}}
@media(max-width:760px){.mem-toolbar{padding:12px;gap:8px}.mem-filterbar{padding:8px 12px}.mem-search{flex-basis:100%}.mem-sort{flex:1}.mem-min-size{flex:1}.mem-scroll .mem-table{min-width:540px}.mem-read-time{display:none}}
</style>
