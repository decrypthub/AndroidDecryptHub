import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Vue, panel, setupComponent } from './support/setup-harness.mjs';

const read = name => fs.readFileSync(path.join(panel, 'src/components', name), 'utf8');
const template = name => read(name).split('<template>')[1].split('</template>\n\n<style')[0];
function dump(bindings = {}) {
  return setupComponent('DumpPanel.vue', {}, {
    store: Vue.reactive({ chosenPkg: 'com.adh.sandbox', devices: [], selectedDeviceKey: '' }),
    liveSession: Vue.ref({ sessionId: 'sandbox' }), unpackFeedback: () => ({}),
    fmtSize: String, fmtTime: String,
    unpackInventory: async () => ({loaded: [], packaged: []}), unpackHistory: async () => ({runs: []}), getDumpEvents: async () => ({events: []}), ...bindings,
  });
}
const regions = [
  { start: '0x1000', end: '0x2000', size: 4096, perms: 'r-xp', offset: '0x000000', path: '/data/app/libExample.so' },
  { start: '0x3000', end: '0x5000', size: 8192, perms: 'rw-p', offset: '0x000000', path: '[anon:test]' },
];
function memory(bindings = {}) {
  return setupComponent('MemoryMaps.vue', Vue.reactive({ session: 'sandbox' }), {
    mapBaseline: { current: null }, fmtSize: String,
    memoryMaps: async () => ({ ok: true, regions, stats: { executable: 1, anonymous: 1, anonymousExecutable: 0, mappedBytes: 12288 } }),
    memoryRead: async () => ({ ok: true, b64: 'QUJI' }),
    memoryDump: async () => ({ sha256: 'a'.repeat(64), size: 4096, recorded: true }),
    ...bindings,
  });
}
test('DEX, SO and maps use one standard horizontal secondary navigation, not a nested rail', () => {
  const s = read('DumpPanel.vue');
  assert.match(s, /<n-tabs[^>]+v-model:value="section"/);
  for (const key of ['unpack', 'so', 'mem']) assert.match(s, new RegExp('<n-tab name="' + key + '"'));
  assert.doesNotMatch(template('DumpPanel.vue'), /class="dumpwrap"|class="dump-menu/);
});
test('all touched controls use the existing Naive UI component library', () => {
  for (const file of ['DumpPanel.vue', 'MemoryMaps.vue']) {
    assert.doesNotMatch(template(file), /<(?:button|input|select)\b/);
    assert.match(template(file), /<n-button/);
  }
});
test('memory table fills the available workspace and details open only on selection', () => {
  const s = read('MemoryMaps.vue');
  assert.doesNotMatch(s, /max-height:\s*(?:46|40)vh/);
  assert.match(s, /class="mem-main"[^>]*:class="\{ 'with-detail': !!selected \}"/);
  assert.match(s, /<aside v-if="selected"/);
  assert.match(s, /\.mem-scroll\s*\{[^}]*flex:\s*1/s);
});
test('memory rows support keyboard selection and pagination stays after the scrolling table', () => {
  const t = template('MemoryMaps.vue');
  assert.match(t, /@keydown\.enter\.prevent="selectRegion\(r\)"/);
  assert.match(t, /@keydown\.space\.prevent="selectRegion\(r\)"/);
  assert.ok(t.indexOf('class="mem-pager"') > t.indexOf('class="mem-scroll"'));
  assert.match(t, /<n-pagination/);
});
test('DEX record search and type filters never discard the underlying history', () => {
  const c = dump();
  try {
    c.history.value = [{ runId: 'one', dexCount: 2, bundleSha256: 'b'.repeat(64), files: [{ name: 'classes.dex' }] }];
    c.records.value = [{ sha256: 'c'.repeat(64), kind: 'so', note: 'libExample.so' }];
    assert.equal(c.filteredRecords.value.length, 2);
    c.recordQuery.value = 'LIBEXAMPLE';
    assert.equal(c.filteredRecords.value.length, 1);
    c.recordQuery.value = '';
    c.recordKind.value = '脱壳包';
    assert.equal(c.filteredRecords.value.length, 1);
    assert.equal(c.recRows.value.length, 2);
  } finally { c.dispose(); }
});
test('SO source and case-insensitive path search share one stable list', () => {
  const c = dump();
  try {
    c.loaded.value = [{ name: 'libExample.so', path: '/data/app/libExample.so' }, { name: 'libOther.so' }];
    c.packaged.value = [{ name: 'libPack.so', path: '/assets/libPack.so' }];
    c.soQuery.value = 'EXAMPLE';
    assert.equal(c.filteredSo.value.length, 1);
    c.soTab.value = 'pkg';
    assert.equal(c.filteredSo.value.length, 0);
    c.soQuery.value = '/assets';
    assert.equal(c.filteredSo.value[0].name, 'libPack.so');
    assert.equal(c.loaded.value.length, 2);
  } finally { c.dispose(); }
});
test('memory path, address and permission filters still use the real maps model', async () => {
  const c = memory();
  try {
    await c.load();
    c.q.value = 'EXAMPLE'; assert.equal(c.filtered.value.length, 1);
    c.q.value = '0x3fff'; assert.equal(c.filtered.value[0].path, '[anon:test]');
    c.q.value = ''; c.mode.value = 'exec'; assert.equal(c.filtered.value.length, 1);
    c.mode.value = 'anon'; assert.equal(c.filtered.value[0].start, '0x3000');
  } finally { c.dispose(); }
});
test('memory selection, preview and explicit dump preserve original request inputs', async () => {
  const calls = [];
  const c = memory({ memoryRead: async (...args) => { calls.push(['read', ...args]); return { ok: true, b64: 'QUJI' }; }, memoryDump: async (...args) => { calls.push(['dump', ...args]); return { sha256: 'a'.repeat(64), size: 4096 }; }, window: { dispatchEvent() {} }, CustomEvent: class {} });
  try {
    c.selectRegion(regions[0]);
    assert.equal(c.sizeInput.value, '4096');
    await c.preview(); await c.dumpRange();
    assert.deepEqual(calls, [['read', 'sandbox', '0x1000', 4096], ['dump', 'sandbox', '0x1000', 4096]]);
    assert.match(c.hexdump.value, /41 42 48/);
    assert.equal(c.lastDump.value.size, 4096);
  } finally { c.dispose(); }
});
test('SO and DEX workspaces use bounded columns and searchable result states', () => {
  const s = read('DumpPanel.vue');
  assert.match(s, /aria-label="搜索导出记录"/);
  assert.match(s, /aria-label="搜索 SO"/);
  assert.match(s, /v-for="m in filteredSo"/);
  assert.match(s, /<colgroup>/);
  assert.match(s, /没有匹配的/);
});
test('an actual SO export receipt exposes its verified artifact immediately, including after inventory refresh', async () => {
  const sha = 'd'.repeat(64), item = {name:'libExample.so',path:'/data/app/libExample.so'};
  const c = dump({unpackPullSo:async()=>({saved:true,sha256:sha,size:1234}),unpackInventory:async()=>({loaded:[],packaged:[item]})});
  try { c.soTab.value='pkg'; await c.pullSo(item); await Vue.nextTick(); assert.equal(c.soExport.value.sha256,sha); assert.equal(c.soStatusKind.value,'success'); assert.equal(c.filteredSo.value[0].sha256,sha); assert.match(read('DumpPanel.vue'), /dumpDownloadUrl\(soExport.sha256, soExport.name\)/); }
  finally { c.dispose(); }
});
test('SO failure or unknown receipt never claims a saved file or auto-replays', async () => {
  let calls=0;
  const c = dump({unpackPullSo:async()=>{calls++;return {saved:false,error:'CONTROLLER_BUSY'};}});
  const item={name:'libExample.so',path:'/data/app/libExample.so'};
  try { await c.pullSo(item); assert.equal(c.soExport.value,null); assert.match(c.soStatus.value,/CONTROLLER_BUSY/); assert.equal(c.soStatusKind.value,'error'); c.acceptSoExport({saved:true,sha256:'a'.repeat(64),code:'UNKNOWN_EXECUTION',_operation:{state:'unknown'}},item,'pkg'); await c.pullSo(item); assert.equal(c.soStatusKind.value,'unknown'); assert.equal(c.soExport.value,null); assert.equal(calls,1); }
  finally { c.dispose(); }
  let finish;const live=Vue.ref({sessionId:'before'});const late=dump({liveSession:live,unpackPullSo:()=>new Promise(resolve=>{finish=resolve;})});
  try { const pending=late.pullSo(item);live.value={sessionId:'after'};await Vue.nextTick();finish({saved:true,sha256:'b'.repeat(64)});await pending;assert.equal(late.soExport.value,null);assert.notEqual(late.soStatusKind.value,'success'); }
  finally { late.dispose(); }
});
