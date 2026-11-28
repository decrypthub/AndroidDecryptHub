import {cacheLogRows,confirmCacheGeneration,clearCachedScope} from './log_cache';
// 全局响应式状态。防丢语义（历史三修，勿回退）：
//  1. 记录归属按包名 stamp，不绑会话存活——会话剪枝后旧记录仍在。
//  2. capItems 只在「设备+包身份」真变时清空——应用启停、轮询失败不触发。
//  3. 读失败 ≠ 设备没了——catch 保旧数据标 failed，等下次成功轮判定生死。
import { reactive, computed, watch } from 'vue';
import * as A from './api';
import { recordVisible } from './observations';

export interface DeviceAgent { online: boolean; pid: number; sessionId: string; lastSeen?: number; version?: string }

export interface DeviceView {
  key: string; serial: string; model: string; state: string;
  deviceId?:string;connectionId?:string;transport?:'adb'|'lan';
  link: string; observed?: string; online: boolean | null; failed?: boolean;
  appSession?: string | null;
  // adh.device/1 RPC 通道在线（或有建立中的连接），只有真实 transport 行才带这个字段
  rpc?: boolean;
  // 网络串号（host:port，无线调试）；USB 序列号没有这个标志
  net?: boolean;
  // 只有观察设备有 agent 会话，其它设备如实为空
  agent?: DeviceAgent | null;
  // 面板本地清单：显示名 / 是否记住 / 是否默认 / 上次见到的时间
  name?: string;
  remembered?: boolean;
  seenAt?: number;
}

/** 面板本地设备清单（localStorage）：只存显示名/默认/记住时间，权威状态一律来自 daemon。 */
export interface DevicePref { name?: string; default?: boolean; rememberedAt?: number; lastSeenAt?: number;deviceId?:string;serial?:string }

// 本地设备清单的存储键必须早于 store 初始化：loadDevicePrefs 在 reactive(store) 里同步调用，
// 键放在后面会落进 TDZ，被 catch 吞成空对象（命名/默认在刷新后丢失）。
const DEVICE_PREFS_KEY = 'adh.devices.v1';

export const CAP_BUFFER_LIMIT = 4500;
const BUCKET_LIMIT = 1500;

function bucketOf(cat: string): 'crypto' | 'net' | 'system' {
  if (cat === 'crypto') return 'crypto';
  if (cat === 'net') return 'net';
  return 'system';
}

export const store = reactive({
  // 连接
  wsState: 'off' as 'off' | 'live' | 'fail',
  // 列表初始加载中（列表只切加载光标、不铺骨架；分页加载走各自面板的 pageLoading）
  capLoading: false,
  // 设备
  devices: [] as DeviceView[],
  devicePrefs: loadDevicePrefs() as Record<string, DevicePref>,
  localUsb: null as Record<string, unknown> | null,
  devicesFailed: false,
  devicesUpdated: 0,
  // 应用
  apps: [] as A.AppInfo[],
  appsError: '',
  appsFailed: false,
  captureEnabled: false,
  scope: new Set<string>(),
  scopeReady:false,scopeError:'',
  // 会话
  sessions: new Map<string, A.Session>(),
  sessionPkg: new Map<string, string>(),
  // 选择（设备+包身份；应用启停不动它）
  chosenPkg: '',
  selectedDeviceKey: '',
  // 记录
  capItems: [] as A.Cap[],
  capDropped: 0,
  capComplete: true,
  capLatest: 0,
  capHasOlder: { crypto: false, system: false, net: false },
  // 服务端「保留窗口内命中多少条」——页脚显示共 N 条，而不是把当前页当全部
  capTotal: { crypto: 0, system: 0, net: 0 },
  // 视图
  view: 'cc' as 'cc' | 'sy' | 'nt' | 'files' | 'dump' | 'settings',
  appDialogOpen: false,
  settingsOpen:false,
  deviceDialogOpen:false,
  backendStatus:'checking' as 'checking'|'ready'|'incompatible'|'unavailable',
  hookSource: null as null | {serial:string;deviceId?:string;package:string;methodId?:string;recordId?:number;session?:string;feature?:string;returnView:'cc'|'sy'|'nt'},
});

// Target selection belongs to this tab. Historical captures carry their own immutable proof.
export function selectedSerial():string{return store.devices.find(d=>d.key===store.selectedDeviceKey)?.serial??'';}
export function selectedIdentity():A.ApiScope{const d=store.devices.find(d=>d.key===store.selectedDeviceKey);return{serial:d?.serial||undefined,deviceId:d?.deviceId,connectionId:d?.connectionId};}
export function selectedStorageKey():string{const d=store.devices.find(d=>d.key===store.selectedDeviceKey);return d?.deviceId??d?.serial??'';}
export function targetKey():string{return selectedStorageKey()+'\n'+(selectedIdentity().connectionId??'')+'\n'+store.chosenPkg;}
A.setApiScopeProvider(()=>({...selectedIdentity(),package:store.chosenPkg||undefined}));
export function matchesSelectedDevice(binding?:A.DeviceBinding):boolean{const d=selectedIdentity();return d.deviceId?binding?.kind==='device-runtime'&&binding.deviceId===d.deviceId:!!d.serial&&binding?.serial===d.serial;}
export function belongsToApp(c:A.Cap):boolean{
  return !!selectedStorageKey()&&!!store.chosenPkg&&matchesSelectedDevice(c.deviceBinding)&&c.package===store.chosenPkg;
}
function stampSession(s: A.Session) {
  if (s.sessionId && s.package) store.sessionPkg.set(s.sessionId, s.package);
}

// ---- 记录（按板块独立限额淘汰，防止高频加解密把网络/系统记录挤空）----
function cacheCaptureBatch(rows:A.Cap[]){
 const groups=new Map<string,{scope:{serial:string;package:string;kind:string};generation:string;rows:any[]}>();
 for(const c of rows){const deviceKey=c.deviceBinding?.kind==='device-runtime'?c.deviceBinding.deviceId:c.deviceBinding?.serial;if(!c.captureGeneration||!deviceKey||!c.package)continue;
  const scope={serial:deviceKey,package:c.package,kind:c.category==='net'?'net-raw':bucketOf(c.category)},key=JSON.stringify([scope,c.captureGeneration]);let g=groups.get(key);if(!g){g={scope,generation:c.captureGeneration,rows:[]};groups.set(key,g);}g.rows.push({...c,order:c.id});
 }for(const g of groups.values())void cacheLogRows(g.scope,g.generation,g.rows);
}
let captureReadEpoch=0;
const queuedCaptures=new Map<number,A.Cap>();let queuedFlush:ReturnType<typeof setTimeout>|null=null;
/** Batch WS notifications; collection/persistence continue independently of DOM refresh. */
export function queueCapture(c:A.Cap){if(!belongsToApp(c))return;queuedCaptures.set(c.id,c);if(queuedFlush!==null)return;queuedFlush=setTimeout(()=>{queuedFlush=null;const byId=new Map(store.capItems.map(c=>[c.id,c])),added={crypto:0,system:0,net:0};for(const c of queuedCaptures.values()){if(!belongsToApp(c))continue;if(!byId.has(c.id))added[bucketOf(c.category)]++;byId.set(c.id,c);}cacheCaptureBatch([...queuedCaptures.values()]);queuedCaptures.clear();const counts={crypto:0,system:0,net:0},kept:A.Cap[]=[];for(const c of [...byId.values()].sort((a,b)=>b.id-a.id)){const key=bucketOf(c.category);if(++counts[key]<=BUCKET_LIMIT)kept.push(c);else store.capHasOlder[key]=true;}store.capItems=kept.reverse();for(const k of ['crypto','system','net'] as const)store.capTotal[k]+=added[k];},100);}
export function capPush(c: A.Cap) {
  if(belongsToApp(c)&&c.captureGeneration)void cacheLogRows({serial:selectedStorageKey(),package:store.chosenPkg,kind:c.category==='net'?'net-raw':bucketOf(c.category)},c.captureGeneration,[{...c,order:c.id}]);
  if(!belongsToApp(c))return;
  if (c.sessionId && c.package) store.sessionPkg.set(c.sessionId, c.package);
  const fresh=!store.capItems.some(x=>x.id===c.id);
  if(!fresh)return;store.capItems.push(c);
  store.capTotal[bucketOf(c.category)]++;
  const b = bucketOf(c.category);
  let cnt = 0;
  for (let i = store.capItems.length - 1; i >= 0; i--) {
    if (bucketOf(store.capItems[i].category) !== b) continue;
    cnt++;
    if (cnt > BUCKET_LIMIT) {
      store.capItems.splice(i, 1);
      store.capHasOlder[b] = true;
    }
  }
}
/** 清空显示：只从内存列表移除匹配记录，不动 daemon/disk。 */
export function capRemoveWhere(fn: (c: A.Cap) => boolean): number {
  const before = store.capItems.length;
  for (let i = store.capItems.length - 1; i >= 0; i--) if (fn(store.capItems[i])) store.capItems.splice(i, 1);
  return before - store.capItems.length;
}

// ---- toast ----
export const toasts = reactive<{ id: number; text: string }[]>([]);
let toastSeq = 0;
export function toast(text: string) {
  const id = ++toastSeq;
  toasts.push({ id, text });
  setTimeout(() => { const i = toasts.findIndex(t => t.id === id); if (i >= 0) toasts.splice(i, 1); }, 2600);
}
export async function checkPanelProtocol(){try{const r=await A.getHealth();store.backendStatus=r.panelProtocol===1?'ready':'incompatible';if(store.backendStatus==='ready')void capLoad();}catch{store.backendStatus='unavailable';}}
export async function refreshNavCounts(){const key=targetKey(),pkg=store.chosenPkg;if(!pkg||store.backendStatus!=='ready')return;try{const rows=await Promise.all(['crypto','system,file','net'].map(category=>A.getCaptures({history:true,package:pkg,category,limit:1})));if(targetKey()!==key)return;for(const [i,k] of ['crypto','system','net'].entries())store.capTotal[k as keyof typeof store.capTotal]=rows[i].matched??0;}catch{/* keep the last confirmed count */}}
export async function capLoad() {
  if(store.backendStatus==='incompatible')return;
  const pkg = store.chosenPkg,key=targetKey(),readEpoch=captureReadEpoch;
  if (!pkg) { store.capItems = []; return; }
  store.capLoading = true;
  try {
    const [rc, rs, rn] = await Promise.all([
      A.getCaptures({ history:true,package: pkg, category: 'crypto', limit: 600 }),
      A.getCaptures({ history:true,package: pkg, category: 'system,file', limit: 600 }),
      A.getCaptures({ history:true,package: pkg, category: 'net', limit: 400 }),
    ]);
    if (targetKey() !== key||readEpoch!==captureReadEpoch) return;
    cacheCaptureBatch([...(rc.captures??rc.items??[]),...(rs.captures??rs.items??[]),...(rn.captures??rn.items??[])]);
    const byId = new Map<number, A.Cap>();
    for (const r of [rc, rs, rn]) {
      for (const c of (r.captures ?? r.items ?? [])) {
        if(belongsToApp(c))byId.set(c.id, c);
        if (c.sessionId && c.package) store.sessionPkg.set(c.sessionId, c.package);
      }
    }
    // 合并这期间通过 WebSocket 新推上来的记录，避免初始请求往返期间丢尾部
    for (const c of store.capItems) {
      if (belongsToApp(c)) byId.set(c.id, c);
    }
    const merged = [...byId.values()].sort((a, b) => a.id - b.id);
    store.capItems = merged;
    store.capHasOlder.crypto = !!rc.hasMore;
    store.capHasOlder.system = !!rs.hasMore;
    store.capHasOlder.net = !!rn.hasMore;
    // 共 N 条 = 服务端按同一筛选算出的命中数（分页游标不影响），拿不到时退回本页长度
    const pageCount = (r: A.CapturesReply) => (r.captures ?? r.items ?? []).filter(belongsToApp).length;
    store.capTotal.crypto = store.backendStatus==='ready'?(rc.matched ?? rc.total ?? pageCount(rc)):pageCount(rc);
    store.capTotal.system = store.backendStatus==='ready'?(rs.matched ?? rs.total ?? pageCount(rs)):pageCount(rs);
    store.capTotal.net = store.backendStatus==='ready'?(rn.matched ?? rn.total ?? pageCount(rn)):pageCount(rn);
    store.capDropped = rc.dropped ?? rs.dropped ?? 0;
    store.capComplete = rc.complete !== false;
    store.capLatest = merged.at(-1)?.id ?? 0;
  } catch {
    // 网络瞬断保旧数据，绝不把已有列表洗成空数组
  } finally {
    if (targetKey() === key&&readEpoch===captureReadEpoch) store.capLoading = false;
  }
}

// 只按包名切作用域：临时传输层 key 波动不清空当前应用已加载的数据。
let lastLoadedPkg = '';
export async function syncCapScope() {
  const key=targetKey();if(key===lastLoadedPkg)return;
  lastLoadedPkg=key;
  store.capItems=[];store.capLatest=0;store.capDropped=0;store.capComplete=true;
  store.capTotal={crypto:0,system:0,net:0};store.capHasOlder={crypto:false,system:false,net:false};
  if(!selectedStorageKey()||!store.chosenPkg){store.capLoading=false;return;}
  await capLoad();
}

// ---- 设备清单（localStorage，仅当前浏览器）：命名、默认设备、记住但暂时没插的设备 ----
export function loadDevicePrefs(): Record<string, DevicePref> {
  try {
    const raw = JSON.parse(localStorage.getItem(DEVICE_PREFS_KEY) ?? '{}') as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
    const out: Record<string, DevicePref> = {};
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
      if (!key || typeof value !== 'object' || value === null) continue;
      const row = value as Record<string, unknown>;
      out[key] = {
        ...(typeof row.name === 'string' && row.name.trim() ? { name: row.name.trim().slice(0, 40) } : {}),
        ...(row.default === true ? { default: true } : {}),
        ...(typeof row.deviceId==='string'&&/^[a-f0-9-]{36}$/i.test(row.deviceId)?{deviceId:row.deviceId}:{}),
        ...(typeof row.serial==='string'&&row.serial.length<=200?{serial:row.serial}:{}),
        ...(typeof row.rememberedAt === 'number' && Number.isFinite(row.rememberedAt) ? { rememberedAt: row.rememberedAt } : {}),
        ...(typeof row.lastSeenAt === 'number' && Number.isFinite(row.lastSeenAt) ? { lastSeenAt: row.lastSeenAt } : {}),
      };
    }
    return out;
  } catch { return {}; }
}
// 多标签同时开会各持一份内存快照；整份覆盖写回会把另一个标签新加的设备冲掉
// （实测：A 页添加设备后，B 页下一次轮询把 localStorage 写回旧清单）。
// 所以写盘前先读磁盘合并；忘记设备则显式从磁盘删除。
function persistDevicePrefs(mode: 'merge' | 'remove' = 'merge', removedKey?: string) {
  try {
    const disk = loadDevicePrefs();
    let next: Record<string, DevicePref>;
    if (mode === 'remove' && removedKey) {
      delete disk[removedKey];
      next = { ...disk };
      for (const [key, pref] of Object.entries(store.devicePrefs)) if (key !== removedKey) next[key] = pref;
    } else {
      next = { ...disk, ...store.devicePrefs };
    }
    store.devicePrefs = next;
    localStorage.setItem(DEVICE_PREFS_KEY, JSON.stringify(next));
  } catch { /* 仅本会话 */ }
}
export function devicePref(key: string): DevicePref { return store.devicePrefs[key] ?? {}; }
/** 显示名：用户命名优先，其次型号，最后串号。 */
export function deviceLabel(d: DeviceView): string {
  const label=d.name||d.model||d.serial||d.deviceId||'Android';
  const connections=d.deviceId&&d.connectionId?store.devices.filter(other=>other.deviceId===d.deviceId&&other.key!==d.key):[];
  if(connections.length){
    const id=d.connectionId!,short=id.slice(0,8),suffix=connections.some(other=>other.connectionId?.slice(0,8)===short)?id:short;
    return `${label} · ${d.online===true&&d.rpc===true?'连接':'已断开连接'} ${suffix}`;
  }
  const duplicates=store.devices.filter(other=>(other.name||other.model||other.serial)===label&&other.serial!==d.serial);
  if(!duplicates.length)return label;
  const identity=d.serial||d.deviceId||d.key,tail=identity.slice(-4),suffix=duplicates.some(other=>(other.serial||other.deviceId||other.key).slice(-4)===tail)?identity:tail;
  return `${label} · ${suffix}`;
}
export function rememberDevice(key: string, name?: string) {
  const current = devicePref(key);
  const device=store.devices.find(d=>d.key===key);
  const clean = (name ?? '').trim().slice(0, 40);
  store.devicePrefs[key] = { ...current, ...(clean ? { name: clean } : {}), ...(device?.deviceId?{deviceId:device.deviceId,serial:device.serial}:{}),rememberedAt: current.rememberedAt ?? Date.now() };
  persistDevicePrefs();
  void refreshDevices();
}
export function renameDevice(key: string, name: string) {
  const current = devicePref(key);
  const clean = name.trim().slice(0, 40);
  store.devicePrefs[key] = { ...current, name: clean, rememberedAt: current.rememberedAt ?? Date.now() };
  persistDevicePrefs();
  void refreshDevices();
}
export function forgetDevice(key: string) {
  delete store.devicePrefs[key];
  persistDevicePrefs('remove', key);
  void refreshDevices();
}

// ---- 设备轮询：失败保旧值 ----
export async function refreshDevices() {
  try {
    const r = await A.getDevices();
    const transports = (r.transports ?? []) as Array<Record<string, unknown>>;
    const usb = r.localUsb ?? null;
    const live: DeviceView[] = transports.map(t => ({
      key: String(t.serial ?? ''),
      serial: String(t.serial ?? ''),
      model: String(t.model ?? t.serial ?? ''),
      state: String(t.state ?? ''),
      link: String(t.link ?? ''),
      observed: t.observed === true ? (usb?.observedPackage as string | undefined) : (typeof t.observed === 'string' ? t.observed : undefined),
      online: t.online as boolean | null,
      rpc: t.rpc === true,
      net: t.net === true || String(t.serial ?? '').includes(':'),
      agent: t.agent && typeof t.agent === 'object' ? (t.agent as DeviceAgent) : null,
    }));
    // Authenticated installation/connection identities are not ADB serial aliases. In particular
    // paired LAN has no serial; retain that fact while still rendering the existing device card.
    for(const raw of r.devices as Array<Record<string,any>>??[]){
      const verified=(raw.connections??[]).filter((c:any)=>c.identityVerified===true);
      const links=verified.filter((c:any)=>c.online===true||store.selectedDeviceKey===String(raw.deviceId)+':'+String(c.connectionId));
      // An ADB serial is discovery, not a replacement for a known authenticated connection.
      // Preserve each CONTROL identity (including the selected closed one) so a poll cannot
      // silently replace stdio with forward, or turn an offline installation into bootstrap.
      const discovered=new Map<string,DeviceView>();
      for(const c of verified){const index=live.findIndex(d=>!d.deviceId&&d.serial===c.serial);if(index>=0){discovered.set(c.serial,live[index]);live.splice(index,1);}}
      const model=String(raw.lastKnown?.info?.info?.model??raw.lastKnown?.info?.model??'Android');
      if(!links.length)live.push({key:String(raw.deviceId),deviceId:String(raw.deviceId),serial:'',model,state:'disconnected',link:'',online:false,rpc:false});
      for(const c of links){
        const serial=typeof c.serial==='string'?c.serial:'',online=c.online===true;
        const row:DeviceView={...discovered.get(serial),key:String(raw.deviceId)+':'+String(c.connectionId),deviceId:String(raw.deviceId),connectionId:String(c.connectionId),transport:c.transport,serial,model,state:online?'device':'disconnected',link:c.transport==='lan'?'lan-tls':c.adbLink??'usb',net:c.transport==='lan'||c.adbLink==='adb-tcp',online,rpc:online};
        live.push(row);
      }
    }
    store.localUsb = usb;
    // 本地观察模式：transports 为空时 localUsb 自己当设备行
    if (usb && !live.length) {
      live.push({
        key: String(usb.transport ?? 'usb'), serial: String(usb.transport ?? 'usb'),
        model: String(usb.model ?? '本地设备'), state: String(usb.linkState ?? ''),
        link: String(usb.transport ?? 'usb'),
        observed: usb.observedPackage as string | undefined,
        online: usb.online as boolean | null,
        appSession: usb.appSession as string | null,
      });
    }
    // 合并本地清单：命名/默认/上次在线，以及「记住但现在没插」的设备
    const now = Date.now();
    let prefsDirty = false;
    for (const device of live) {
      const pref = store.devicePrefs[device.key];
      if (!pref) continue;
      device.name = pref.name;
      device.remembered = true;
      device.seenAt = pref.lastSeenAt;
      // 见到即刷新，但每分钟最多写一次，避免每次轮询都写 localStorage
      if (!pref.lastSeenAt || now - pref.lastSeenAt > 60_000) {
        store.devicePrefs[device.key] = { ...pref, lastSeenAt: now };
        prefsDirty = true;
      }
    }
    for (const [key, pref] of Object.entries(store.devicePrefs)) {
      if (!pref.rememberedAt || live.some(d => d.key === key||!!pref.deviceId&&d.deviceId===pref.deviceId)) continue;
      live.push({ key, deviceId:pref.deviceId,serial:pref.serial??(pref.deviceId?'':key), model: '', state: 'disconnected', link: '', online: false, rpc: false,
        net: key.includes(':'), name: pref.name, remembered: true, seenAt: pref.lastSeenAt });
    }
    store.devices = live;
    if (prefsDirty) persistDevicePrefs();
    store.devicesFailed = false;
    store.devicesUpdated = now;
    if (!store.selectedDeviceKey || !store.devices.some(d => d.key === store.selectedDeviceKey)) {
      // 默认选中本机观察的那台；没有就取第一台（不再维护单独的「默认设备」偏好）
      const pick = store.devices.find(d => d.observed) ?? store.devices[0];
      if (pick) selectDevice(pick.key);
    }
  } catch {
    store.devicesFailed = true; // 保旧列表，只标失败
  }
}

const chosenByDevice=new Map<string,string>();
export function selectDevice(key: string) {
  if (store.selectedDeviceKey === key) return;
  if(store.selectedDeviceKey)chosenByDevice.set(store.selectedDeviceKey,store.chosenPkg);
  store.selectedDeviceKey = key;
  const dev = store.devices.find(d => d.key === key);
  store.chosenPkg=chosenByDevice.get(key)??dev?.observed??'';
  store.apps=[];store.appsError='';store.scope=new Set();
  void refreshApps();void refreshScope();void refreshSessions();
  void syncCapScope();
}

export function choosePackage(pkg: string) {
  if (store.chosenPkg === pkg) return;
  store.chosenPkg = pkg;
  void refreshSessions();
  void syncCapScope();
}

// ---- 应用列表：失败保旧值（scope 涉及手机 su 读盘，只在打开应用弹窗或设置页时拉取）----
export async function refreshScope() {
  const key=targetKey();store.scopeReady=false;store.scopeError='';if(!selectedStorageKey())return;
  try{const s=await A.getScope();if(targetKey()!==key)return;if(!s.ok)throw new Error(s.error||'设备未确认注入范围');store.scope=new Set(s.packages);store.scopeReady=true;}
  catch(e){if(targetKey()===key)store.scopeError=(e as Error).message||'注入范围读取失败';}
}

export async function refreshSessions(){
  const key=targetKey(),identity=selectedIdentity(),pkg=store.chosenPkg;if(!selectedStorageKey()||!pkg)return;
  try{const rows=await A.getAgents(pkg);if(key!==targetKey())return;for(const s of rows){if(s.package===pkg&&(!identity.deviceId||s.deviceBinding?.deviceId===identity.deviceId)&&(!identity.connectionId||s.deviceBinding?.connectionId===identity.connectionId)){store.sessions.set(s.sessionId,s);stampSession(s);}}}
  catch{/* A failed discovery keeps the prior snapshot; it is not proof the Agent disappeared. */}
}

export async function refreshApps() {
  const key=targetKey();if(!selectedStorageKey())return;
  try {
    const r = await A.getApps();
    if(targetKey()!==key)return;
    store.apps = r.apps ?? [];
    store.appsError = r.error ?? '';
    store.captureEnabled = r.capture?.enabled !== false;
    store.appsFailed = false;
  } catch {
    if(targetKey()===key)store.appsFailed = true;
  }
}

watch(() => store.appDialogOpen, open => { if (open) void refreshScope(); });
watch(() => store.settingsOpen, open => { if (open) void refreshScope(); });

// ---- WebSocket ----
let ws: WebSocket | null = null;
let wsRetry = 0;
export function connectWs() {
  const url = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
  try { ws?.close(); } catch { /* noop */ }
  ws = new WebSocket(url);
  ws.onopen = () => { store.wsState = 'live'; wsRetry = 0; void refreshApps();void capLoad();void refreshSessions(); };
  ws.onclose = () => {
    store.wsState = 'off';
    setTimeout(connectWs, Math.min(1500 * ++wsRetry, 8000));
  };
  ws.onerror = () => { store.wsState = 'fail'; };
  ws.onmessage = ev => {
    let m: { type?: string; event?: string; data?: unknown };
    try { m = JSON.parse(String(ev.data)); } catch { return; }
    const d = m.data as Record<string, unknown> | undefined;
    switch (m.event ?? m.type) {
      case 'snapshot':
        store.sessions.clear();
        for (const s of (m.data as A.Session[]) ?? []) { store.sessions.set(s.sessionId, s); stampSession(s); }
        break;
      case 'agent.hello':
        if (d) { const s = d as unknown as A.Session; store.sessions.set(s.sessionId, s); stampSession(s); }
        break;
      case 'agent.maps':
        if (d?.sessionId) {
          const s = store.sessions.get(String(d.sessionId));
          if (s) s.mapsCount = d.mapsCount as number;
        }
        break;
      case 'agent.close':
        if (d?.sessionId) {
          const s = store.sessions.get(String(d.sessionId));
          if (s) s.online = false;
        }
        break;
      case 'capture.new':
        if (d) queueCapture(d as unknown as A.Cap);
        break;
      case 'data.cleared':
        if(d?.deviceId&&d.deviceId!==selectedIdentity().deviceId)break;
        if(d?.serial&&d.serial!==selectedSerial())break;
        if(d?.package&&d.package!==store.chosenPkg)break;
        if(d?.what&&d.what!=='captures')break;
        captureReadEpoch++;store.capLoading=false;for(const kind of ['crypto','system','net'] as const)if(!d?.kind||d.kind===kind){store.capTotal[kind]=0;store.capHasOlder[kind]=false;}
        for(const [id,c]of queuedCaptures)if(!d?.kind||bucketOf(c.category)===d.kind)queuedCaptures.delete(id);
        store.capItems=store.capItems.filter(c=>d?.kind&&bucketOf(c.category)!==d.kind);store.capDropped=0;
        if(d?.generation)for(const kind of d.kind?[String(d.kind),...(d.kind==='net'?['net-raw']:[])]:['crypto','system','net','net-raw'])void clearCachedScope({serial:selectedStorageKey(),package:store.chosenPkg,kind},String(d.generation));
        window.dispatchEvent(new CustomEvent('adh:capture-clear',{detail:d}));
        break;
      case 'devices.changed':
        void refreshDevices();
        break;
      case 'dump.new':
        window.dispatchEvent(new CustomEvent('adh:dump-new', { detail: d }));
        break;
      case 'unpack.done':
      case 'unpack.dex':
        window.dispatchEvent(new CustomEvent('adh:unpack-done', { detail: d }));
        break;
    }
  };
}

// ---- 轮询（设备变更已有 WS track-devices 实时推送，后台隐藏标签页停轮询，不打扰 USB）----
export function startPolling() {
  void checkPanelProtocol();
  void refreshDevices();
  void refreshApps();
  void refreshScope();
  void capLoad();
  setInterval(() => {
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    void refreshDevices();void refreshNavCounts();void refreshSessions();
    if(store.backendStatus!=='ready')void checkPanelProtocol();
  }, 12000);
  setInterval(() => {
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    void refreshApps();
  }, 15000);
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        void refreshDevices();
        void refreshApps();
      }
    });
  }
}

export const appSessions = computed(() => {
  const connectionId=selectedIdentity().connectionId;
  const device=store.devices.find(d=>d.key===store.selectedDeviceKey);
  const closed=!!device?.deviceId&&(device.online===false||device.rpc===false);
  return [...store.sessions.values()].filter(s => s.package === store.chosenPkg&&matchesSelectedDevice(s.deviceBinding)&&(!connectionId||s.deviceBinding?.connectionId===connectionId)).map(s=>closed&&s.online?{...s,online:false}:s);
});
export const liveSession = computed(()=>{
  const online=appSessions.value.filter(s=>s.online),main=online.filter(s=>s.process===s.package);
  const rows=main.length?main:online;
  // No arbitrary process when multiple generations/subprocesses remain.
  const generations=new Set(rows.map(s=>s.pid+':'+(s.deviceBinding?.process.starttimeTicks??'')));
  return generations.size===1?rows.sort((a,b)=>Number(b.connectedAt??0)-Number(a.connectedAt??0))[0]??null:null;
});

// ---- 面板显示偏好（localStorage，仅当前浏览器）----
export interface PanelDisplay { limit: number | null; time: 'time' | 'date'; density: 'standard' | 'compact'; rail: boolean }
const PANEL_DISPLAY_KEY = 'adh.panel.display';
export const DISPLAY_CAPS = [100, 200, 300, 500, 800];
function normalizePanelDisplay(v?: Partial<PanelDisplay> | null): PanelDisplay {
  return {
    limit: v?.limit != null && DISPLAY_CAPS.includes(v.limit) ? v.limit : null,
    time: v?.time === 'date' ? 'date' : 'time',
    density: v?.density === 'compact' ? 'compact' : 'standard',
    rail: v?.rail === true,
  };
}
function readPanelDisplay(): PanelDisplay {
  try { return normalizePanelDisplay(JSON.parse(localStorage.getItem(PANEL_DISPLAY_KEY) ?? '')); }
  catch { return normalizePanelDisplay(); }
}
export const panelDisplay = reactive<PanelDisplay>(readPanelDisplay());
export const hostDisplayCap = reactive({ value: 300 });
export const capDisplayCap = computed(() => panelDisplay.limit ?? hostDisplayCap.value);
export function savePanelDisplay(v?: Partial<PanelDisplay>) {
  Object.assign(panelDisplay, normalizePanelDisplay(v));
  try { localStorage.setItem(PANEL_DISPLAY_KEY, JSON.stringify(panelDisplay)); return true; }
  catch { return false; }
}

// ---- 记录显示：按包隐藏的 category/hook/算法 键（localStorage）----
const hiddenKeyFor = (pkg: string) => `adh.panel.hidden-hooks.v1:${pkg}`;
export const hiddenHooks = reactive(new Set<string>());
let hiddenPkg = '';
function loadHidden() {
  const pkg = store.chosenPkg;
  if (pkg === hiddenPkg) return;
  hiddenPkg = pkg;
  hiddenHooks.clear();
  if (!pkg) return;
  try {
    const saved = JSON.parse(localStorage.getItem(hiddenKeyFor(pkg)) ?? '[]') as unknown;
    if (Array.isArray(saved)) for (const k of saved) if (typeof k === 'string' && k.length < 160) hiddenHooks.add(k);
  } catch { /* 损坏当空集 */ }
}
watch(() => store.chosenPkg, loadHidden, { immediate: true });
export function setHidden(key: string, show: boolean) {
  if (show) hiddenHooks.delete(key); else hiddenHooks.add(key);
  saveHidden();
}
export function resetHidden() {
  hiddenHooks.clear();
  saveHidden();
}
function saveHidden(): boolean {
  if (!store.chosenPkg) return false;
  try {
    if (hiddenHooks.size) localStorage.setItem(hiddenKeyFor(store.chosenPkg), JSON.stringify([...hiddenHooks]));
    else localStorage.removeItem(hiddenKeyFor(store.chosenPkg));
    return true;
  } catch { return false; }
}
export const capVisible = (c: A.Cap) => recordVisible(c, hiddenHooks);
