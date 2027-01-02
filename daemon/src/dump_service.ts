// DEX and SO inventory, complete reads, reconstruction and export.
import {captures} from "./capture_store.ts";
import {type MapsRegion, type DumpMeta} from "./host_types.ts";
import {readMem, readMemEx} from "./memory_service.ts";
import {sessions} from "./session_store.ts";
import {sendCmd} from "./runtime_commands.ts";
import {fetchAllMaps} from "./maps_query.ts";
import {contiguousReadable, packageSoDirs} from "./dump_inventory.ts";
import {dumps, rememberDump} from "./artifact_store.ts";
import {appOwnedSoModules} from "./so_select.ts";
import {classifyDexArtifact} from "./dex.ts";
import {persistArtifact} from "./artifact_service.ts";
import {
  backgroundDexIndexStatus,
  enqueueBackgroundDexIndex,
  ensureDexIndex,
  isDexIndexed,
} from "./dex_index.ts";
import {pullPackageFile, PACKAGE_FILE_READ_CAP} from "./sandbox_fs.ts";
import {createHash} from "node:crypto";
import {checkpoint, executionContext} from "./execution_context.ts";
import {captureFile} from "./storage.ts";
import {existsSync} from "node:fs";
import {writeFile} from "node:fs/promises";
import {broadcast} from "./live_events.ts";
import {log} from "./host_environment.ts";
// ---- module-load events -------------------------------------------------------------------
// `module_watch start` makes the agent emit MODULE_LOAD for every library mapped afterwards. The
// records arrive through the same capture ring as everything else; this reads the structured
// payload back out of them so a caller does not have to hex-decode a capture by hand.
export function moduleLoads(sid: string, limit = 50) {
  return captures
    .filter((c) => c.func === 'MODULE_LOAD' && c.sessionId === sid)
    .slice(-Math.max(1, Math.min(500, limit)))
    .map((c) => {
      try { return { ...JSON.parse(Buffer.from(c.hex, 'hex').toString('utf8')), at: c.ts, captureId: c.id }; }
      catch { return { unparsed: c.hex.slice(0, 120), at: c.ts, captureId: c.id }; }
    });
}


export interface ModuleInfo { name: string; path: string; base: string; end: string; size: number; segs: number; }

export function modulesFromMaps(regions: MapsRegion[]): ModuleInfo[] {
  const by = new Map<string, MapsRegion[]>();
  for (const r of regions) {
    if (!r.path || !/\.(so|apk|jar|oat|odex|vdex|dex)$/.test(r.path)) continue;
    (by.get(r.path) ?? by.set(r.path, []).get(r.path)!).push(r);
  }
  const out: ModuleInfo[] = [];
  for (const [path, regs] of by) {
    const starts = regs.map(r => BigInt('0x' + r.start));
    const ends = regs.map(r => BigInt('0x' + r.end));
    const base = starts.reduce((m, v) => (v < m ? v : m));
    const end = ends.reduce((m, v) => (v > m ? v : m));
    out.push({ name: path.split('/').pop()!, path, base: base.toString(16), end: end.toString(16), size: Number(end - base), segs: regs.length });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}


// Reconstruct a loaded .so from memory into a valid ELF (SoFixer-lite):
// file offsets are laid out == virtual addresses, section headers dropped,
// program headers preserved so PT_DYNAMIC (dynsym/dynstr) resolves for analysis.
export async function reconstructSo(sid: string, baseHex: string): Promise<Buffer> {
  const base = BigInt('0x' + baseHex);
  const ehdr = await readMem(sid, base, 64);
  if (ehdr.length < 64 || ehdr.readUInt32LE(0) !== 0x464c457f) throw new Error('no ELF header at base');
  if (ehdr[4] !== 2) throw new Error('only ELF64 supported in v0.2');
  const phoff = ehdr.readBigUInt64LE(32);
  const phentsize = ehdr.readUInt16LE(54);
  const phnum = ehdr.readUInt16LE(56);
  if (phnum === 0 || phentsize < 56) throw new Error('bad program headers');
  const phBuf = await readMem(sid, base + phoff, phnum * phentsize);

  // pass 1: find minVaddr & maxEnd over PT_LOAD so non-zero minVaddr ELFs align properly (ADH-12).
  let minVaddr: bigint | null = null;
  let maxEnd = 0n;
  const loads: { vaddr: bigint; filesz: bigint; memsz: bigint }[] = [];
  for (let i = 0; i < phnum; i++) {
    const p = phBuf.subarray(i * phentsize);
    if (p.readUInt32LE(0) !== 1) continue;              // PT_LOAD
    const vaddr = p.readBigUInt64LE(16);
    const filesz = p.readBigUInt64LE(32);
    const memsz = p.readBigUInt64LE(40);
    if (filesz > memsz) throw new Error(`PT_LOAD at +0x${vaddr.toString(16)} filesz exceeds memsz`);
    loads.push({ vaddr, filesz, memsz });
    if (minVaddr === null || vaddr < minVaddr) minVaddr = vaddr;
    if (vaddr + memsz > maxEnd) maxEnd = vaddr + memsz;
  }
  if (minVaddr === null) throw new Error('no PT_LOAD segments');
  const imgSize = maxEnd - minVaddr;
  if (imgSize <= 0n || imgSize > 512n * 1024n * 1024n) throw new Error('implausible image size');
  const loadBias = base - minVaddr;
  const image = Buffer.alloc(Number(imgSize));

  // pass 2: copy each PT_LOAD's file bytes to file offset == (vaddr - minVaddr).
  for (const { vaddr, filesz } of loads) {
    if (filesz === 0n) continue;
    const seg = await readMemEx(sid, loadBias + vaddr, Number(filesz));
    if (!seg.complete) {
      throw new Error(`PT_LOAD file bytes at +0x${vaddr.toString(16)} short read: ${seg.read}/${seg.requested} bytes`
        + (seg.error ? ` (${seg.error})` : ''));
    }
    seg.buf.copy(image, Number(vaddr - minVaddr));
  }
  // rewrite ehdr in image: drop section headers
  ehdr.copy(image, 0, 0, 64);
  image.writeBigUInt64LE(0n, 40);   // e_shoff = 0
  image.writeUInt16LE(0, 60);       // e_shnum = 0
  image.writeUInt16LE(0, 62);       // e_shstrndx = 0
  // rewrite each phdr: p_offset = p_vaddr - minVaddr, p_filesz = p_memsz
  for (let i = 0; i < phnum; i++) {
    const off = Number(phoff) + i * phentsize;
    if (off + 56 > image.length) break;
    const vaddr = image.readBigUInt64LE(off + 16);
    const memsz = image.readBigUInt64LE(off + 40);
    image.writeBigUInt64LE(vaddr >= minVaddr ? vaddr - minVaddr : 0n, off + 8);
    image.writeBigUInt64LE(memsz, off + 32);
  }
  return image;
}

// Per-session LRU cache for live dynamic symbol tables (ADH-12: avoids re-dumping 20-80 MiB .so).
const _dynSymCache = new Map<string, { addr: bigint; size: bigint; name: string; kind: 'func' | 'object' }[]>();
const DYN_SYM_CACHE_MAX = 64;

export function invalidateDynSymCache(sid?: string): void {
  if (!sid) { _dynSymCache.clear(); return; }
  for (const k of _dynSymCache.keys()) {
    if (k.startsWith(`${sid}:`)) _dynSymCache.delete(k);
  }
}

export async function readDynSymbolsLiveCached(
  sid: string,
  baseHex: string,
): Promise<{ addr: bigint; size: bigint; name: string; kind: 'func' | 'object' }[] | null> {
  const norm = baseHex.replace(/^0x/i, '').toLowerCase();
  const key = `${sid}:${norm}`;
  const hit = _dynSymCache.get(key);
  if (hit) {
    _dynSymCache.delete(key);
    _dynSymCache.set(key, hit);
    return hit;
  }
  const syms = await readDynSymbolsLive(sid, norm);
  if (syms && syms.length > 0) {
    if (_dynSymCache.size >= DYN_SYM_CACHE_MAX) {
      const oldest = _dynSymCache.keys().next().value;
      if (oldest !== undefined) _dynSymCache.delete(oldest);
    }
    _dynSymCache.set(key, syms);
  }
  return syms;
}

/**
 * Fast surgical ELF64 dynamic symbol reader: reads ONLY ehdr + phdrs + PT_DYNAMIC + hash +
 * .dynsym + .dynstr (~50-300 KiB total) instead of dumping a 50+ MiB .so image over ADB.
 * Returns null if the mapping is not a readable ELF64 with PT_DYNAMIC so callers can fall back.
 */
export async function readDynSymbolsLive(
  sid: string,
  baseHex: string,
): Promise<{ addr: bigint; size: bigint; name: string; kind: 'func' | 'object' }[] | null> {
  const base = BigInt('0x' + baseHex.replace(/^0x/i, ''));
  const ehdr = await readMem(sid, base, 64);
  if (ehdr.length < 64 || ehdr.readUInt32LE(0) !== 0x464c457f || ehdr[4] !== 2) return null;
  const phoff = ehdr.readBigUInt64LE(32);
  const phentsize = ehdr.readUInt16LE(54);
  const phnum = ehdr.readUInt16LE(56);
  if (phnum === 0 || phnum > 128 || phentsize < 56) return null;
  const phBuf = await readMem(sid, base + phoff, phnum * phentsize);
  if (phBuf.length < phnum * phentsize) return null;

  let minVaddr: bigint | null = null;
  let maxEnd = 0n;
  let dynVaddr: bigint | null = null;
  let dynFilesz = 0n;
  for (let i = 0; i < phnum; i++) {
    const o = i * phentsize;
    const type = phBuf.readUInt32LE(o);
    const vaddr = phBuf.readBigUInt64LE(o + 16);
    const filesz = phBuf.readBigUInt64LE(o + 32);
    const memsz = phBuf.readBigUInt64LE(o + 40);
    if (type === 1) {
      if (minVaddr === null || vaddr < minVaddr) minVaddr = vaddr;
      if (vaddr + memsz > maxEnd) maxEnd = vaddr + memsz;
    } else if (type === 2) {
      dynVaddr = vaddr;
      dynFilesz = filesz;
    }
  }
  if (minVaddr === null || dynVaddr === null || dynFilesz < 16n) return null;
  const imgSize = maxEnd - minVaddr;
  if (imgSize <= 0n || imgSize > 512n * 1024n * 1024n) return null;
  const loadBias = base - minVaddr;
  const toVa = (p: bigint) => (p >= base && p < base + imgSize ? p : loadBias + p);

  const dynReadLen = Math.min(Number(dynFilesz), 65536);
  const dynBuf = await readMem(sid, loadBias + dynVaddr, dynReadLen);
  if (dynBuf.length < 16) return null;

  let symtab: bigint | null = null, strtab: bigint | null = null, strsz = 0n;
  let hash: bigint | null = null, gnuHash: bigint | null = null;
  for (let o = 0; o + 16 <= dynBuf.length; o += 16) {
    const tag = dynBuf.readBigUInt64LE(o);
    const val = dynBuf.readBigUInt64LE(o + 8);
    if (tag === 0n) break;
    if (tag === 6n) symtab = val;
    else if (tag === 5n) strtab = val;
    else if (tag === 10n) strsz = val;
    else if (tag === 4n) hash = val;
    else if (tag === 0x6ffffef5n) gnuHash = val;
  }
  if (symtab === null || strtab === null) return [];
  const symVa = toVa(symtab);
  const strVa = toVa(strtab);

  let count = 0;
  if (hash !== null) {
    const hBuf = await readMem(sid, toVa(hash), 8);
    if (hBuf.length >= 8) count = hBuf.readUInt32LE(4);
  }
  if ((!count || count > 200000) && gnuHash !== null) {
    const ghVa = toVa(gnuHash);
    const ghHdr = await readMem(sid, ghVa, 16);
    if (ghHdr.length >= 16) {
      const nbuckets = ghHdr.readUInt32LE(0);
      const symoffset = ghHdr.readUInt32LE(4);
      const bloomSize = ghHdr.readUInt32LE(8);
      if (nbuckets > 0 && nbuckets <= 200000 && bloomSize <= 200000) {
        const bucketsVa = ghVa + 16n + BigInt(bloomSize) * 8n;
        const bucketsBuf = await readMem(sid, bucketsVa, nbuckets * 4);
        let maxBucket = 0;
        for (let b = 0; b + 4 <= bucketsBuf.length; b += 4) {
          const idx = bucketsBuf.readUInt32LE(b);
          if (idx > maxBucket) maxBucket = idx;
        }
        if (maxBucket >= symoffset) {
          const chainsVa = bucketsVa + BigInt(nbuckets) * 4n;
          let idx = maxBucket;
          let step = 0;
          while (step < 16384) {
            const cBuf = await readMem(sid, chainsVa + BigInt(idx - symoffset) * 4n, 256);
            if (cBuf.length < 4) break;
            let done = false;
            for (let off = 0; off + 4 <= cBuf.length; off += 4, idx++, step++) {
              const w = cBuf.readUInt32LE(off);
              if (w & 1) { count = idx + 1; done = true; break; }
            }
            if (done) break;
          }
        } else if (symoffset > 0) {
          count = symoffset;
        }
      }
    }
  }
  if (!count || count > 200000) {
    count = strVa > symVa ? Math.min(200000, Number((strVa - symVa) / 24n)) : 0;
  }
  if (!count) return [];
  count = Math.min(count, 200000);

  const symBuf = await readMem(sid, symVa, count * 24);
  const strLen = strsz > 0n ? Math.min(Number(strsz), 16 * 1024 * 1024) : 4 * 1024 * 1024;
  const strBuf = await readMem(sid, strVa, strLen);
  if (!symBuf.length || !strBuf.length) return [];

  const SHT: Record<number, 'func' | 'object'> = { 2: 'func', 1: 'object' };
  const syms: { addr: bigint; size: bigint; name: string; kind: 'func' | 'object' }[] = [];
  const actualCount = Math.min(count, Math.floor(symBuf.length / 24));
  for (let i = 0; i < actualCount; i++) {
    const o = i * 24;
    const nameOff = symBuf.readUInt32LE(o);
    const info = symBuf[o + 4];
    const shndx = symBuf.readUInt16LE(o + 6);
    const value = symBuf.readBigUInt64LE(o + 8);
    const size = symBuf.readBigUInt64LE(o + 16);
    if (!nameOff || shndx === 0 || value === 0n) continue;
    if (nameOff >= strBuf.length) continue;
    let end = nameOff;
    while (end < strBuf.length && strBuf[end] !== 0) end++;
    if (end === nameOff) continue;
    const kind = SHT[info & 0xf];
    if (!kind) continue;
    syms.push({ addr: value, size, name: strBuf.toString('utf8', nameOff, Math.min(end, nameOff + 200)), kind });
  }
  syms.sort((a, b) => (a.addr < b.addr ? -1 : a.addr > b.addr ? 1 : 0));
  return syms;
}


const SO_REASSEMBLY_NOTE = 'reassembled from memory: offsets == vaddrs, section headers dropped, not byte-exact';


const ELF_MAGIC = 0x464c457f;


export function sessionPackage(sid: string): string {
  const pkg = sessions.get(sid)?.package ?? '';
  if (!pkg || pkg === '?') throw new Error('session has no package');
  return pkg;
}


async function loadMaps(sid: string): Promise<MapsRegion[]> {
  return (await fetchAllMaps(sid, { timeoutMs: 30_000 })) as MapsRegion[];
}

export interface ObservedArtDexSummary {
  total: number;
  enumerated: number;
  observedAt: number;
  sessionId: string;
  package: string;
}

const observedArtDexBySession = new Map<string, ObservedArtDexSummary>();
const observedArtDexByPackage = new Map<string, ObservedArtDexSummary>();
const MAX_OBSERVED_ART_ENTRIES = 256;

function putBounded<K, V>(map: Map<K, V>, key: K, val: V): void {
  if (map.has(key)) map.delete(key);
  else if (map.size >= MAX_OBSERVED_ART_ENTRIES) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, val);
}

/** Remember the latest ART-enumerated DexFile count per session & package so `dex_index_search` can warn when indexed DEXes lag behind live ART DEXes. */
export function recordObservedArtDex(sessionId: string, pkg: string, total: number, enumerated = total): void {
  if (!Number.isFinite(total) || total <= 0) return;
  const entry: ObservedArtDexSummary = {
    total: Math.trunc(total),
    enumerated: Math.max(0, Math.trunc(enumerated)),
    observedAt: Date.now(),
    sessionId,
    package: pkg && pkg !== '?' ? pkg : '',
  };
  if (sessionId) putBounded(observedArtDexBySession, sessionId, entry);
  if (entry.package) putBounded(observedArtDexByPackage, entry.package, entry);
}

export function getObservedArtDexCount(scope: { session?: string; package?: string }): ObservedArtDexSummary | undefined {
  const sid = typeof scope.session === 'string' ? scope.session.trim() : '';
  const pkg = typeof scope.package === 'string' ? scope.package.trim() : '';
  if (sid && observedArtDexBySession.has(sid)) return observedArtDexBySession.get(sid);
  if (pkg && observedArtDexByPackage.has(pkg)) return observedArtDexByPackage.get(pkg);
  if (sid) {
    const sPkg = sessions.get(sid)?.package;
    if (sPkg && sPkg !== '?' && observedArtDexByPackage.has(sPkg)) return observedArtDexByPackage.get(sPkg);
  }
  return undefined;
}

export function clearObservedArtDex(): void {
  observedArtDexBySession.clear();
  observedArtDexByPackage.clear();
}

/** Page through agent `art_dexfiles` (48 KiB per frame) so 200+ DEX apps never overflow MAX_RESULT (ADH-10). */
export async function fetchAllArtDexFiles(sid: string): Promise<{ ok: boolean; count: number; total: number; truncated: boolean; dexfiles: any[]; classLoaderCount?: number }> {
  const all: any[] = [];
  let offset = 0;
  let total = 0;
  let classLoaderCount: number | undefined;
  let moreRemaining = false;
  const MAX_PAGES = 32;
  for (let page = 0; page < MAX_PAGES; page++) {
    const args = offset > 0 ? { offset, limit: 256 } : {};
    const reply = await sendCmd(sid, 'art_dexfiles', args, 30_000);
    if (!reply || reply.ok === false) {
      if (page === 0) return { ok: false, count: 0, total: 0, truncated: false, dexfiles: [] };
      moreRemaining = true;
      break;
    }
    const batch = Array.isArray(reply.dexfiles) ? reply.dexfiles : [];
    for (const d of batch) all.push(d);
    total = Math.max(total, Number(reply.total ?? all.length));
    if (reply.classLoaderCount !== undefined) classLoaderCount = Number(reply.classLoaderCount);
    if (reply.truncated !== true && reply.hasMore !== true) {
      moreRemaining = false;
      break;
    }
    const nextOff = Number(reply.nextOffset);
    if (!Number.isSafeInteger(nextOff) || nextOff <= offset || batch.length === 0) {
      moreRemaining = true;
      break;
    }
    offset = nextOff;
    moreRemaining = page === MAX_PAGES - 1;
  }
  const effectiveTotal = Math.max(total, all.length);
  const truncated = moreRemaining || all.length < effectiveTotal;
  if (effectiveTotal > 0) {
    recordObservedArtDex(sid, sessions.get(sid)?.package ?? '', effectiveTotal, all.length);
  }
  return {
    ok: true,
    count: all.length,
    total: effectiveTotal,
    truncated,
    dexfiles: all,
    ...(classLoaderCount !== undefined ? { classLoaderCount } : {}),
  };
}


// Four bytes at the load base. A failure leaves the row unknown instead of failing the inventory.
async function elfAt(sid: string, base: string): Promise<boolean | null> {
  try {
    const mem = await readMemEx(sid, BigInt('0x' + base.replace(/^0x/i, '')), 4);
    if (mem.buf.length < 4) return false;
    return mem.buf.readUInt32LE(0) === ELF_MAGIC;
  } catch {
    return null;
  }
}


export async function inventoryUnpack(sid: string,options:{probeDex?:boolean}={}) {
  const pkg = sessionPackage(sid);
  const regions = await loadMaps(sid);
  // Runtime VM enumeration is controller-only. A normal SO/maps GET must not acquire an
  // owner or invoke ART just because it shares this inventory with an explicit DEX workflow.
  const probeDex=sessions.get(sid)?.route?.kind!=='device-runtime'||options.probeDex===true;
  const art = probeDex ? await fetchAllArtDexFiles(sid) : null;
  const listed = Array.isArray(art?.dexfiles) ? art.dexfiles : [];
  const dexes = listed.map((dex: any) => {
    const begin = String(dex.begin ?? '');
    const declared = Number(dex.size ?? 0);
    const readable = begin && declared > 0 ? contiguousReadable(regions, begin, declared) : 0;
    const saved = [...dumps.values()].find((item) =>
      item.package === pkg && (item.kind === 'dex' || item.kind === 'cdex') && item.complete === true
      && String(item.addr ?? '').replace(/^0x/i, '') === begin.replace(/^0x/i, ''));
    return {
      begin, declared, readable,
      format: dex.format ?? 'dex',
      status: readable === declared && declared > 0 ? 'ready' : 'short',
      ...(saved ? { sha256: saved.sha256, savedSize: saved.size } : {}),
    };
  });
  const mods = appOwnedSoModules(modulesFromMaps(regions), pkg);
  const loaded = [];
  for (const mod of mods) {
    const saved = [...dumps.values()].find((item) =>
      item.package === pkg && item.kind === 'so' && item.complete === true && item.tag === mod.name);
    loaded.push({
      name: mod.name, path: mod.path, base: mod.base, size: mod.size,
      elf: await elfAt(sid, mod.base),
      ...(saved ? { sha256: saved.sha256, savedSize: saved.size } : {}),
    });
  }
  const names = new Set(mods.map((mod) => mod.name));
  const packaged = [];
  const seen = new Set<string>();
  for (const dir of packageSoDirs(mods.map((mod) => mod.path), pkg)) {
    let entries: any[] = [];
    try {
      const listed = await sendCmd(sid, 'list_dir', { path: dir }, 15_000);
      if (listed?.ok && Array.isArray(listed.entries)) entries = listed.entries;
    } catch { /* a missing files dir is normal */ }
    for (const entry of entries) {
      if (entry?.type !== 'f' || !String(entry.name ?? '').endsWith('.so')) continue;
      const path = `${dir}/${entry.name}`;
      if (seen.has(path)) continue;
      seen.add(path);
      packaged.push({
        name: String(entry.name), path, size: Number(entry.size ?? 0),
        loaded: names.has(String(entry.name)),
      });
    }
  }
  packaged.sort((a, b) => a.name.localeCompare(b.name));
  const session = sessions.get(sid);
  return {
    ok: true, session: sid, package: pkg, pid: session?.pid ?? 0, process: session?.process ?? pkg,
    dexes, loaded, packaged,dexProbe:probeDex?{state:'observed',requiresWrite:false}:{state:'not-requested',requiresWrite:true,tool:'art_dexfiles',note:'DEX枚举需要独立授权写意图；此回复仅观察maps/SO，不证明DEX不存在。'},
  };
}


// Read one declared dex. A short mapping is not stored. A standard dex is stored only after its
// class table walks; a compact dex has no walker here, so a full read is stored and named cdex.
//
// The return shape declares every field optional-on-some-branch (error/status on failure,
// dedup/carrier/classes on success) instead of a union, because `strictNullChecks` is off and
// callers read those fields after a plain `.saved` check.
export interface UnpackedDexRow {
  begin: string; size: number; saved: boolean; readable?: number;
  error?: string; status?: string; dedup?: boolean; sha256?: string;
  bytes?: number; path?: string; format?: string;
  carrier?: boolean; classes?: number; methods?: number;
  indexed?: boolean; indexCached?: boolean; indexElapsedMs?: number;
}

/** O(1) DEX header validation + class/method count extraction without decoding string/method pools. */
function parseDexHeaderCounts(buf: Buffer): { valid: boolean; classes: number; methods: number; error?: string } {
  if (buf.length < 112 || !(buf[0] === 0x64 && buf[1] === 0x65 && buf[2] === 0x78 && buf[3] === 0x0a)) {
    return { valid: false, classes: 0, methods: 0, error: 'not a dex (bad magic)' };
  }
  const u32 = (o: number) => buf.readUInt32LE(o);
  const stringIdsSize = u32(56), stringIdsOff = u32(60);
  const typeIdsSize = u32(64), typeIdsOff = u32(68);
  const protoIdsSize = u32(72), protoIdsOff = u32(76);
  const fieldIdsSize = u32(80), fieldIdsOff = u32(84);
  const methodIdsSize = u32(88), methodIdsOff = u32(92);
  const classDefsSize = u32(96), classDefsOff = u32(100);
  if (
    stringIdsOff + stringIdsSize * 4 > buf.length ||
    typeIdsOff + typeIdsSize * 4 > buf.length ||
    protoIdsOff + protoIdsSize * 12 > buf.length ||
    fieldIdsOff + fieldIdsSize * 8 > buf.length ||
    methodIdsOff + methodIdsSize * 8 > buf.length ||
    classDefsOff + classDefsSize * 32 > buf.length
  ) {
    return { valid: false, classes: 0, methods: 0, error: 'truncated dex header tables' };
  }
  return { valid: true, classes: classDefsSize, methods: methodIdsSize };
}

export async function unpackOneDex(
  sid: string, beginHex: string, size: number,
  opts?: { tag?: string; note?: string; skipIndex?: boolean },
): Promise<UnpackedDexRow> {
  const pkg = sessionPackage(sid);
  const begin = beginHex.replace(/^0x/i, '');
  if (!begin || !Number.isSafeInteger(size) || size <= 0 || size > (256 << 20)) {
    return { begin, size, saved: false, error: 'invalid address/size' };
  }
  const mem = await readMemEx(sid, BigInt('0x' + begin), size);
  if (!mem.complete) {
    return { begin, size, readable: mem.read, saved: false, status: 'short' };
  }
  const magic = mem.buf.subarray(0, 4).toString('latin1');
  let carrier: boolean | undefined;
  let classes: number | undefined;
  let methods: number | undefined;
  let indexed: boolean | undefined;
  let indexCached: boolean | undefined;
  let indexElapsedMs: number | undefined;
  if (magic === 'dex\n') {
    const hdr = parseDexHeaderCounts(mem.buf);
    if (!hdr.valid) return { begin, size, readable: mem.read, saved: false, error: hdr.error || 'not a dex' };
    const shape = classifyDexArtifact(mem.buf.length, hdr.classes, hdr.methods);
    carrier = shape.carrier; classes = shape.classes; methods = shape.methods;
  } else if (magic !== 'cdex') {
    return { begin, size, readable: mem.read, saved: false, error: 'not a dex' };
  }
  const { meta, dedup } = await persistArtifact(mem.buf, {
    source: 'region', addr: begin, tag: opts?.tag || 'dex-all', sessionId: sid, package: pkg,
  }, { requestedSize: size, complete: true, note: opts?.note });
  if (magic === 'dex\n') {
    if (opts?.skipIndex) {
      const already = isDexIndexed(meta.sha256);
      indexed = already;
      indexCached = already;
      indexElapsedMs = 0;
    } else {
      try {
        const doc = ensureDexIndex(mem.buf, { sha: meta.sha256 });
        const shape = classifyDexArtifact(mem.buf.length, doc.counts?.classes ?? classes ?? 0, doc.counts?.methods ?? methods ?? 0);
        carrier = shape.carrier; classes = shape.classes; methods = shape.methods;
        indexed = true;
        indexCached = doc.cached;
        indexElapsedMs = doc.elapsedMs;
      } catch {
        indexed = false;
      }
    }
  }
  return {
    begin, size, readable: mem.read, saved: true, dedup, sha256: meta.sha256, bytes: meta.size,
    path: meta.path, format: meta.kind,
    ...(carrier === undefined ? {} : { carrier, classes, methods }),
    ...(indexed === undefined ? {} : { indexed }),
    ...(indexCached === undefined ? {} : { indexCached }),
    ...(indexElapsedMs === undefined ? {} : { indexElapsedMs }),
  };
}


/** Pull an on-disk package .so (APK lib/ or private files/) onto the host artifact store. */
export async function pullPackageSo(pkg: string, path: string, name?: string) {
  const label = (name || path.split('/').pop() || 'lib.so').trim() || 'lib.so';
  const r = await pullPackageFile(pkg, path);
  if (r.truncated || !r.b64) {
    return {
      saved: false, name: label, path,
      error: `文件过大或未读到（上限 ${Math.floor(PACKAGE_FILE_READ_CAP / 1048576)} MiB，实际 ${r.fsize} B）`,
      fsize: r.fsize,
    };
  }
  const buf = Buffer.from(r.b64, 'base64');
  const { meta, dedup } = await persistArtifact(buf, {
    source: 'package-so', addr: '', tag: label, sessionId: '', package: pkg,
  }, { note: path, requestedSize: r.fsize, complete: !r.truncated });
  return {
    saved: true, dedup, name: label, path,
    sha256: meta.sha256, size: meta.size, kind: meta.kind, fsize: r.fsize,
  };
}


export async function dumpOneAppSo(sid: string, base: string, name: string) {
  const pkg = sessionPackage(sid);
  try {
    const buf = await reconstructSo(sid, base.replace(/^0x/i, ''));
    const sha = createHash('sha256').update(buf).digest('hex');
    const existing = dumps.get(sha);
    if (existing) return { name, base, saved: true, dedup: true, sha256: sha, size: buf.length, elf: true };
    checkpoint();
    const path = captureFile(`${sha.slice(0, 16)}.so`);
    if (!existsSync(path)) await writeFile(path, buf);
    const meta: DumpMeta = {
      sha256: sha, size: buf.length, requestedSize: buf.length, complete: true,
      source: 'so-reassembly', note: SO_REASSEMBLY_NOTE,
      addr: base.replace(/^0x/i, ''), tag: name, sessionId: sid, package: pkg,
      capturedAt: Date.now(), path, kind: 'so',
    };
    rememberDump(meta);
    broadcast('dump.new', meta);

    return { name, base, saved: true, dedup: false, sha256: sha, size: buf.length, elf: true };
  } catch (e) {
    const message = (e as Error).message;
    return { name, base, saved: false, elf: message.includes('no ELF header') ? false : undefined, error: message };
  }
}


// Dump the selected app's own loaded .so files. System libraries stay out (see appOwnedSoModules).
// A segment that cannot be read in full is a failure for that file: nothing truncated is saved.
export async function dumpAppSo(sid: string) {
  const session = sessions.get(sid);
  const pkg = session?.package ?? '';
  if (!pkg || pkg === '?') throw new Error('session has no package');
  const regions = await loadMaps(sid);
  const mods = appOwnedSoModules(modulesFromMaps(regions), pkg);
  const modules: { name: string; path: string; sha256?: string; size?: number; dedup?: boolean; error?: string }[] = [];
  let dumped = 0, deduped = 0, failed = 0;
  for (const mod of mods) {
    try {
      const buf = await reconstructSo(sid, mod.base);
      const sha = createHash('sha256').update(buf).digest('hex');
      const existing = dumps.get(sha);
      if (existing) {
        dumped++; deduped++;
        modules.push({ name: mod.name, path: mod.path, sha256: sha, size: buf.length, dedup: true });
        continue;
      }
      checkpoint();
    const path = captureFile(`${sha.slice(0, 16)}.so`);
      if (!existsSync(path)) await writeFile(path, buf);
      const meta: DumpMeta = {
        sha256: sha, size: buf.length, requestedSize: buf.length, complete: true,
        source: 'so-reassembly', note: SO_REASSEMBLY_NOTE,
        addr: mod.base, tag: mod.name, sessionId: sid, package: pkg, capturedAt: Date.now(), path, kind: 'so',
      };
      rememberDump(meta);
      broadcast('dump.new', meta);

      dumped++;
      modules.push({ name: mod.name, path: mod.path, sha256: sha, size: buf.length, dedup: false });
    } catch (e) {
      failed++;
      modules.push({ name: mod.name, path: mod.path, error: (e as Error).message });
    }
  }
  log(`[dump] app so ${sid} ${pkg}: ${dumped}/${mods.length} (dedup ${deduped}, failed ${failed})`);
  return { ok: true, session: sid, package: pkg, count: mods.length, dumped, deduped, failed, modules };
}


// ---- dex header repair ----------------------------------------------------
// (adler32 also exists in dex.ts for dex rebuild — kept here too since repairDexHeader
//  is a dump-engine concern; the duplication is one tiny pure function.)
function adler32(buf: Buffer, start = 0): number {
  let a = 1, b = 0; const MOD = 65521;
  for (let i = start; i < buf.length; i++) {
    a = (a + buf[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}


// Repair a dumped dex's self-describing header fields (mutates buf):
//   file_size@32 = length ; signature@12(20) = SHA-1(bytes[32..]) ; checksum@8 = adler32(bytes[12..])
// Order matters: file_size is covered by signature & checksum; signature is covered by checksum.
export function repairDexHeader(buf: Buffer): { fileSize: number; checksum: string; signature: string; magicOk: boolean } {
  const magicOk = buf.length >= 40 && buf[0] === 0x64 && buf[1] === 0x65 && buf[2] === 0x78 && buf[3] === 0x0a;
  const fileSize = buf.length;
  buf.writeUInt32LE(fileSize, 32);
  const sig = createHash('sha1').update(buf.subarray(32)).digest();
  sig.copy(buf, 12);
  const checksum = adler32(buf, 12);
  buf.writeUInt32LE(checksum, 8);
  return { fileSize, checksum: checksum.toString(16).padStart(8, '0'), signature: sig.toString('hex'), magicOk };
}


export type DexIndexMode = 'auto' | 'skip' | 'full';

export interface DumpAllDexOptions {
  tag?: string;
  notePrefix?: string;
  /** Optional 0-based index into art_dexfiles to resume a paginated/truncated dump (default 0). */
  startIndex?: number;
  /** Optional max number of DEX entries to process in this call (1..2048; default unbounded up to operation time budget). */
  maxDexes?: number;
  /** SQLite indexing strategy: 'auto' (default: sync up to syncIndexBudgetMs then finish in background), 'skip' (dump only), 'full' (sync all). */
  indexMode?: DexIndexMode;
  /** Wall-clock budget (ms) for synchronous SQLite indexing in indexMode='auto' before deferring remaining DEXes to background (default 45000). */
  syncIndexBudgetMs?: number;
  /** Safety margin (ms) before operation deadline to stop cleanly with truncated:true + nextStartIndex (default 15000). */
  deadlineMarginMs?: number;
  /** Injectable test hooks for deterministic offline verification without a live agent. */
  remainingMs?: () => number;
  listDexFiles?: (sid: string) => Promise<{ ok: boolean; count: number; total: number; truncated?: boolean; dexfiles: any[] }>;
  loadRegions?: (sid: string) => Promise<MapsRegion[]>;
  unpackOne?: typeof unpackOneDex;
  onSaved?: (entry: Record<string, unknown>) => void | Promise<void>;
}

const STOP_LOOP_ERROR_CODES = new Set(['DEADLINE_EXCEEDED', 'CANCEL_REQUESTED', 'TASK_PAUSED', 'HOST_CLOSED']);
const DEFAULT_SYNC_INDEX_BUDGET_MS = 45_000;

// Enumerate the app's DEX files, dump each, and say what each one IS.
//
// "14 dex dumped" is not an answer. A packed target hands you a carrier whose header parses but
// which holds the packer's shell rather than the app's code (see classifyDexArtifact); reporting a
// count alone makes that one look exactly like the real ones. Each entry is classified in O(1) from
// its DEX header and indexed in compact SQLite v3 within a bounded synchronous budget (default 45s
// in indexMode="auto"), deferring any remaining DEXes to a non-blocking background queue so 70+ DEX
// commercial apps never stall MCP calls for minutes.
//
// Never silently truncates: always reports explicit totalDexFiles, dumpedCount, skippedCount,
// remainingCount, truncated, truncationReason, and nextStartIndex so large 50–100+ DEX apps
// can resume cleanly via startIndex / maxDexes instead of silently dropping unvisited DEXes.
export async function dumpAllDex(sid: string, opts?: DumpAllDexOptions) {
  let startIndex = 0;
  if (opts?.startIndex !== undefined && opts?.startIndex !== null) {
    const n = Number(opts.startIndex);
    if (!Number.isSafeInteger(n) || n < 0) {
      throw Object.assign(new Error(`startIndex must be a non-negative integer (got ${opts.startIndex})`), { status: 400 });
    }
    startIndex = n;
  }
  let maxDexes: number | undefined;
  if (opts?.maxDexes !== undefined && opts?.maxDexes !== null) {
    const n = Number(opts.maxDexes);
    if (!Number.isSafeInteger(n) || n < 1 || n > 2048) {
      throw Object.assign(new Error(`maxDexes must be an integer in 1..2048 (got ${opts.maxDexes})`), { status: 400 });
    }
    maxDexes = n;
  }
  const rawIndexMode = opts?.indexMode === undefined || opts?.indexMode === null ? 'auto' : String(opts.indexMode).trim().toLowerCase();
  if (rawIndexMode !== 'auto' && rawIndexMode !== 'skip' && rawIndexMode !== 'full') {
    throw Object.assign(new Error(`indexMode must be 'auto', 'skip', or 'full' (got ${opts?.indexMode})`), { status: 400 });
  }
  const indexMode: DexIndexMode = rawIndexMode;
  const syncIndexBudgetMs = opts?.syncIndexBudgetMs !== undefined
    ? Math.max(0, Number(opts.syncIndexBudgetMs) || 0)
    : indexMode === 'auto'
      ? DEFAULT_SYNC_INDEX_BUDGET_MS
      : indexMode === 'skip'
        ? 0
        : Number.POSITIVE_INFINITY;
  const deadlineMarginMs = opts?.deadlineMarginMs !== undefined
    ? Math.max(0, Number(opts.deadlineMarginMs) || 0)
    : 15_000;
  const getRemainingMs = opts?.remainingMs ?? executionContext.getStore()?.remainingMs;
  const listDexFiles = opts?.listDexFiles ?? fetchAllArtDexFiles;
  const loadRegions = opts?.loadRegions ?? loadMaps;
  const unpackOne = opts?.unpackOne ?? unpackOneDex;

  // sid is the session already bound/classified by the shared operation layer.
  const r = await listDexFiles(sid);
  const list = Array.isArray(r.dexfiles) ? r.dexfiles : [];
  if (!list.length) throw new Error('no loaded DexFile found (target may not have Java dex loaded yet)');
  const totalDexFiles = Math.max(Number(r.total) || 0, list.length);
  recordObservedArtDex(sid, sessions.get(sid)?.package ?? '', totalDexFiles, list.length);

  if (startIndex >= list.length) {
    const artGap = Math.max(0, totalDexFiles - list.length);
    return {
      ok: true, session: sid,
      totalDexFiles, startIndex, indexMode,
      count: 0, dumped: 0, dumpedCount: 0, deduped: 0, failed: 0,
      skippedCount: artGap, remainingCount: artGap,
      truncated: artGap > 0 || r.truncated === true,
      truncationReason: (artGap > 0 || r.truncated === true) ? 'art_enumeration_truncated' : null,
      nextStartIndex: null,
      dexCount: 0, realDexCount: 0, carrierCount: 0, cdexCount: 0, unclassified: 0,
      realBytes: 0, totalBytes: 0,
      index: { built: 0, reused: 0, pending: 0, skipped: 0, syncElapsedMs: 0 },
      indexingPending: 0,
      carriers: [],
      dexes: [],
      hint: `startIndex (${startIndex}) >= enumerated DexFiles (${list.length}); nothing remaining to dump.`,
    };
  }

  const regions = await loadRegions(sid);
  const dexes: any[] = [];
  const failedByReason: Record<string, number> = {};
  const bumpFail = (reason: string) => {
    failed++;
    const key = (reason || 'failed').slice(0, 80);
    failedByReason[key] = (failedByReason[key] ?? 0) + 1;
  };

  let dumped = 0, deduped = 0, failed = 0, indexed = 0, indexReused = 0, indexPending = 0, indexSkipped = 0;
  let carriers = 0, realBytes = 0, cdexCount = 0;
  let syncIndexElapsedMs = 0;
  const bgQueueItems: Array<{ sha: string; path: string }> = [];
  let truncated = false;
  let truncationReason: string | null = null;
  let nextStartIndex: number | null = null;

  for (let i = startIndex; i < list.length; i++) {
    if (maxDexes !== undefined && (i - startIndex) >= maxDexes) {
      truncated = true;
      truncationReason = 'max_dexes';
      nextStartIndex = i;
      break;
    }
    if (i > startIndex && getRemainingMs) {
      const rem = getRemainingMs();
      if (Number.isFinite(rem) && rem <= deadlineMarginMs) {
        truncated = true;
        truncationReason = 'time_budget';
        nextStartIndex = i;
        break;
      }
    }

    const d = list[i];
    const begin = String(d.begin ?? '');
    const size = Number(d.size ?? 0);
    const format = d.format ?? 'dex';
    if (!begin || !size || size > (256 << 20)) {
      bumpFail('invalid address/size');
      dexes.push({ index: i, begin, size, format, saved: false, error: 'invalid address/size' });
      continue;
    }
    const readable = contiguousReadable(regions, begin, size);
    if (readable !== size) {
      bumpFail('short');
      dexes.push({ index: i, begin, size, readable, format, saved: false, status: 'short' });
      continue;
    }
    const shouldSkipSyncIndex = indexMode === 'skip' || (indexMode === 'auto' && syncIndexElapsedMs >= syncIndexBudgetMs);
    try {
      const entry = await unpackOne(sid, begin, size, {
        tag: opts?.tag,
        note: opts?.notePrefix,
        skipIndex: shouldSkipSyncIndex,
      });
      if (!entry.saved) {
        bumpFail(entry.error || entry.status || 'save_failed');
        dexes.push({ index: i, ...entry, format });
        continue;
      }
      dumped++; if (entry.dedup) deduped++;
      const effFormat = entry.format || format;
      if (effFormat === 'cdex') cdexCount++;
      if (entry.carrier) carriers++; else realBytes += Number(entry.bytes) || 0;
      if (typeof entry.indexElapsedMs === 'number' && Number.isFinite(entry.indexElapsedMs)) {
        syncIndexElapsedMs += entry.indexElapsedMs;
      }
      let rowIndexPending = false;
      if (effFormat !== 'cdex') {
        if (entry.indexed === true) {
          if (entry.indexCached === true) indexReused++;
          else indexed++;
        } else if (shouldSkipSyncIndex) {
          if (indexMode === 'auto' && entry.sha256 && entry.path) {
            bgQueueItems.push({ sha: entry.sha256, path: entry.path });
            indexPending++;
            rowIndexPending = true;
          } else {
            indexSkipped++;
          }
        } else if (entry.indexed === undefined && entry.classes !== undefined) {
          indexed++;
        }
      }
      const row = {
        index: i, ...entry, format: effFormat, version: d.version ?? 0, confidence: d.confidence ?? 0,
        ...(rowIndexPending ? { indexPending: true } : {}),
      };
      dexes.push(row);
      if (opts?.onSaved) await opts.onSaved(row);
    } catch (e) {
      const code = String((e as any)?.code ?? '');
      if (STOP_LOOP_ERROR_CODES.has(code)) {
        // Never swallow coordinator deadline/cancel errors as fake per-DEX failures across 50 remaining DEXes!
        if (i > startIndex && code !== 'HOST_CLOSED') {
          truncated = true;
          truncationReason = code === 'DEADLINE_EXCEEDED' ? 'time_budget'
            : code === 'CANCEL_REQUESTED' ? 'cancelled' : 'paused';
          nextStartIndex = i;
          break;
        }
        throw e;
      }
      const msg = (e as Error).message || String(e);
      bumpFail(msg);
      dexes.push({ index: i, begin, size, format, saved: false, error: msg });
    }
  }

  if (bgQueueItems.length > 0) enqueueBackgroundDexIndex(bgQueueItems);

  const artEnumeratedGap = Math.max(0, totalDexFiles - list.length);
  if (!truncated && (r.truncated === true || artEnumeratedGap > 0)) {
    truncated = true;
    truncationReason = 'art_enumeration_truncated';
  }
  const endIndex = nextStartIndex !== null ? nextStartIndex : startIndex + dexes.length;
  const remainingCount = Math.max(0, totalDexFiles - endIndex);
  const skippedCount = failed + remainingCount;

  const carrierList = dexes.filter((x) => x.carrier)
    .map((x) => ({ begin: x.begin, size: x.size, classes: x.classes, sha256: x.sha256, shape: x.shape }));
  const realCount = dexes.filter((x) => x.carrier === false).length;
  const unclassified = dexes.filter((x) => x.classifyError || x.error).length;
  const firstClassifyError = dexes.find((x) => x.classifyError)?.classifyError;

  const hints: string[] = [];
  if (truncated && nextStartIndex !== null) {
    const maxPart = maxDexes !== undefined ? `, maxDexes=${maxDexes}` : '';
    hints.push(`Truncated (${truncationReason}): dumped ${dumped} of ${totalDexFiles} DEXes (indices ${startIndex}..${endIndex - 1}, failed=${failed}, remaining=${remainingCount}). Resume with dump_all_dex(session='${sid}', startIndex=${nextStartIndex}${maxPart}).`);
  } else if (truncated && truncationReason === 'art_enumeration_truncated') {
    hints.push(`ART reported ${totalDexFiles} DexFiles but only ${list.length} were enumerated (${artEnumeratedGap} omitted across pagination cap).`);
  }
  if (indexPending > 0) {
    hints.push(`Synchronous indexing budget (${Math.round(syncIndexBudgetMs / 1000)}s) reached: ${indexed + indexReused} DEX(es) indexed synchronously and ${indexPending} remaining dumped DEX(es) queued for non-blocking background indexing. All dumped DEX files are already saved on disk and immediately usable via dex_method_code(sha='all'); dex_index_search will include background DEXes as they finish.`);
  } else if (indexSkipped > 0) {
    hints.push(`indexMode='skip': ${indexSkipped} newly dumped DEX(es) were saved without SQLite indexing (usable directly via dex_method_code(sha='all') or index on demand via dex_index).`);
  }
  if (failed > 0) {
    const summary = Object.entries(failedByReason).map(([k, v]) => `${k}:${v}`).join(', ');
    hints.push(`${failed} DEX(es) failed/skipped in this range (${summary}).`);
  }
  if (cdexCount > 0) {
    hints.push(`${cdexCount} compact DEX (cdex) artifact(s) saved; cdex files are not indexed by dex_index_search.`);
  }

  return {
    ok: true, session: sid,
    totalDexFiles, startIndex, indexMode,
    count: dexes.length, dumped, dumpedCount: dumped, deduped, failed,
    skippedCount, remainingCount,
    truncated, truncationReason, nextStartIndex,
    ...(failed > 0 ? { failedByReason } : {}),
    dexCount: dexes.length, realDexCount: realCount, carrierCount: carriers, cdexCount,
    unclassified, ...(firstClassifyError ? { classifyError: firstClassifyError } : {}),
    realBytes, totalBytes: dexes.reduce((a, x) => a + (Number(x.bytes) || 0), 0),
    index: {
      built: indexed,
      reused: indexReused,
      pending: indexPending,
      skipped: indexSkipped,
      syncElapsedMs: +syncIndexElapsedMs.toFixed(1),
    },
    indexingPending: indexPending,
    ...(indexPending > 0 ? { backgroundIndexQueue: backgroundDexIndexStatus() } : {}),
    carriers: carrierList,
    dexes,
    ...(hints.length > 0 ? { hint: hints.join(' ') } : {}),
  };
}


// Auto-dump on connect uses the same one-click primitive; per-dex failures are summarized.
export async function autoDumpDex(sid: string) {
  const r = await dumpAllDex(sid);
  log(`[capture] autoDumpDex ${sid}: ${r.dumped}/${r.count} dex (dedup ${r.deduped}, failed ${r.failed})`);
}
