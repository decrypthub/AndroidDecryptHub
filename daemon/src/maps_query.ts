// maps_query.ts — the "which segment is this address in / where is the decrypted copy" primitive.
//
// A full /proc/<pid>/maps is 2000-5000 lines; dumping it into a model's context is useless, and the
// field report from a real VMP target says exactly what that costs: the decrypted copy lived in an
// anonymous segment, the first dump took an executable segment and returned garbage, and the only
// reason it was caught was a hand-computed entropy difference. This module turns the raw maps reply
// into a filterable, address-resolving view, with "belongs to whom" as a tool fact.

export interface RawRegion {
  start?: string | number;
  end?: string | number;
  perms?: string;
  offset?: string;
  dev?: string;
  inode?: number;
  path?: string;
}

export interface MapsQuery {
  /** Substring match on the path (module name, [anon:...], /dev/...). */
  path?: string;
  /** Only regions whose perms start with this (e.g. "r-x" or "rw"). */
  perm?: string;
  /** true = executable; false = not executable. */
  exec?: boolean;
  /** true = no file-backed path (anonymous); false = file-backed. */
  anon?: boolean;
  minSize?: number;
  maxSize?: number;
  /** 0 or omitted = no limit; the reply always reports matched/truncated. */
  limit?: number;
  /** Zero-based start index into matched rows for pagination. */
  offset?: number;
  /** Resolve this address: returns the containing region + module-relative offset. */
  addr?: string;
}

export interface MapsRow {
  start: string;
  end: string;
  size: number;
  perms: string;
  offset: string;
  path: string;
}

export interface MapsResolved {
  addr: string;
  region: MapsRow;
  /** File offset of the address inside its backing file, when the region is file-backed. */
  fileOffset: string | null;
  /** Address minus region start, in hex. */
  regionOffset: string;
}

export interface MapsResult {
  ok: true;
  total: number;
  matched: number;
  returned: number;
  offset?: number;
  nextOffset?: number;
  truncated: boolean;
  regions: MapsRow[];
  resolved?: MapsResolved;
}

export interface MapsModuleSummary {
  path: string;
  base: string;
  end: string;
  totalSize: number;
  regionCount: number;
  perms: string[];
  exec: boolean;
}

export interface MapsSummaryResult {
  ok: true;
  mode: 'summary';
  totalRegions: number;
  matchedRegions: number;
  totalModules: number;
  returned: number;
  offset: number;
  nextOffset?: number;
  truncated: boolean;
  modules: MapsModuleSummary[];
  resolved?: MapsResolved;
}

function toBig(value: string | number | undefined): bigint | null {
  if (value === undefined || value === null) return null;
  try {
    const text = String(value).trim();
    return text.startsWith('0x') ? BigInt(text) : BigInt(`0x${text}`);
  } catch {
    return null;
  }
}

function hex(value: bigint): string {
  return `0x${value.toString(16)}`;
}

export function normalizeRegion(r: RawRegion): MapsRow | null {
  const start = toBig(r.start);
  const end = toBig(r.end);
  if (start === null || end === null || end <= start) return null;
  const size = Number(end - start);
  const offset = String(r.offset ?? '0').trim();
  return {
    start: hex(start),
    end: hex(end),
    size,
    perms: String(r.perms ?? ''),
    offset: offset.startsWith('0x') ? offset : `0x${offset}`,
    path: String(r.path ?? '').trim(),
  };
}

/** Rewrite the resolved address with a module-relative offset, when the region is file-backed. */
export function resolveAddress(rows: MapsRow[], addr: string): MapsResolved | null {
  const target = toBig(addr);
  if (target === null) return null;
  for (const row of rows) {
    const start = toBig(row.start)!;
    const end = toBig(row.end)!;
    if (target < start || target >= end) continue;
    const base = toBig(row.offset);
    const fileOffset = row.path && base !== null ? hex(base + (target - start)) : null;
    return {
      addr: hex(target),
      region: row,
      fileOffset,
      regionOffset: hex(target - start),
    };
  }
  return null;
}

export function queryMaps(raw: RawRegion[], q: MapsQuery = {}): MapsResult {
  const rows: MapsRow[] = [];
  for (const r of Array.isArray(raw) ? raw : []) {
    const row = normalizeRegion(r);
    if (row) rows.push(row);
  }
  const total = rows.length;
  const perm = q.perm ? String(q.perm) : '';
  const pathNeedle = q.path ? String(q.path).toLowerCase() : '';
  const matches = rows.filter((row) => {
    if (pathNeedle && !row.path.toLowerCase().includes(pathNeedle)) return false;
    if (perm && !row.perms.startsWith(perm)) return false;
    if (q.exec === true && !row.perms.includes('x')) return false;
    if (q.exec === false && row.perms.includes('x')) return false;
    if (q.anon === true && row.path && !row.path.startsWith('[')) return false;
    if (q.anon === false && (!row.path || row.path.startsWith('['))) return false;
    if (q.minSize !== undefined && row.size < Number(q.minSize)) return false;
    if (q.maxSize !== undefined && row.size > Number(q.maxSize)) return false;
    return true;
  });
  const offset = Math.max(0, Math.floor(Number(q.offset ?? 0) || 0));
  const limit = Number(q.limit) > 0 ? Math.min(Math.floor(Number(q.limit)), 500) : Math.max(0, matches.length - offset);
  const returned = matches.slice(offset, offset + limit);
  const truncated = offset + returned.length < matches.length;
  const result: MapsResult = {
    ok: true,
    total,
    matched: matches.length,
    returned: returned.length,
    ...(offset > 0 ? { offset } : {}),
    ...(truncated ? { nextOffset: offset + returned.length } : {}),
    truncated,
    regions: returned,
  };
  if (q.addr) {
    const resolved = resolveAddress(rows, String(q.addr));
    if (resolved) result.resolved = resolved;
  }
  return result;
}

/** Group matching maps regions by backing path (or "[anonymous]") for compact Agent inspection. */
export function summarizeMaps(raw: RawRegion[], q: MapsQuery = {}): MapsSummaryResult {
  const all = queryMaps(raw, { ...q, limit: undefined, offset: 0 });
  const groups = new Map<string, {
    path: string;
    base: bigint;
    end: bigint;
    totalSize: number;
    regionCount: number;
    perms: Set<string>;
    exec: boolean;
  }>();
  for (const row of all.regions) {
    const key = row.path || '[anonymous]';
    const start = toBig(row.start)!;
    const end = toBig(row.end)!;
    let g = groups.get(key);
    if (!g) {
      g = { path: key, base: start, end, totalSize: 0, regionCount: 0, perms: new Set(), exec: false };
      groups.set(key, g);
    }
    if (start < g.base) g.base = start;
    if (end > g.end) g.end = end;
    g.totalSize += row.size;
    g.regionCount++;
    if (row.perms) g.perms.add(row.perms);
    if (row.perms.includes('x')) g.exec = true;
  }
  const modules: MapsModuleSummary[] = [...groups.values()]
    .sort((a, b) => (a.base < b.base ? -1 : a.base > b.base ? 1 : 0))
    .map((g) => ({
      path: g.path,
      base: hex(g.base),
      end: hex(g.end),
      totalSize: g.totalSize,
      regionCount: g.regionCount,
      perms: [...g.perms],
      exec: g.exec,
    }));
  const offset = Math.max(0, Math.floor(Number(q.offset ?? 0) || 0));
  const limit = Number(q.limit) > 0 ? Math.min(Math.floor(Number(q.limit)), 500) : 100;
  const page = modules.slice(offset, offset + limit);
  const truncated = offset + page.length < modules.length;
  return {
    ok: true,
    mode: 'summary',
    totalRegions: all.total,
    matchedRegions: all.matched,
    totalModules: modules.length,
    returned: page.length,
    offset,
    ...(truncated ? { nextOffset: offset + page.length } : {}),
    truncated,
    modules: page,
    ...(all.resolved ? { resolved: all.resolved } : {}),
  };
}

// ---- Paginated full-maps fetcher with short per-session TTL cache (ADH-02) ------------------
const _mapsCache = new Map<string, { at: number; regions: RawRegion[] }>();
const MAPS_CACHE_TTL_MS = 2000;

export function invalidateMapsCache(sid?: string): void {
  if (!sid) { _mapsCache.clear(); return; }
  for (const k of _mapsCache.keys()) {
    if (k === sid || k.startsWith(`${sid}|`)) _mapsCache.delete(k);
  }
}

export async function fetchAllMaps(
  sid: string,
  opts: {
    path?: string;
    perm?: string;
    addr?: string;
    exec?: boolean;
    anon?: boolean;
    noCache?: boolean;
    timeoutMs?: number;
  } = {},
  cmdFn?: (op: string, args?: Record<string, unknown>, timeoutMs?: number) => Promise<any>,
): Promise<RawRegion[]> {
  const baseArgs: Record<string, unknown> = {};
  if (opts.path) baseArgs.path = String(opts.path);
  if (opts.perm) baseArgs.perm = String(opts.perm);
  if (opts.addr) baseArgs.addr = String(opts.addr);
  if (opts.exec === true) baseArgs.exec = '1';
  if (opts.anon === true) baseArgs.anon = '1';
  const cacheKey = `${sid}|${JSON.stringify(baseArgs)}`;
  if (!opts.noCache && !cmdFn) {
    const hit = _mapsCache.get(cacheKey);
    if (hit && Date.now() - hit.at <= MAPS_CACHE_TTL_MS) {
      return hit.regions;
    }
  }
  const runCmd = cmdFn ?? (async (op: string, args?: Record<string, unknown>, timeoutMs?: number) => {
    const { sendCmd } = await import('./runtime_commands.ts');
    return sendCmd(sid, op, args ?? {}, timeoutMs ?? 30_000);
  });
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const all: RawRegion[] = [];
  let offset = 0;
  const MAX_PAGES = 32;
  for (let page = 0; page < MAX_PAGES; page++) {
    const reqArgs = offset > 0 ? { ...baseArgs, offset } : baseArgs;
    const reply = await runCmd('maps', reqArgs, timeoutMs);
    if (!reply || reply.ok === false) {
      throw new Error(String(reply?.error ?? 'maps command failed'));
    }
    const batch = Array.isArray(reply.regions) ? (reply.regions as RawRegion[]) : (Array.isArray(reply) ? (reply as RawRegion[]) : []);
    for (const r of batch) all.push(r);
    if (reply.hasMore !== true) break;
    const nextOff = Number(reply.nextOffset);
    if (!Number.isSafeInteger(nextOff) || nextOff <= offset || batch.length === 0) break;
    offset = nextOff;
  }
  if (!opts.noCache && !cmdFn) {
    if (_mapsCache.size > 64) {
      const oldest = _mapsCache.keys().next().value;
      if (oldest !== undefined) _mapsCache.delete(oldest);
    }
    _mapsCache.set(cacheKey, { at: Date.now(), regions: all });
  }
  return all;
}
