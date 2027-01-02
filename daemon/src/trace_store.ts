// Trace data belongs on the Host. Agent pages are drained before returning a small receipt.
import { mkdirSync, writeFileSync, renameSync, readFileSync, readdirSync, createWriteStream, createReadStream, rmSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { join, resolve, relative, isAbsolute } from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';

import { sliceTraceRows, createVmpTraceAccumulator, type TraceMemAccess } from './vmp_trace_analyzer.ts';
import { exportPersistedTraceDb } from './tracedb_exporter.ts';
import { OperationError } from './execution_context.ts';

export type TraceMode = 'full' | 'compact' | 'edge' | 'heatmap';

export const TRACE_BUDGET_MAX = 50_000_000;
export const TRACE_TIME_MAX_MS = 60_000;
export const TRACE_FULL_MAX = 262_144;
export const TRACE_FULL_REGS_MAX = 65_536;
export const TRACE_COMPACT_MAX = 2_000_000;
export const TRACE_EDGE_MAX = 1_000_000;
export const TRACE_HEATMAP_MAX = 8_192;
export const TRACE_MAX_SCAN = 2_000_000;

export interface StoredInsn {
  seq: number;
  addr: string;
  text: string;
  edgeIndex?: number;
  from?: string;
  to?: string;
  hits?: number;
  firstSeq?: number;
  lastSeq?: number;
  mem?: TraceMemAccess[];
  sp?: string;
  nzcv?: string;
  regs?: string[];
}
type Command = (op: string, args: Record<string, unknown>, timeout?: number) => Promise<any>;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
function dir(root: string) { return join(root, 'traces'); }
function file(root: string, id: string, ext: string) {
  if (!UUID.test(id)) {
    const hint = /^\d+$/.test(String(id))
      ? ' (expected UUID from receipt.id, not numeric agentTraceId)'
      : '';
    throw new Error(`invalid trace id${hint}`);
  }
  return join(dir(root), `${id}.${ext}`);
}
function integer(v: unknown, fallback: number, lo: number, hi: number, name: string): number {
  const n = v === undefined ? fallback : v;
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < lo || n > hi) throw new Error(`${name} must be ${lo}..${hi}`);
  return n;
}
function address(v: unknown) {
  if (typeof v !== 'string' || !/^(?:0x)?[a-f0-9]{1,16}$/i.test(v)) throw new Error('invalid instruction address');
  return `0x${BigInt(/^0x/i.test(v) ? v : `0x${v}`).toString(16)}`;
}
function parseTraceMode(v: unknown): TraceMode {
  if (v === undefined || v === '') return 'full';
  if (v === 'full' || v === 'compact' || v === 'edge' || v === 'heatmap') return v;
  throw new Error('mode must be full, compact, edge, or heatmap');
}
export function traceMetadata(root: string, id: string) { return JSON.parse(readFileSync(file(root, id, 'json'), 'utf8')); }
export function listTraces(root: string) {
  try { return readdirSync(dir(root)).filter(n => n.endsWith('.json')).map(n => traceMetadata(root, n.slice(0, -5))).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 100); }
  catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []; throw e; }
}
export function dropTrace(root: string, id: string) { traceMetadata(root, id); rmSync(file(root, id, 'jsonl')); rmSync(file(root, id, 'json')); return { ok: true, id }; }

interface ParsedTraceConfig {
  mode: TraceMode;
  recordMem: boolean;
  recordRegs: boolean;
  budget: number;
  timeMs: number;
  recordTimeMs?: number;
  capacity: number;
  skipInsns: number;
  onlyAtPcs: string;
  pcRanges: string;
  instrumentRanges: string;
  args: string;
}

function parseTraceConfig(opts: Record<string, any>, requireTarget = true): ParsedTraceConfig {
  const mode = parseTraceMode(opts.mode);
  const recordMem = opts.recordMem === true;
  const recordRegs = opts.recordRegs === true;
  if (mode !== 'full' && (recordMem || recordRegs)) {
    throw new Error('recordMem and recordRegs require mode="full"');
  }
  const maxCap = mode === 'compact'
    ? TRACE_COMPACT_MAX
    : mode === 'edge'
      ? TRACE_EDGE_MAX
      : mode === 'heatmap'
        ? TRACE_HEATMAP_MAX
        : (recordRegs ? TRACE_FULL_REGS_MAX : TRACE_FULL_MAX);
  const baseDefaultCap = mode === 'compact'
    ? 500_000
    : mode === 'edge'
      ? 250_000
      : mode === 'heatmap'
        ? TRACE_HEATMAP_MAX
        : (recordRegs ? 32768 : 65536);
  const budget = integer(opts.budget, 200000, 1, TRACE_BUDGET_MAX, 'budget');
  const defaultCap = opts.budget !== undefined
    ? Math.min(maxCap, Math.max(baseDefaultCap, Math.min(budget, maxCap)))
    : baseDefaultCap;
  const timeMs = integer(opts.timeMs, 4000, 1, TRACE_TIME_MAX_MS, 'timeMs');
  const recordTimeMs = opts.recordTimeMs !== undefined
    ? integer(opts.recordTimeMs, 4000, 1, TRACE_TIME_MAX_MS, 'recordTimeMs')
    : undefined;
  const capacity = integer(opts.capacity, defaultCap, 1, maxCap, 'capacity');
  const skipInsns = integer(opts.skipInsns, 0, 0, TRACE_BUDGET_MAX, 'skipInsns');
  let onlyAtPcs = '';
  if (opts.onlyAtPcs !== undefined) {
    if (!Array.isArray(opts.onlyAtPcs) || opts.onlyAtPcs.length > 16) throw new Error('onlyAtPcs must be an array of at most 16 hex addresses');
    onlyAtPcs = opts.onlyAtPcs.map((v: unknown) => address(v)).join(',');
  }
  let pcRanges = '';
  if (opts.pcRanges !== undefined) {
    if (!Array.isArray(opts.pcRanges) || opts.pcRanges.length > 8) throw new Error('pcRanges must be an array of at most 8 ranges');
    pcRanges = opts.pcRanges.map((entry: any) => {
      if (typeof entry === 'string') {
        const m = /^((?:0x)?[a-f0-9]{1,16})\s*-\s*((?:0x)?[a-f0-9]{1,16})$/i.exec(entry.trim());
        if (!m) throw new Error('pcRanges string entry must be 0xlo-0xhi');
        const lo = address(m[1]), hi = address(m[2]);
        if (BigInt(lo) >= BigInt(hi)) throw new Error('pcRanges requires lo < hi');
        return `${lo}-${hi}`;
      }
      if (!entry || typeof entry !== 'object') throw new Error('pcRanges entries must be "0xlo-0xhi" or {start, end}');
      const lo = address(entry.start), hi = address(entry.end);
      if (BigInt(lo) >= BigInt(hi)) throw new Error('pcRanges requires start < end');
      return `${lo}-${hi}`;
    }).join(',');
  }
  let instrumentRanges = '';
  if (opts.instrumentRanges !== undefined) {
    if (!Array.isArray(opts.instrumentRanges) || opts.instrumentRanges.length > 8) throw new Error('instrumentRanges must be an array of at most 8 ranges');
    instrumentRanges = opts.instrumentRanges.map((entry: any) => {
      if (typeof entry === 'string') {
        const m = /^((?:0x)?[a-f0-9]{1,16})\s*-\s*((?:0x)?[a-f0-9]{1,16})$/i.exec(entry.trim());
        if (!m) throw new Error('instrumentRanges string entry must be 0xlo-0xhi');
        const lo = address(m[1]), hi = address(m[2]);
        if (BigInt(lo) >= BigInt(hi)) throw new Error('instrumentRanges requires lo < hi');
        return `${lo}-${hi}`;
      }
      if (!entry || typeof entry !== 'object') throw new Error('instrumentRanges entries must be "0xlo-0xhi" or {start, end}');
      const lo = address(entry.start), hi = address(entry.end);
      if (BigInt(lo) >= BigInt(hi)) throw new Error('instrumentRanges requires start < end');
      return `${lo}-${hi}`;
    }).join(',');
  }
  if (requireTarget && !opts.addr && (!opts.symLib || !opts.symbol)) throw new Error('addr or symLib+symbol required');
  if (!Array.isArray(opts.args ?? []) || (opts.args ?? []).length > 8) throw new Error('args must contain at most 8 unsigned integer/pointer values');
  const args = (opts.args ?? []).map((v: unknown) => {
    if ((typeof v !== 'string' && typeof v !== 'number') || !/^(0x[0-9a-f]+|[0-9]+)$/i.test(String(v))) throw new Error('args must be unsigned integer/pointer strings');
    if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new Error('large arguments require strings');
    if (BigInt(v) > 0xffffffffffffffffn) throw new Error('argument exceeds uint64');
    return String(v);
  }).join(',');
  return { mode, recordMem, recordRegs, budget, timeMs, recordTimeMs, capacity, skipInsns, onlyAtPcs, pcRanges, instrumentRanges, args };
}

async function drainAndPersistTrace(
  root: string,
  session: string,
  raw: any,
  cfg: { mode: TraceMode; recordMem: boolean; recordRegs: boolean; capacity: number },
  readPage: (args: Record<string, unknown>, timeout?: number) => Promise<any>,
): Promise<Record<string, any>> {
  if (raw.ok === false || !Number.isSafeInteger(raw.traceId) || !Number.isSafeInteger(raw.count) || raw.count < 0 || raw.count > cfg.capacity) {
    throw new Error(raw.error ?? 'agent does not support paged traces; deploy current agent');
  }
  const effectiveMode: TraceMode = (raw.mode === 'compact' || raw.mode === 'edge' || raw.mode === 'heatmap' || raw.mode === 'full') ? raw.mode : cfg.mode;
  const recordMem = raw.recordMem === true || cfg.recordMem;
  const recordRegs = raw.recordRegs === true || cfg.recordRegs;
  const id = randomUUID(), path = file(root, id, 'jsonl'), tmp = path + '.partial';
  let writer: ReturnType<typeof createWriteStream>;
  try {
    mkdirSync(dir(root), { recursive: true });
    writer = createWriteStream(tmp, { flags: 'wx', mode: 0o600 });
  } catch (e) {
    try { await readPage({ traceId: raw.traceId, release: 'true' }, 5000); }
    catch (releaseError) { throw new Error(`${(e as Error).message}; agent release failed: ${(releaseError as Error).message}`); }
    throw e;
  }
  let writeError: Error | null = null;
  writer.on('error', e => { writeError = e; });
  let offset = 0, error = '', released = false;
  let useBinary = raw.binaryRead === true && (effectiveMode === 'compact' || effectiveMode === 'edge' || effectiveMode === 'heatmap' || effectiveMode === 'full');
  let binaryDrained = false;
  const heatmapEdges: Array<{ from: string; to: string; hits: number; firstSeq: number; lastSeq: number }> = [];
  const drainBudgetMs = raw.count > 65536 ? 120_000 : ((recordMem || recordRegs) ? 60_000 : 30_000);
  const drainDeadline = Date.now() + drainBudgetMs;
  try {
    await once(writer, 'open');
    while (offset < raw.count) {
      const remaining = drainDeadline - Date.now();
      if (remaining <= 0) throw new Error(`trace drain exceeded its ${drainBudgetMs / 1000} second Host budget`);

      if (useBinary) {
        const pageLimit = effectiveMode === 'compact' ? 4096 : (effectiveMode === 'edge' ? 1536 : (effectiveMode === 'heatmap' ? 1024 : 512));
        const expectedRecBytes = effectiveMode === 'compact' ? 8 : (effectiveMode === 'edge' ? 24 : (effectiveMode === 'heatmap' ? 40 : 0));
        let page: any;
        try {
          page = await readPage({ traceId: raw.traceId, offset, limit: pageLimit, format: 'bin' }, Math.min(15000, remaining));
        } catch (binErr: any) {
          const errText = `${String(binErr?.code ?? '')} ${String(binErr?.message ?? binErr)}`;
          if (offset === 0 && /INVALID_ARGUMENT|1\.\.128|UNSUPPORTED|format|AGENT_INVALID_REPLY/i.test(errText)) {
            useBinary = false;
            continue;
          }
          throw binErr;
        }
        if (page?.ok === false && offset === 0 && /format|1\.\.128|unsupported/i.test(String(page.error ?? ''))) {
          useBinary = false;
          continue;
        }
        if (page?.ok !== true || page.traceId !== raw.traceId || page.offset !== offset || page.total !== raw.count || page.format !== 'bin' || page.recordBytes !== expectedRecBytes || typeof page.dataB64 !== 'string') {
          if (offset === 0 && effectiveMode === 'full') {
            useBinary = false;
            continue;
          }
          throw new Error(page?.error ?? 'trace binary page discontinuity');
        }
        const pageCount = page.nextOffset - offset;
        if (!Number.isSafeInteger(pageCount) || pageCount <= 0 || pageCount > pageLimit || page.nextOffset > raw.count) {
          throw new Error('trace binary page cursor discontinuity');
        }
        const buf = Buffer.from(page.dataB64, 'base64');
        binaryDrained = true;
        const linesOut: string[] = new Array(pageCount);
        if (effectiveMode === 'compact') {
          if (buf.length !== pageCount * 8) throw new Error(`trace binary page length mismatch: expected ${pageCount * 8}, got ${buf.length}`);
          for (let i = 0; i < pageCount; i++) {
            const pc = buf.readBigUInt64LE(i * 8);
            linesOut[i] = `{"seq":${offset + i},"addr":"0x${pc.toString(16)}","text":""}`;
          }
        } else if (effectiveMode === 'edge') {
          if (buf.length !== pageCount * 24) throw new Error(`trace binary page length mismatch: expected ${pageCount * 24}, got ${buf.length}`);
          for (let i = 0; i < pageCount; i++) {
            const base = i * 24;
            const execSeq = buf.readBigUInt64LE(base);
            const fromPc = buf.readBigUInt64LE(base + 8);
            const toPc = buf.readBigUInt64LE(base + 16);
            const toHex = `0x${toPc.toString(16)}`;
            linesOut[i] = `{"seq":${Number(execSeq)},"edgeIndex":${offset + i},"from":"0x${fromPc.toString(16)}","to":"${toHex}","addr":"${toHex}","text":""}`;
          }
        } else if (effectiveMode === 'heatmap') {
          if (buf.length !== pageCount * 40) throw new Error(`trace binary page length mismatch: expected ${pageCount * 40}, got ${buf.length}`);
          for (let i = 0; i < pageCount; i++) {
            const base = i * 40;
            const fromPc = buf.readBigUInt64LE(base);
            const toPc = buf.readBigUInt64LE(base + 8);
            const hits = buf.readBigUInt64LE(base + 16);
            const firstSeq = buf.readBigUInt64LE(base + 24);
            const lastSeq = buf.readBigUInt64LE(base + 32);
            const fromHex = `0x${fromPc.toString(16)}`;
            const toHex = `0x${toPc.toString(16)}`;
            heatmapEdges.push({ from: fromHex, to: toHex, hits: Number(hits), firstSeq: Number(firstSeq), lastSeq: Number(lastSeq) });
            linesOut[i] = `{"seq":${Number(firstSeq)},"edgeIndex":${offset + i},"from":"${fromHex}","to":"${toHex}","addr":"${toHex}","hits":${Number(hits)},"firstSeq":${Number(firstSeq)},"lastSeq":${Number(lastSeq)},"text":""}`;
          }
        } else {
          if (buf.length < 8 || buf.subarray(0, 4).toString('ascii') !== 'QFL1') {
            throw new Error('invalid QFL1 binary trace page header');
          }
          const hdrCount = buf.readUInt32LE(4);
          if (hdrCount !== pageCount) throw new Error(`QFL1 count mismatch: header=${hdrCount} cursor=${pageCount}`);
          let pos = 8;
          for (let i = 0; i < pageCount; i++) {
            if (pos + 12 > buf.length) throw new Error('truncated QFL1 record header');
            const pc = buf.readBigUInt64LE(pos); pos += 8;
            const tlen = buf[pos++];
            const mn = buf[pos++];
            const hreg = buf[pos++];
            pos++;
            if (pos + tlen > buf.length) throw new Error('truncated QFL1 text');
            const text = buf.subarray(pos, pos + tlen).toString('utf8').trim();
            pos += tlen;
            const row: StoredInsn = { seq: offset + i, addr: `0x${pc.toString(16)}`, text };
            if (mn > 0) {
              const mems: TraceMemAccess[] = [];
              for (let m = 0; m < mn; m++) {
                if (pos + 28 > buf.length) throw new Error('truncated QFL1 mem entry');
                const ma = buf.readBigUInt64LE(pos); pos += 8;
                const mv = buf.readBigUInt64LE(pos); pos += 8;
                const mvh = buf.readBigUInt64LE(pos); pos += 8;
                const mop = buf[pos++];
                const msz = buf[pos++];
                pos += 2;
                const entry: any = {
                  op: mop === 3 ? 'rw' : (mop === 2 ? 'w' : 'r'),
                  addr: `0x${ma.toString(16)}`,
                  size: msz,
                  val: `0x${mv.toString(16)}`,
                };
                if (msz > 8 && mvh !== 0n) {
                  const le16 = Buffer.allocUnsafe(16);
                  le16.writeBigUInt64LE(mv, 0);
                  le16.writeBigUInt64LE(mvh, 8);
                  entry.valHex = le16.toString('hex');
                }
                mems.push(entry);
              }
              row.mem = mems;
            }
            if (hreg) {
              if (pos + 33 * 8 > buf.length) throw new Error('truncated QFL1 regs');
              const regs: string[] = new Array(31);
              for (let r = 0; r < 31; r++) {
                regs[r] = `0x${buf.readBigUInt64LE(pos).toString(16)}`;
                pos += 8;
              }
              row.sp = `0x${buf.readBigUInt64LE(pos).toString(16)}`; pos += 8;
              row.nzcv = `0x${buf.readBigUInt64LE(pos).toString(16)}`; pos += 8;
              row.regs = regs;
            }
            linesOut[i] = JSON.stringify(row);
          }
        }
        const chunk = linesOut.join('\n') + '\n';
        if (writeError) throw writeError;
        if (!writer.write(chunk)) await once(writer, 'drain');
        offset = page.nextOffset;
        continue;
      }

      const page = await readPage({ traceId: raw.traceId, offset, limit: 128 }, Math.min(10000, remaining));
      if (page.ok !== true || page.traceId !== raw.traceId || page.offset !== offset || page.total !== raw.count || !Array.isArray(page.insns) || page.insns.length === 0 || page.insns.length > 128 || page.nextOffset !== offset + page.insns.length || page.nextOffset > raw.count) throw new Error(page.error ?? 'trace page discontinuity');
      const lines = page.insns.map((r: any, i: number) => {
        if ((effectiveMode === 'edge' || effectiveMode === 'heatmap') && typeof r.from === 'string' && typeof r.to === 'string') {
          const execSeq = Number(r.firstSeq ?? r.execSeq ?? r.seq);
          if (!Number.isSafeInteger(execSeq) || execSeq < 0) throw new Error('invalid trace edge sequence');
          const fromHex = address(r.from);
          const toHex = address(r.to);
          if (effectiveMode === 'heatmap') {
            heatmapEdges.push({
              from: fromHex,
              to: toHex,
              hits: typeof r.hits === 'number' ? r.hits : 1,
              firstSeq: typeof r.firstSeq === 'number' ? r.firstSeq : execSeq,
              lastSeq: typeof r.lastSeq === 'number' ? r.lastSeq : execSeq,
            });
          }
          const row: StoredInsn = {
            seq: execSeq,
            edgeIndex: offset + i,
            from: fromHex,
            to: toHex,
            addr: toHex,
            ...(typeof r.hits === 'number' ? { hits: r.hits } : {}),
            ...(typeof r.firstSeq === 'number' ? { firstSeq: r.firstSeq } : {}),
            ...(typeof r.lastSeq === 'number' ? { lastSeq: r.lastSeq } : {}),
            text: '',
          };
          return JSON.stringify(row);
        }
        if (r.seq !== offset + i || typeof r.text !== 'string' || r.text.length > 56) throw new Error('invalid trace instruction');
        const row: StoredInsn = { seq: r.seq, addr: address(r.addr), text: r.text.trim() };
        if (Array.isArray(r.mem) && r.mem.length > 0) {
          row.mem = r.mem.slice(0, 4).map((m: any) => ({
            op: (m.op === 'w' || m.op === 'rw') ? m.op : 'r',
            addr: address(m.addr),
            size: Number(m.size) || 0,
            val: address(m.val ?? '0x0'),
          }));
        }
        if (typeof r.sp === 'string' && Array.isArray(r.regs)) {
          row.sp = address(r.sp);
          if (typeof r.nzcv === 'string') row.nzcv = address(r.nzcv);
          row.regs = r.regs.slice(0, 31).map((x: unknown) => address(x));
        }
        return JSON.stringify(row);
      }).join('\n') + '\n';
      if (writeError) throw writeError;
      if (!writer.write(lines)) await once(writer, 'drain');
      offset = page.nextOffset;
    }
  } catch (e) { error = (e as Error).message; }
  finally {
    try {
      writer.end();
      if (!writer.closed) await once(writer, 'close');
    } catch (e) { error ||= `trace file failed: ${(e as Error).message}`; }
    finally {
      try { released = (await readPage({ traceId: raw.traceId, release: 'true' }, 5000)).ok === true; }
      catch (e) { error ||= `agent release failed: ${(e as Error).message}`; }
    }
  }
  if (writeError) error ||= (writeError as Error).message;
  const dataFd = openSync(tmp, 'r+'); try { fsyncSync(dataFd); } finally { closeSync(dataFd); }
  renameSync(tmp, path);
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  const { insns: _insns, t: _t, op: _op, id: _rawId, traceId: agentTraceId, ready: _ready, state: _state, ...metadata } = raw;
  const execution = raw.execution === 'next-hit-hook' ? 'next-hit-hook' : 'active-call';
  const topEdges = effectiveMode === 'heatmap'
    ? [...heatmapEdges].sort((a, b) => (b.hits - a.hits) || (a.firstSeq - b.firstSeq)).slice(0, 12)
    : undefined;
  const metaFile = file(root, id, 'json');
  const receipt = {
    ...metadata,
    ...(raw.retvalValid === false ? { retvalNote: 'Target stopped before returning cleanly; retval is raw x0 at stopPc, not a function return value.' } : {}),
    ...(topEdges !== undefined ? { topEdges } : {}),
    id,
    tracePath: resolve(path),
    metaPath: resolve(metaFile),
    ...(agentTraceId !== undefined ? { agentTraceId } : {}),
    session,
    mode: effectiveMode,
    binaryDrained,
    createdAt: new Date().toISOString(),
    execution,
    coverage: 'instrumented-module',
    recordMem,
    recordRegs,
    recorded: offset,
    complete: raw.complete === true && offset === raw.count && !error,
    transportComplete: offset === raw.count && !error,
    released,
    sha256: hash.digest('hex'),
    ...(error ? { error } : {}),
    limits: [
      execution === 'next-hit-hook'
        ? 'Captured on a real target thread hit (via armed native hook) with live GPRs and a bounded stack copy; replayed under QBDI on a virtual stack before the original call ran.'
        : 'Invokes the function on a virtual stack with integer arguments; not the original call context.',
      'Only instructions instrumented by QBDI are recorded; external modules and native transfers are outside this coverage.',
      'The execution time guard runs at instrumented instructions and cannot interrupt a blocking external native call.',
      effectiveMode === 'heatmap'
        ? 'Heatmap mode aggregates constant-memory (from -> to) edge counts + firstSeq/lastSeq at basic-block entry granularity (320 KiB bounded agent RAM) scaling past 50M+ instructions without log blowup.'
        : effectiveMode === 'edge'
        ? 'Edge mode records non-sequential control-flow transitions (from -> to with exec seq) without per-instruction disassembly; use trace_session(action="vmp"|"export_tracedb") or re-record a narrow window with mode="full" for dataflow slicing.'
        : effectiveMode === 'compact'
          ? 'Compact mode records executed PCs without disassembly text; use trace_session(action="vmp"|"export_tracedb") or pair with static binary disassembly.'
          : (recordMem || recordRegs)
            ? 'Memory accesses (up to 4 per instruction) and/or GPR snapshots were captured where enabled; SIMD/FP and uninstrumented calls remain outside coverage.'
            : 'Memory values and full register states are not recorded (pass recordMem:true / recordRegs:true to enable). Text fields are bounded to 55 characters.',
      `Host page drain has a ${drainBudgetMs / 1000} second budget; incomplete transfers remain incomplete.`,
    ],
  };
  writeFileSync(file(root, id, 'json.tmp'), JSON.stringify(receipt, null, 2), { mode: 0o600 });
  const metaFd = openSync(file(root, id, 'json.tmp'), 'r+'); try { fsyncSync(metaFd); } finally { closeSync(metaFd); }
  renameSync(file(root, id, 'json.tmp'), file(root, id, 'json'));
  return receipt;
}

interface ArmedTraceEntry {
  addr: string;
  mode: TraceMode;
  recordMem: boolean;
  recordRegs: boolean;
  capacity: number;
  autoHookId?: number;
  armedAt: number;
}
const armedTraces = new Map<string, ArmedTraceEntry>();

/** Explicit active call (or blocking next_hit), returning a persisted Host trace receipt. */
export async function recordTrace(root: string, session: string, opts: Record<string, any>, cmd: Command) {
  if (opts.confirm !== true) throw new OperationError('CONFIRMATION_REQUIRED', 'trace record actively invokes the function; confirm:true required');
  const cfg = parseTraceConfig(opts, true);
  const trigger = opts.trigger === 'next_hit' ? 'next_hit' : '';
  const raw = await cmd('qbdi_trace', {
    symLib: opts.symLib ?? '',
    symbol: opts.symbol ?? '',
    addr: opts.addr ? address(opts.addr) : '',
    args: cfg.args,
    paged: 'true',
    budget: cfg.budget,
    timeMs: cfg.timeMs,
    ...(cfg.recordTimeMs !== undefined ? { recordTimeMs: cfg.recordTimeMs } : {}),
    capacity: cfg.capacity,
    ...(cfg.mode !== 'full' ? { mode: cfg.mode } : {}),
    ...(trigger ? { trigger } : {}),
    ...(cfg.recordMem ? { recordMem: 'true' } : {}),
    ...(cfg.recordRegs ? { recordRegs: 'true' } : {}),
    ...(cfg.skipInsns > 0 ? { skipInsns: cfg.skipInsns } : {}),
    ...(cfg.onlyAtPcs ? { onlyAtPcs: cfg.onlyAtPcs } : {}),
    ...(cfg.pcRanges ? { pcRanges: cfg.pcRanges } : {}),
    ...(cfg.instrumentRanges ? { instrumentRanges: cfg.instrumentRanges } : {}),
  }, cfg.timeMs + 10000);
  return drainAndPersistTrace(root, session, raw, cfg, (args, timeout) => cmd('qbdi_read', args, timeout));
}

/** Non-blocking next-hit arm: returns immediately so caller can run java_call / app traffic without deadlock. */
export async function armTrace(
  session: string,
  opts: Record<string, any>,
  cmd: Command,
  resolveSymbol?: (mod: string, sym: string) => Promise<string | null>,
) {
  if (opts.confirm !== true) throw new OperationError('CONFIRMATION_REQUIRED', 'trace arm installs/arms target instrumentation; confirm:true required');
  const cfg = parseTraceConfig(opts, true);
  let targetAddr = opts.addr ? address(opts.addr) : '';
  const symLib = typeof opts.symLib === 'string' ? opts.symLib.trim() : '';
  const symbol = typeof opts.symbol === 'string' ? opts.symbol.trim() : '';
  if (!targetAddr && symLib && symbol) {
    try {
      const resolved = resolveSymbol
        ? await resolveSymbol(symLib, symbol)
        : await (await import('./module_symbols.ts')).resolveLiveSymbolAddress(session, symLib, symbol);
      if (resolved) targetAddr = address(resolved);
    } catch { /* fallback to agent-side module+symbol autoHook */ }
  }
  const recordTimeMs = cfg.recordTimeMs ?? cfg.timeMs;
  let autoHookId: number | undefined;
  let hookAlreadyPresent = false;
  if (opts.autoHook !== false && (targetAddr || (symLib && symbol))) {
    try {
      const st = await cmd('native_hook', { action: 'status' }, 8000);
      const hooks = Array.isArray(st?.status?.hooks) ? st.status.hooks : (Array.isArray(st?.hooks) ? st.hooks : []);
      const want = targetAddr ? BigInt(targetAddr) : null;
      for (const h of hooks) {
        if (h?.active === false || h?.state === 'inactive' || h?.state === 'retired') continue;
        const hAddr = h?.addr ?? h?.target ?? h?.address;
        if (want !== null && typeof hAddr === 'string' && /^(?:0x)?[0-9a-f]+$/i.test(hAddr)) {
          if (BigInt(/^0x/i.test(hAddr) ? hAddr : `0x${hAddr}`) === want) {
            hookAlreadyPresent = true;
            break;
          }
        }
        if (want === null && symbol && h?.symbol === symbol) {
          const hm = typeof h?.module === 'string' ? h.module : '';
          if (!hm || hm === symLib || hm.endsWith(`/${symLib}`)) {
            hookAlreadyPresent = true;
            if (typeof hAddr === 'string' && /^(?:0x)?[0-9a-f]+$/i.test(hAddr)) {
              targetAddr = address(hAddr);
            }
            break;
          }
        }
      }
    } catch { /* best-effort check before auto-hook */ }
    if (!hookAlreadyPresent) {
      const hookArgs: Record<string, unknown> = targetAddr
        ? { action: 'hook', mode: 'inline', addr: targetAddr, throttleMs: 0, maxEvents: 0 }
        : { action: 'hook', mode: 'inline', module: symLib, symbol, throttleMs: 0, maxEvents: 0 };
      const hk = await cmd('native_hook', hookArgs, 15000);
      if (!hk || hk.ok === false || !Number.isSafeInteger(Number(hk.hookId)) || Number(hk.hookId) <= 0) {
        const label = targetAddr || `${symLib}!${symbol}`;
        throw new Error(`trace_session arm could not auto-install inline hook at ${label}: ${hk?.error ?? 'hook failed'}`);
      }
      autoHookId = Number(hk.hookId);
      if (!targetAddr) {
        const hkAddr = hk?.addr ?? hk?.target ?? hk?.address;
        if (typeof hkAddr === 'string' && /^(?:0x)?[0-9a-f]+$/i.test(hkAddr)) {
          targetAddr = address(hkAddr);
        }
      }
    }
  }
  let raw: any;
  try {
    raw = await cmd('qbdi_trace', {
      symLib: opts.symLib ?? '',
      symbol: opts.symbol ?? '',
      addr: targetAddr,
      args: '',
      paged: 'true',
      trigger: 'arm_next_hit',
      budget: cfg.budget,
      timeMs: recordTimeMs,
      recordTimeMs,
      capacity: cfg.capacity,
      ...(cfg.mode !== 'full' ? { mode: cfg.mode } : {}),
      ...(cfg.recordMem ? { recordMem: 'true' } : {}),
      ...(cfg.recordRegs ? { recordRegs: 'true' } : {}),
      ...(cfg.skipInsns > 0 ? { skipInsns: cfg.skipInsns } : {}),
      ...(cfg.onlyAtPcs ? { onlyAtPcs: cfg.onlyAtPcs } : {}),
      ...(cfg.pcRanges ? { pcRanges: cfg.pcRanges } : {}),
      ...(cfg.instrumentRanges ? { instrumentRanges: cfg.instrumentRanges } : {}),
    }, 15000);
  } catch (err) {
    if (autoHookId) {
      try { await cmd('native_hook', { action: 'unhook', hookId: autoHookId, hard: 'true' }, 8000); } catch { /* best-effort rollback */ }
    }
    throw err;
  }
  if (!raw || raw.ok === false) {
    if (autoHookId) {
      try { await cmd('native_hook', { action: 'unhook', hookId: autoHookId, hard: 'true' }, 8000); } catch { /* best-effort rollback */ }
    }
    throw new Error(raw?.error ?? 'agent does not support non-blocking arm_next_hit; deploy current agent');
  }
  armedTraces.set(session, {
    addr: targetAddr,
    mode: cfg.mode,
    recordMem: cfg.recordMem,
    recordRegs: cfg.recordRegs,
    capacity: cfg.capacity,
    autoHookId,
    armedAt: Date.now(),
  });
  const { t: _t, op: _op, id: _rawId, traceId: agentTraceId, ...rest } = raw;
  return {
    ...rest,
    ok: true,
    armed: true,
    session,
    ...(agentTraceId !== undefined ? { agentTraceId } : {}),
    ...(autoHookId ? { autoHookId, autoHookInstalled: true } : { hookAlreadyPresent }),
    nextStep: `Trigger the target (e.g. java_call(..., detach=true, waitMs=15000) or app UI — prefer detach=true so a slow/blocking Java call never holds the command channel), then call trace_session(action="collect", session="${session}")`,
  };
}

/** Poll and drain a previously armed non-blocking next_hit trace, cleaning up any auto-installed hook. */
export async function collectTrace(root: string, session: string, opts: Record<string, any>, cmd: Command) {
  const waitMs = integer(opts.waitMs ?? opts.timeMs, 5000, 0, TRACE_TIME_MAX_MS, 'waitMs');
  const tracked = armedTraces.get(session);
  const deadline = Date.now() + waitMs;
  let raw: any = null;
  for (;;) {
    const remaining = Math.max(0, deadline - Date.now());
    const slice = Math.min(5000, remaining);
    raw = await cmd('qbdi_trace', { paged: 'true', trigger: 'poll_next_hit', timeMs: slice }, slice + 10000);
    if (!raw || raw.state === 'ready' || raw.ready === true || raw.state === 'idle' || remaining <= 0) break;
  }
  if (!raw) throw new Error('poll_next_hit returned no reply');
  if (raw.ready !== true && raw.state !== 'ready') {
    if (raw.state === 'idle') {
      if (tracked?.autoHookId) {
        try { await cmd('native_hook', { action: 'unhook', hookId: tracked.autoHookId, hard: 'true' }, 8000); } catch { /* best-effort */ }
      }
      armedTraces.delete(session);
      return {
        ok: false,
        ready: false,
        state: 'idle',
        session,
        error: 'no armed next_hit trace active on this session; call trace_session(action="arm") first',
      };
    }
    const stalled = raw.stalled === true || (
      raw.state === 'running' &&
      Number.isFinite(Number(raw.elapsedMs)) &&
      Number.isFinite(Number(raw.timeBudgetMs)) &&
      Number(raw.timeBudgetMs) > 0 &&
      Number(raw.elapsedMs) > Number(raw.timeBudgetMs) + 5000
    );
    return {
      ok: true,
      ready: false,
      state: raw.state ?? 'armed',
      session,
      ...(raw.traceId !== undefined ? { agentTraceId: raw.traceId } : {}),
      ...(raw.targetAddr ? { targetAddr: raw.targetAddr } : {}),
      ...(raw.workerTid !== undefined ? { workerTid: raw.workerTid } : {}),
      ...(raw.workerAlive !== undefined ? { workerAlive: raw.workerAlive } : {}),
      ...(raw.elapsedMs !== undefined ? { elapsedMs: raw.elapsedMs } : {}),
      ...(raw.timeBudgetMs !== undefined ? { timeBudgetMs: raw.timeBudgetMs } : {}),
      ...(stalled ? { stalled: true } : {}),
      ...(tracked?.autoHookId ? { autoHookId: tracked.autoHookId } : {}),
      hint: stalled
        ? `Armed trace appears stalled in state="running" (elapsed ${raw.elapsedMs ?? '?'}ms vs recordTimeMs ${raw.timeBudgetMs ?? '?'}ms, workerTid=${raw.workerTid ?? '?'}) — target thread is likely blocked in an uninstrumented call/lock or faulted on a mid-function block. Call trace_session(action="disarm", session="${session}", force=true) to cancel/detach and recover QBDI safely.`
        : 'Armed trace has not finished yet; trigger the target and call trace_session(action="collect") again, or call action="disarm" to cancel.',
    };
  }
  const cfg = tracked ?? {
    mode: parseTraceMode(raw.mode),
    recordMem: raw.recordMem === true,
    recordRegs: raw.recordRegs === true,
    capacity: Number(raw.cap) || TRACE_FULL_MAX,
  };
  let receipt: any;
  let autoHookRemoved: boolean | undefined;
  try {
    receipt = await drainAndPersistTrace(root, session, raw, cfg, (args, timeout) => cmd('qbdi_read', args, timeout));
  } finally {
    armedTraces.delete(session);
    if (tracked?.autoHookId) {
      try {
        const uh = await cmd('native_hook', { action: 'unhook', hookId: tracked.autoHookId, hard: 'true' }, 8000);
        autoHookRemoved = uh?.ok !== false;
      } catch {
        autoHookRemoved = false;
      }
    }
  }
  return {
    ...receipt,
    ...(autoHookRemoved !== undefined ? { autoHookRemoved } : {}),
    replayNotice: 'QBDI executed as a shadow replay BEFORE the original call ran; for randomized functions, inspect outputs inside trace memory writes rather than comparing against the outer java_call return value.',
  };
}

/** Cancel an armed next_hit trace and clean up any auto-installed temporary hook.
 *  Pass `{ force: true }` to cancel/detach a wedged running trace and un-wedge QBDI safely. */
export async function disarmTrace(session: string, cmd: Command, opts: { force?: boolean } = {}) {
  const tracked = armedTraces.get(session);
  const force = opts.force === true;
  let raw: any;
  let disarmErr: unknown;
  try {
    raw = await cmd('qbdi_trace', {
      paged: 'true',
      trigger: 'disarm_next_hit',
      ...(force ? { force: 'true' } : {}),
    }, 10000);
  } catch (err) {
    disarmErr = err;
    // On force:true, still soft-unhook any tracked temporary autoHook so new threads stop hitting a wedged block.
    if (force && tracked?.autoHookId) {
      try { await cmd('native_hook', { action: 'unhook', hookId: tracked.autoHookId, hard: 'false' }, 8000); } catch { /* best-effort */ }
    }
    throw disarmErr;
  }
  let autoHookRemoved: boolean | undefined;
  if (tracked?.autoHookId) {
    // When detaching an abandoned live thread, prefer soft-unhook (hard:'false') so we never tear
    // down trampoline bytes while the parked thread's frame is still inside the hook wrapper.
    const hardFlag = raw?.abandoned === true && raw?.workerAlive !== false ? 'false' : 'true';
    try {
      const uh = await cmd('native_hook', { action: 'unhook', hookId: tracked.autoHookId, hard: hardFlag }, 8000);
      autoHookRemoved = uh?.ok !== false;
    } catch {
      autoHookRemoved = false;
    }
  }
  if (raw?.ok !== false) armedTraces.delete(session);
  const { t: _t, op: _op, id: _rawId, traceId: agentTraceId, ...rest } = raw ?? {};
  return {
    ...rest,
    session,
    ...(agentTraceId !== undefined ? { agentTraceId } : {}),
    ...(autoHookRemoved !== undefined ? { autoHookRemoved } : {}),
  };
}

/** Probe agent QBDI readiness (Zygisk fd or already loaded) without modifying target mappings. */
export async function checkQbdiStatus(cmd: Command) {
  const raw = await cmd('qbdi_trace', { paged: 'true', trigger: 'status' }, 8000);
  const { t: _t, op: _op, id: _rawId, ...rest } = raw ?? {};
  return rest;
}

export async function queryTrace(root: string, id: string, opts: Record<string, unknown> = {}) {
  const meta = traceMetadata(root, id);
  const isHeatmap = meta.mode === 'heatmap';
  const afterSeq = integer(opts.afterSeq, -1, -1, TRACE_BUDGET_MAX, 'afterSeq');
  const limit = integer(opts.limit, 32, 1, 512, 'limit');
  const pc = opts.pc === undefined ? null : address(opts.pc);
  const lo = opts.minPc === undefined ? null : BigInt(address(opts.minPc));
  const hi = opts.maxPc === undefined ? null : BigInt(address(opts.maxPc));
  if (lo !== null && hi !== null && lo >= hi) throw new Error('minPc must precede maxPc');
  const mnemonic = opts.mnemonic === undefined ? '' : String(opts.mnemonic).trim().toLowerCase();
  if (mnemonic && !/^[a-z][a-z0-9.]{0,23}$/.test(mnemonic)) throw new Error('invalid mnemonic');
  const rows: StoredInsn[] = [];
  const stream = createReadStream(file(root, id, 'jsonl'));
  const lines = createInterface({ input: stream, crlfDelay: Infinity });
  let more = false;
  let rowIndex = 0;
  let lastCursor = afterSeq;
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      const r: StoredInsn = JSON.parse(line);
      // Heatmap rows are stored in hash-bucket order so firstSeq is unsorted; paginate by monotonic edgeIndex/rowIndex.
      const cursor = isHeatmap ? (typeof r.edgeIndex === 'number' ? r.edgeIndex : rowIndex) : r.seq;
      rowIndex++;
      const matchPc = !pc || r.addr === pc || r.from === pc || r.to === pc;
      if (cursor <= afterSeq || !matchPc || (lo !== null && BigInt(r.addr) < lo) || (hi !== null && BigInt(r.addr) >= hi) || (mnemonic && r.text.split(/\s/)[0].toLowerCase() !== mnemonic)) continue;
      if (rows.length === limit) { more = true; break; }
      rows.push(r);
      lastCursor = cursor;
    }
  } finally { lines.close(); stream.destroy(); }
  return { id, mode: meta.mode ?? 'full', complete: meta.complete, coverage: meta.coverage, afterSeq, nextAfterSeq: rows.length ? lastCursor : afterSeq, more, rows };
}

export async function traceStats(root: string, id: string) {
  const meta = traceMetadata(root, id);
  const mnemonics = new Map<string, number>(), pcs = new Map<string, number>(), blocks = new Map<string, number>(), edgeSources = new Map<string, number>();
  let previous: StoredInsn | null = null, count = 0, edgeRows = 0, totalEdgeHits = 0;
  const stream = createReadStream(file(root, id, 'jsonl')), lines = createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      const r: StoredInsn = JSON.parse(line);
      count++;
      if (typeof r.from === 'string' && typeof r.to === 'string') {
        const weight = Math.max(1, Number(r.hits) || 1);
        edgeRows++;
        totalEdgeHits += weight;
        pcs.set(r.to, (pcs.get(r.to) ?? 0) + weight);
        blocks.set(r.to, (blocks.get(r.to) ?? 0) + weight);
        edgeSources.set(r.from, (edgeSources.get(r.from) ?? 0) + weight);
        previous = r;
        continue;
      }
      const m = r.text ? r.text.split(/\s/)[0].toLowerCase() : '';
      if (m) mnemonics.set(m, (mnemonics.get(m) ?? 0) + 1);
      pcs.set(r.addr, (pcs.get(r.addr) ?? 0) + 1);
      if (!previous || BigInt(previous.addr) + 4n !== BigInt(r.addr) || (previous.text && /^(b(?:\..+)?|bl|blr|br|ret|cbz|cbnz|tbz|tbnz)\b/i.test(previous.text))) {
        blocks.set(r.addr, (blocks.get(r.addr) ?? 0) + 1);
      }
      previous = r;
    }
  } finally { lines.close(); stream.destroy(); }
  const top = (m: Map<string, number>) => [...m].sort((a, b) => b[1] - a[1]).slice(0, 32).map(([value, cnt]) => ({ value, count: cnt }));
  const {
    id: _metaId,
    tracePath: _metaTracePath,
    metaPath: _metaMetaPath,
    mode: _metaMode,
    execution: _metaExecution,
    complete: _metaComplete,
    count: _metaCount,
    edgeRows: _metaEdgeRows,
    totalEdgeHits: _metaTotalEdgeHits,
    uniquePcs: _metaUniquePcs,
    uniqueEdgeSources: _metaUniqueEdgeSources,
    hotEdgeSources: _metaHotEdgeSources,
    mnemonics: _metaMnemonics,
    hotPcs: _metaHotPcs,
    observedBlockEntries: _metaObservedBlockEntries,
    ...metaRest
  } = meta;
  return {
    id: meta.id ?? id,
    tracePath: resolve(file(root, id, 'jsonl')),
    metaPath: resolve(file(root, id, 'json')),
    mode: meta.mode ?? 'full',
    execution: meta.execution ?? 'active-call',
    complete: meta.complete,
    count,
    edgeRows,
    uniquePcs: pcs.size,
    ...(edgeRows > 0 ? { totalEdgeHits, uniqueEdgeSources: edgeSources.size, hotEdgeSources: top(edgeSources) } : {}),
    mnemonics: top(mnemonics),
    hotPcs: top(pcs),
    observedBlockEntries: top(blocks),
    ...metaRest,
  };
}

/** Memory-aware backward taint slice: crosses str->ldr memory hops when recordMem:true was captured,
 *  and stays conservative (reporting memory provenance barrier) when memory accesses were not recorded. */
export async function sliceTrace(root: string, id: string, opts: Record<string, unknown>) {
  const meta = traceMetadata(root, id);
  if (meta.mode === 'compact' || meta.mode === 'edge' || meta.mode === 'heatmap') {
    throw new Error(`slice requires mode="full" disassembled instructions (trace ${id} is mode="${meta.mode}")`);
  }
  const hasExplicitBefore = opts.beforeSeq !== undefined && opts.beforeSeq !== null && opts.beforeSeq !== '';
  const explicitBeforeSeq = hasExplicitBefore ? integer(opts.beforeSeq, TRACE_BUDGET_MAX, 0, TRACE_BUDGET_MAX, 'beforeSeq') : null;
  const maxScan = integer(opts.maxScan, 4096, 1, TRACE_FULL_MAX, 'maxScan');
  const ring: Array<StoredInsn | undefined> = new Array(maxScan);
  let seenCount = 0;
  const stream = createReadStream(file(root, id, 'jsonl')), lines = createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      const r: StoredInsn = JSON.parse(line);
      if (explicitBeforeSeq !== null && r.seq >= explicitBeforeSeq) break;
      ring[seenCount % maxScan] = r;
      seenCount++;
    }
  } finally {
    lines.close();
    stream.destroy();
  }
  const winLen = Math.min(seenCount, maxScan);
  const startPos = seenCount > maxScan ? (seenCount % maxScan) : 0;
  const rows: StoredInsn[] = new Array(winLen);
  for (let i = 0; i < winLen; i++) rows[i] = ring[(startPos + i) % maxScan]!;
  const beforeSeq = explicitBeforeSeq ?? (rows.length > 0 ? rows[rows.length - 1].seq + 1 : meta.recorded);
  const sliced = sliceTraceRows(rows, {
    register: opts.register === undefined ? undefined : String(opts.register),
    memAddr: opts.memAddr === undefined ? undefined : String(opts.memAddr),
    memSize: opts.memSize === undefined ? undefined : Number(opts.memSize),
    includeAddressDeps: opts.includeAddressDeps === true,
  });
  return {
    id,
    ...sliced,
    beforeSeq,
    scanned: rows.length,
    sourceComplete: meta.complete,
    limits: [
      sliced.memoryHops > 0
        ? 'Followed recorded str->ldr memory accesses; conditional flags, SIMD/vector state and external calls require additional evidence.'
        : 'Register dependencies only (enable recordMem:true to cross memory loads/stores); conditional flags, vector state and external calls require additional evidence.',
    ],
  };
}

async function nextRow(iter: AsyncIterator<string>): Promise<StoredInsn | null> {
  while (true) {
    const step = await iter.next();
    if (step.done) return null;
    if (step.value.trim()) return JSON.parse(step.value) as StoredInsn;
  }
}

/** Streaming lockstep diff over two persisted full/compact/edge traces (scales to 2,000,000+ rows without OOM). */
export async function diffTraces(root: string, id: string, otherId: string, opts: { maxScan?: number } = {}) {
  const metaA = traceMetadata(root, id);
  const metaB = traceMetadata(root, otherId);
  const maxRows = integer(opts.maxScan, TRACE_MAX_SCAN, 1, TRACE_MAX_SCAN, 'maxScan');

  const streamA = createReadStream(file(root, id, 'jsonl'));
  const streamB = createReadStream(file(root, otherId, 'jsonl'));
  const linesA = createInterface({ input: streamA, crlfDelay: Infinity });
  const linesB = createInterface({ input: streamB, crlfDelay: Infinity });

  const pcsA = new Map<string, number>();
  const pcsB = new Map<string, number>();
  const divergentWritesMap = new Map<string, { addr: string; pc: string; seq: number; valA: string; valB: string; count: number }>();
  const ringBefore: Array<{ seq: number; addr: string; text: string }> = [];

  let countA = 0, countB = 0, alignedPrefix = 0;
  let truncatedA = false, truncatedB = false;
  let firstPcDivergence: any = null;
  let firstDataDivergence: any = null;

  try {
    const iterA = linesA[Symbol.asyncIterator]();
    const iterB = linesB[Symbol.asyncIterator]();
    while (true) {
      const canA = countA < maxRows;
      const canB = countB < maxRows;
      const [a, b] = await Promise.all([canA ? nextRow(iterA) : Promise.resolve(null), canB ? nextRow(iterB) : Promise.resolve(null)]);
      if (a === null && b === null) break;

      if (a !== null) {
        countA++;
        if (pcsA.size < 250_000 || pcsA.has(a.addr)) pcsA.set(a.addr, (pcsA.get(a.addr) ?? 0) + 1);
      }
      if (b !== null) {
        countB++;
        if (pcsB.size < 250_000 || pcsB.has(b.addr)) pcsB.set(b.addr, (pcsB.get(b.addr) ?? 0) + 1);
      }

      if (a !== null && b !== null && !firstPcDivergence) {
        const idx = countA - 1;
        const pcDiff = a.addr !== b.addr || a.from !== b.from || a.to !== b.to;
        if (pcDiff) {
          firstPcDivergence = {
            index: idx,
            seqA: a.seq,
            seqB: b.seq,
            pcA: a.addr,
            pcB: b.addr,
            ...(a.from || b.from ? { fromA: a.from ?? null, fromB: b.from ?? null } : {}),
            textA: a.text,
            textB: b.text,
            contextBefore: [...ringBefore],
          };
        } else {
          alignedPrefix++;
          const memA = a.mem ?? [], memB = b.mem ?? [];
          const memDiffs: any[] = [];
          const mLen = Math.max(memA.length, memB.length);
          for (let mi = 0; mi < mLen; mi++) {
            const ma = memA[mi], mb = memB[mi];
            if (!ma || !mb || ma.op !== mb.op || ma.addr !== mb.addr || ma.val !== mb.val || ma.size !== mb.size) {
              memDiffs.push({ a: ma ?? null, b: mb ?? null });
              if (ma && mb && (ma.op === 'w' || ma.op === 'rw') && ma.addr === mb.addr && ma.val !== mb.val) {
                const prev = divergentWritesMap.get(ma.addr);
                if (prev) prev.count++;
                else if (divergentWritesMap.size < 64) {
                  divergentWritesMap.set(ma.addr, { addr: ma.addr, pc: a.addr, seq: a.seq, valA: ma.val, valB: mb.val, count: 1 });
                }
              }
            }
          }
          const regDiffs: Array<{ reg: string; valA: string; valB: string }> = [];
          if (Array.isArray(a.regs) && Array.isArray(b.regs)) {
            const rLen = Math.min(a.regs.length, b.regs.length);
            for (let ri = 0; ri < rLen; ri++) {
              if (a.regs[ri] !== b.regs[ri]) regDiffs.push({ reg: `x${ri}`, valA: a.regs[ri], valB: b.regs[ri] });
            }
            if (a.sp && b.sp && a.sp !== b.sp) regDiffs.push({ reg: 'sp', valA: a.sp, valB: b.sp });
          }
          if (!firstDataDivergence && (memDiffs.length > 0 || regDiffs.length > 0)) {
            firstDataDivergence = {
              index: idx,
              seq: a.seq,
              pc: a.addr,
              text: a.text,
              memDiffs: memDiffs.slice(0, 4),
              regDiffs: regDiffs.slice(0, 12),
            };
          }
          ringBefore.push({ seq: a.seq, addr: a.addr, text: a.text });
          if (ringBefore.length > 3) ringBefore.shift();
        }
      }

      if (countA === maxRows && a !== null) {
        if (await nextRow(iterA) !== null) truncatedA = true;
      }
      if (countB === maxRows && b !== null) {
        if (await nextRow(iterB) !== null) truncatedB = true;
      }
      if ((countA >= maxRows || a === null) && (countB >= maxRows || b === null)) break;
    }
  } finally {
    linesA.close(); linesB.close();
    streamA.destroy(); streamB.destroy();
  }

  let sharedPcs = 0;
  const onlyInA: Array<{ pc: string; hits: number }> = [];
  const onlyInB: Array<{ pc: string; hits: number }> = [];
  for (const [pc, hits] of pcsA) {
    if (pcsB.has(pc)) sharedPcs++;
    else onlyInA.push({ pc, hits });
  }
  for (const [pc, hits] of pcsB) {
    if (!pcsA.has(pc)) onlyInB.push({ pc, hits });
  }
  onlyInA.sort((x, y) => y.hits - x.hits);
  onlyInB.sort((x, y) => y.hits - x.hits);

  return {
    id,
    otherId,
    sourceCompleteA: metaA.complete,
    sourceCompleteB: metaB.complete,
    truncatedA,
    truncatedB,
    countA,
    countB,
    alignedPrefix,
    identicalControlFlow: !firstPcDivergence && countA === countB && !truncatedA && !truncatedB,
    firstPcDivergence,
    firstDataDivergence,
    divergentMemoryWrites: [...divergentWritesMap.values()],
    pcSummary: {
      uniquePcsA: pcsA.size,
      uniquePcsB: pcsB.size,
      sharedPcs,
      onlyInA: onlyInA.slice(0, 16),
      onlyInB: onlyInB.slice(0, 16),
    },
  };
}

/** Streaming VMP analyzer over persisted full/compact/edge traces (scales to 2,000,000+ rows without OOM). */
export async function analyzeVmpTrace(root: string, id: string, opts: { maxScan?: number; detail?: boolean } = {}) {
  const meta = traceMetadata(root, id);
  const maxRows = integer(opts.maxScan, TRACE_MAX_SCAN, 1, TRACE_MAX_SCAN, 'maxScan');
  const expected = Math.min(Number(meta.recorded ?? 0) || 0, maxRows);
  const acc = createVmpTraceAccumulator(expected);
  let scanned = 0;
  let scanTruncated = false;
  const stream = createReadStream(file(root, id, 'jsonl'));
  const lines = createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      if (scanned >= maxRows) { scanTruncated = true; break; }
      acc.push(JSON.parse(line));
      scanned++;
    }
  } finally {
    lines.close();
    stream.destroy();
  }
  return {
    id,
    mode: meta.mode ?? 'full',
    seen: meta.seen ?? scanned,
    sourceComplete: meta.complete,
    scanTruncated,
    recordMem: meta.recordMem === true,
    recordRegs: meta.recordRegs === true,
    ...acc.finish({ detail: opts.detail === true }),
  };
}

/** Export a persisted trace into an xdec-compatible TraceDB directory (trace.row, flow.row, callgraph.row, manifest.json). */
export async function exportTraceDb(
  root: string,
  id: string,
  opts: { outDir?: string; moduleBase?: string; moduleEnd?: string } = {},
) {
  const meta = traceMetadata(root, id);
  const modBase = opts.moduleBase !== undefined && String(opts.moduleBase).trim() !== '' ? BigInt(address(opts.moduleBase)) : null;
  const modEnd = opts.moduleEnd !== undefined && String(opts.moduleEnd).trim() !== '' ? BigInt(address(opts.moduleEnd)) : null;
  if (modBase !== null && modEnd !== null && modEnd <= modBase) {
    throw new Error('moduleEnd must be greater than moduleBase');
  }
  let targetDir: string;
  const rootResolved = resolve(root);
  if (opts.outDir !== undefined && String(opts.outDir).trim() !== '') {
    const rawOut = String(opts.outDir).trim();
    if (rawOut.includes('\0')) throw new Error('invalid outDir');
    targetDir = isAbsolute(rawOut) ? resolve(rawOut) : resolve(join(rootResolved, 'tracedb', rawOut));
    const rel = relative(rootResolved, targetDir);
    if (rel === '..' || rel.startsWith('..') || isAbsolute(rel)) {
      throw new Error('outDir must stay inside the Host data root (no path traversal)');
    }
  } else {
    targetDir = join(rootResolved, 'tracedb', id);
  }
  return exportPersistedTraceDb({
    id,
    jsonlPath: file(root, id, 'jsonl'),
    targetDir,
    meta,
    modBase,
    modEnd,
    maxScan: TRACE_MAX_SCAN,
  });
}
