// Trace data belongs on the Host. Agent pages are drained before returning a small receipt.
import { mkdirSync, writeFileSync, renameSync, readFileSync, readdirSync, createWriteStream, createReadStream, rmSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { join, resolve, relative, isAbsolute } from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';

import { sliceTraceRows, createVmpTraceAccumulator, type TraceMemAccess } from './vmp_trace_analyzer.ts';
import { exportPersistedTraceDb } from './tracedb_exporter.ts';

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
function file(root: string, id: string, ext: string) { if (!UUID.test(id)) throw new Error('invalid trace id'); return join(dir(root), `${id}.${ext}`); }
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

/** Explicit active call, not a recording of the original application's execution. */
export async function recordTrace(root: string, session: string, opts: Record<string, any>, cmd: Command) {
  if (opts.confirm !== true) throw new Error('trace record actively invokes the function; confirm:true required');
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
  const defaultCap = mode === 'compact'
    ? 500_000
    : mode === 'edge'
      ? 250_000
      : mode === 'heatmap'
        ? TRACE_HEATMAP_MAX
        : (recordRegs ? 32768 : 65536);
  const budget = integer(opts.budget, 200000, 1, TRACE_BUDGET_MAX, 'budget');
  const timeMs = integer(opts.timeMs, 4000, 1, TRACE_TIME_MAX_MS, 'timeMs');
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
  const trigger = opts.trigger === 'next_hit' ? 'next_hit' : '';
  if (!opts.addr && (!opts.symLib || !opts.symbol)) throw new Error('addr or symLib+symbol required');
  if (!Array.isArray(opts.args ?? []) || (opts.args ?? []).length > 8) throw new Error('args must contain at most 8 unsigned integer/pointer values');
  const args = (opts.args ?? []).map((v: unknown) => {
    if ((typeof v !== 'string' && typeof v !== 'number') || !/^(0x[0-9a-f]+|[0-9]+)$/i.test(String(v))) throw new Error('args must be unsigned integer/pointer strings');
    if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new Error('large arguments require strings');
    if (BigInt(v) > 0xffffffffffffffffn) throw new Error('argument exceeds uint64');
    return String(v);
  }).join(',');
  const raw = await cmd('qbdi_trace', {
    symLib: opts.symLib ?? '',
    symbol: opts.symbol ?? '',
    addr: opts.addr ? address(opts.addr) : '',
    args,
    paged: 'true',
    budget,
    timeMs,
    capacity,
    ...(mode !== 'full' ? { mode } : {}),
    ...(trigger ? { trigger } : {}),
    ...(recordMem ? { recordMem: 'true' } : {}),
    ...(recordRegs ? { recordRegs: 'true' } : {}),
    ...(skipInsns > 0 ? { skipInsns } : {}),
    ...(onlyAtPcs ? { onlyAtPcs } : {}),
    ...(pcRanges ? { pcRanges } : {}),
    ...(instrumentRanges ? { instrumentRanges } : {}),
  }, timeMs + 10000);
  if (raw.ok === false || !Number.isSafeInteger(raw.traceId) || !Number.isSafeInteger(raw.count) || raw.count < 0 || raw.count > capacity) throw new Error(raw.error ?? 'agent does not support paged traces; deploy current agent');
  const effectiveMode: TraceMode = (raw.mode === 'compact' || raw.mode === 'edge' || raw.mode === 'heatmap' || raw.mode === 'full') ? raw.mode : mode;
  const id = randomUUID(), path = file(root, id, 'jsonl'), tmp = path + '.partial';
  let writer: ReturnType<typeof createWriteStream>;
  try {
    mkdirSync(dir(root), { recursive: true });
    writer = createWriteStream(tmp, { flags: 'wx', mode: 0o600 });
  } catch (e) {
    try { await cmd('qbdi_read', { traceId: raw.traceId, release: 'true' }, 5000); }
    catch (releaseError) { throw new Error(`${(e as Error).message}; agent release failed: ${(releaseError as Error).message}`); }
    throw e;
  }
  let writeError: Error | null = null;
  writer.on('error', e => { writeError = e; });
  let offset = 0, error = '', released = false;
  let useBinary = raw.binaryRead === true && (effectiveMode === 'compact' || effectiveMode === 'edge' || effectiveMode === 'heatmap' || effectiveMode === 'full');
  let binaryDrained = false;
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
          page = await cmd('qbdi_read', { traceId: raw.traceId, offset, limit: pageLimit, format: 'bin' }, Math.min(15000, remaining));
        } catch (binErr: any) {
          // Older device-runtime bulk gateways cap trace page limit at 1..128 JSON rows; degrade cleanly on first page.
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
            const toHex = `0x${toPc.toString(16)}`;
            linesOut[i] = `{"seq":${Number(firstSeq)},"edgeIndex":${offset + i},"from":"0x${fromPc.toString(16)}","to":"${toHex}","addr":"${toHex}","hits":${Number(hits)},"firstSeq":${Number(firstSeq)},"lastSeq":${Number(lastSeq)},"text":""}`;
          }
        } else {
          // QFL1 compact full binary frame (ADH-14)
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
            pos++; // pad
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

      const page = await cmd('qbdi_read', { traceId: raw.traceId, offset, limit: 128 }, Math.min(10000, remaining));
      if (page.ok !== true || page.traceId !== raw.traceId || page.offset !== offset || page.total !== raw.count || !Array.isArray(page.insns) || page.insns.length === 0 || page.insns.length > 128 || page.nextOffset !== offset + page.insns.length || page.nextOffset > raw.count) throw new Error(page.error ?? 'trace page discontinuity');
      const lines = page.insns.map((r: any, i: number) => {
        if ((effectiveMode === 'edge' || effectiveMode === 'heatmap') && typeof r.from === 'string' && typeof r.to === 'string') {
          const execSeq = Number(r.firstSeq ?? r.execSeq ?? r.seq);
          if (!Number.isSafeInteger(execSeq) || execSeq < 0) throw new Error('invalid trace edge sequence');
          const toHex = address(r.to);
          const row: StoredInsn = {
            seq: execSeq,
            edgeIndex: offset + i,
            from: address(r.from),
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
      try { released = (await cmd('qbdi_read', { traceId: raw.traceId, release: 'true' }, 5000)).ok === true; }
      catch (e) { error ||= `agent release failed: ${(e as Error).message}`; }
    }
  }
  if (writeError) error ||= (writeError as Error).message;
  const dataFd = openSync(tmp, 'r+'); try { fsyncSync(dataFd); } finally { closeSync(dataFd); }
  renameSync(tmp, path);
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  const { insns: _insns, ...metadata } = raw;
  const receipt = {
    ...metadata,
    id,
    session,
    mode: effectiveMode,
    binaryDrained,
    createdAt: new Date().toISOString(),
    execution: 'active-call',
    coverage: 'instrumented-module',
    recordMem: raw.recordMem === true || recordMem,
    recordRegs: raw.recordRegs === true || recordRegs,
    recorded: offset,
    complete: raw.complete === true && offset === raw.count && !error,
    transportComplete: offset === raw.count && !error,
    released,
    sha256: hash.digest('hex'),
    ...(error ? { error } : {}),
    limits: [
      'Invokes the function on a virtual stack with integer arguments; not the original call context.',
      'Only instructions instrumented by QBDI are recorded; external modules and native transfers are outside this coverage.',
      'The execution time guard runs at instrumented instructions and cannot interrupt a blocking external native call.',
      effectiveMode === 'heatmap'
        ? 'Heatmap mode aggregates constant-memory (from -> to) edge counts + firstSeq/lastSeq at basic-block entry granularity (320 KiB bounded agent RAM) scaling past 50M+ instructions without log blowup.'
        : effectiveMode === 'edge'
        ? 'Edge mode records non-sequential control-flow transitions (from -> to with exec seq) without per-instruction disassembly; use trace_session(action="vmp"|"export_tracedb") or re-record a narrow window with mode="full" for dataflow slicing.'
        : effectiveMode === 'compact'
          ? 'Compact mode records executed PCs without disassembly text; use trace_session(action="vmp"|"export_tracedb") or pair with static binary disassembly.'
          : (recordMem || recordRegs)
            ? 'Memory accesses (up to 2 per instruction) and/or GPR snapshots were captured where enabled; SIMD/FP and uninstrumented calls remain outside coverage.'
            : 'Memory values and full register states are not recorded (pass recordMem:true / recordRegs:true to enable). Text fields are bounded to 55 characters.',
      `Host page drain has a ${drainBudgetMs / 1000} second budget; incomplete transfers remain incomplete.`,
    ],
  };
  writeFileSync(file(root, id, 'json.tmp'), JSON.stringify(receipt, null, 2), { mode: 0o600 });
  const metaFd = openSync(file(root, id, 'json.tmp'), 'r+'); try { fsyncSync(metaFd); } finally { closeSync(metaFd); }
  renameSync(file(root, id, 'json.tmp'), file(root, id, 'json'));
  return receipt;
}

export async function queryTrace(root: string, id: string, opts: Record<string, unknown> = {}) {
  const meta = traceMetadata(root, id);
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
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      const r: StoredInsn = JSON.parse(line);
      const matchPc = !pc || r.addr === pc || r.from === pc || r.to === pc;
      if (r.seq <= afterSeq || !matchPc || (lo !== null && BigInt(r.addr) < lo) || (hi !== null && BigInt(r.addr) >= hi) || (mnemonic && r.text.split(/\s/)[0].toLowerCase() !== mnemonic)) continue;
      if (rows.length === limit) { more = true; break; }
      rows.push(r);
    }
  } finally { lines.close(); stream.destroy(); }
  return { id, mode: meta.mode ?? 'full', complete: meta.complete, coverage: meta.coverage, afterSeq, nextAfterSeq: rows.at(-1)?.seq ?? afterSeq, more, rows };
}

export async function traceStats(root: string, id: string) {
  const meta = traceMetadata(root, id);
  const mnemonics = new Map<string, number>(), pcs = new Map<string, number>(), blocks = new Map<string, number>(), edgeSources = new Map<string, number>();
  let previous: StoredInsn | null = null, count = 0, edgeRows = 0;
  const stream = createReadStream(file(root, id, 'jsonl')), lines = createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      const r: StoredInsn = JSON.parse(line);
      count++;
      if (typeof r.from === 'string' && typeof r.to === 'string') {
        edgeRows++;
        pcs.set(r.to, (pcs.get(r.to) ?? 0) + 1);
        blocks.set(r.to, (blocks.get(r.to) ?? 0) + 1);
        edgeSources.set(r.from, (edgeSources.get(r.from) ?? 0) + 1);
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
  return {
    ...meta,
    count,
    edgeRows,
    uniquePcs: pcs.size,
    ...(edgeRows > 0 ? { uniqueEdgeSources: edgeSources.size, hotEdgeSources: top(edgeSources) } : {}),
    mnemonics: top(mnemonics),
    hotPcs: top(pcs),
    observedBlockEntries: top(blocks),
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
export async function analyzeVmpTrace(root: string, id: string, opts: { maxScan?: number } = {}) {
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
    ...acc.finish(),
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
