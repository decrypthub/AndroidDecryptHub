// Streaming xdec-compatible TraceDB exporter (`trace.row`, `flow.row`, `callgraph.row`, `manifest.json`, IDA/Ghidra XREF scripts).
import { mkdirSync, writeFileSync, createWriteStream, createReadStream } from 'node:fs';
import { join } from 'node:path';
import { once } from 'node:events';
import { createInterface } from 'node:readline';

import { createVmpTraceAccumulator, resolveIndirectTargetFromRegs, type TraceRow } from './vmp_trace_analyzer.ts';

async function writeChunk(ws: ReturnType<typeof createWriteStream>, chunk: string) {
  if (!ws.write(chunk)) await once(ws, 'drain');
}

export interface ExportTraceDbInput {
  id: string;
  jsonlPath: string;
  targetDir: string;
  meta: Record<string, any>;
  modBase: bigint | null;
  modEnd: bigint | null;
  maxScan: number;
}

export async function exportPersistedTraceDb(input: ExportTraceDbInput) {
  const { id, jsonlPath, targetDir, meta, modBase, modEnd, maxScan } = input;
  mkdirSync(targetDir, { recursive: true });

  const tracePath = join(targetDir, 'trace.row');
  const flowPath = join(targetDir, 'flow.row');
  const callgraphPath = join(targetDir, 'callgraph.row');
  const manifestPath = join(targetDir, 'manifest.json');

  const inMod = (pc: bigint) => modBase !== null && pc >= modBase && (modEnd === null || pc < modEnd);
  const formatRebased = (pc: bigint) => inMod(pc) ? `0x${(pc - modBase!).toString(16)}` : `0x${pc.toString(16)}`;

  const traceWs = createWriteStream(tracePath, { flags: 'w', mode: 0o600 });
  const flowWs = createWriteStream(flowPath, { flags: 'w', mode: 0o600 });
  const cgWs = createWriteStream(callgraphPath, { flags: 'w', mode: 0o600 });
  let streamError: Error | null = null;
  for (const ws of [traceWs, flowWs, cgWs]) {
    ws.on('error', (err) => { if (!streamError) streamError = err; });
  }
  const writeChecked = async (ws: ReturnType<typeof createWriteStream>, chunk: string) => {
    if (streamError) throw streamError;
    await writeChunk(ws, chunk);
    if (streamError) throw streamError;
  };
  try {
    await Promise.all([once(traceWs, 'open'), once(flowWs, 'open'), once(cgWs, 'open')]);
  } catch (openErr) {
    traceWs.destroy(); flowWs.destroy(); cgWs.destroy();
    throw openErr;
  }

  const acc = createVmpTraceAccumulator(Math.min(Number(meta.recorded ?? 0) || 0, maxScan));
  const uniquePcs = new Set<string>();
  const dispSources = new Set<string>();
  let totalRows = 0;
  let edgeCount = 0;
  let callEvents = 0;
  let prevRow: TraceRow | null = null;
  let prevPcVal: bigint | null = null;
  let traceBuf: string[] = [];
  let flowBuf: string[] = [];
  let cgBuf: string[] = [];

  const flushBuffers = async () => {
    if (traceBuf.length) { await writeChecked(traceWs, traceBuf.join('\n') + '\n'); traceBuf = []; }
    if (flowBuf.length) { await writeChecked(flowWs, flowBuf.join('\n') + '\n'); flowBuf = []; }
    if (cgBuf.length) { await writeChecked(cgWs, cgBuf.join('\n') + '\n'); cgBuf = []; }
  };

  const stream = createReadStream(jsonlPath);
  const lines = createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      if (totalRows >= maxScan) break;
      const r: TraceRow = JSON.parse(line);
      totalRows++;
      acc.push(r);

      if (typeof r.from === 'string' && typeof r.to === 'string') {
        const fromBi = BigInt(r.from);
        const toBi = BigInt(r.to);
        if (fromBi === 0n) {
          continue;
        }
        const fromOut = formatRebased(fromBi);
        const toOut = formatRebased(toBi);
        if (uniquePcs.size < 2_000_000) { uniquePcs.add(fromOut); uniquePcs.add(toOut); }
        traceBuf.push(toOut);
        flowBuf.push(`${r.seq}\t${r.from}\t${r.to}\t${fromOut}\t${toOut}\tedge`);
        dispSources.add(r.from);
        edgeCount++;
        if (modBase !== null && inMod(fromBi) !== inMod(toBi)) {
          const kind = inMod(fromBi) ? 'external_call' : 'external_return';
          cgBuf.push(JSON.stringify({ seq: r.seq, from: r.from, to: r.to, fromOff: fromOut, toOff: toOut, kind }));
          callEvents++;
        }
      } else {
        const curBi = BigInt(r.addr);
        const curOut = formatRebased(curBi);
        if (uniquePcs.size < 2_000_000) uniquePcs.add(curOut);
        traceBuf.push(curOut);
        if (prevRow && prevPcVal !== null) {
          const prevParts = (prevRow.text ?? '').trim().split(/\s+/);
          const prevMnem = (prevParts[0] ?? '').toLowerCase();
          const prevIsPlt = prevMnem === 'br' && (prevParts[1]?.toLowerCase() === 'x16' || prevParts[1]?.toLowerCase() === 'x17');
          const prevRegTgt = (!prevIsPlt && prevRow.text) ? resolveIndirectTargetFromRegs(prevRow.text, prevRow.regs) : null;
          // Sparse onlyAtPcs + recordRegs trace: prevRow was an indirect branch whose PREINST target
          // was NOT curBi (next row in trace is the next checkpoint hit, not the handler body).
          if (prevRegTgt !== null && BigInt(prevRegTgt) !== curBi) {
            const tgtBi = BigInt(prevRegTgt);
            const fromOut = formatRebased(prevPcVal);
            const tgtOut = formatRebased(tgtBi);
            if (uniquePcs.size < 2_000_000) uniquePcs.add(tgtOut);
            flowBuf.push(`${prevRow.seq}\t${prevRow.addr}\t${prevRegTgt}\t${fromOut}\t${tgtOut}\tindirect-reg`);
            dispSources.add(prevRow.addr);
            edgeCount++;
            if (modBase !== null && inMod(prevPcVal) !== inMod(tgtBi)) {
              const ck = inMod(prevPcVal) ? 'external_call' : 'external_return';
              cgBuf.push(JSON.stringify({ seq: prevRow.seq, from: prevRow.addr, to: prevRegTgt, fromOff: fromOut, toOff: tgtOut, kind: ck }));
              callEvents++;
            }
          } else {
            const isCall = prevMnem === 'bl' || prevMnem === 'blr' || prevMnem.startsWith('blra');
            const isRet = prevMnem === 'ret' || prevMnem.startsWith('reta');
            const nonSeq = prevPcVal + 4n !== curBi;
            if (nonSeq || isCall || isRet) {
              const fromOut = formatRebased(prevPcVal);
              const kind = isCall ? 'call' : (isRet ? 'ret' : (prevMnem || 'jump'));
              flowBuf.push(`${prevRow.seq}\t${prevRow.addr}\t${r.addr}\t${fromOut}\t${curOut}\t${kind}`);
              dispSources.add(prevRow.addr);
              edgeCount++;
              if (isCall || isRet || (modBase !== null && inMod(prevPcVal) !== inMod(curBi))) {
                const ck = (isCall || isRet) ? kind : (inMod(prevPcVal) ? 'external_call' : 'external_return');
                cgBuf.push(JSON.stringify({ seq: prevRow.seq, from: prevRow.addr, to: r.addr, fromOff: fromOut, toOff: curOut, kind: ck }));
                callEvents++;
              }
            }
          }
        }
        prevRow = r;
        prevPcVal = curBi;
      }

      if (traceBuf.length >= 2048 || flowBuf.length >= 2048 || cgBuf.length >= 512) {
        await flushBuffers();
      }
    }
    if (prevRow && prevPcVal !== null) {
      const prevParts = (prevRow.text ?? '').trim().split(/\s+/);
      const prevMnem = (prevParts[0] ?? '').toLowerCase();
      const prevIsPlt = prevMnem === 'br' && (prevParts[1]?.toLowerCase() === 'x16' || prevParts[1]?.toLowerCase() === 'x17');
      const isIndBr = /^(?:br|blr|braa|braaz|brab|brabz|blraa|blraaz|blrab|blrabz)$/.test(prevMnem);
      const isKnownSparseRet = /^(?:ret|retaa|retab)$/.test(prevMnem) && dispSources.has(prevRow.addr);
      const tailRegTgt = (!prevIsPlt && (isIndBr || isKnownSparseRet) && prevRow.text) ? resolveIndirectTargetFromRegs(prevRow.text, prevRow.regs) : null;
      if (tailRegTgt !== null) {
        const tgtBi = BigInt(tailRegTgt);
        const fromOut = formatRebased(prevPcVal);
        const tgtOut = formatRebased(tgtBi);
        if (uniquePcs.size < 2_000_000) uniquePcs.add(tgtOut);
        flowBuf.push(`${prevRow.seq}\t${prevRow.addr}\t${tailRegTgt}\t${fromOut}\t${tgtOut}\tindirect-reg`);
        edgeCount++;
        if (modBase !== null && inMod(prevPcVal) !== inMod(tgtBi)) {
          const ck = inMod(prevPcVal) ? 'external_call' : 'external_return';
          cgBuf.push(JSON.stringify({ seq: prevRow.seq, from: prevRow.addr, to: tailRegTgt, fromOff: fromOut, toOff: tgtOut, kind: ck }));
          callEvents++;
        }
      }
    }
    await flushBuffers();
  } finally {
    lines.close();
    stream.destroy();
    for (const ws of [traceWs, flowWs, cgWs]) {
      if (!ws.destroyed) ws.end();
    }
    await Promise.all([traceWs, flowWs, cgWs].map(ws =>
      (ws.closed || ws.destroyed) ? Promise.resolve() : once(ws, 'close').catch(() => undefined)
    ));
  }

  const idaScriptPath = join(targetDir, 'apply_tracedb_ida.py');
  const ghidraScriptPath = join(targetDir, 'apply_tracedb_ghidra.py');
  writeFileSync(idaScriptPath, [
    '# Auto-generated by ADH TraceDB (xdec-compatible). Run in IDA Pro: File -> Script file...',
    'import json, os',
    'from collections import Counter, defaultdict',
    'import ida_bytes, ida_xref, idaapi, idc',
    'DIR = os.path.dirname(os.path.abspath(__file__))',
    'MANIFEST = os.path.join(DIR, "manifest.json")',
    'BASE = idaapi.get_imagebase()',
    'REBASED = True',
    'if os.path.isfile(MANIFEST):',
    '    try:',
    '        _m = json.load(open(MANIFEST, "r", encoding="utf-8"))',
    '        REBASED = bool(_m["rebased"]) if "rebased" in _m else bool(_m.get("moduleBase"))',
    '    except Exception: pass',
    'def _to_ea(off):',
    '    return BASE + off if (REBASED and off < 0x40000000 and (BASE == 0 or off < BASE or not ida_bytes.is_mapped(off))) else off',
    'edges = defaultdict(Counter)',
    'with open(os.path.join(DIR, "flow.row"), "r", encoding="utf-8") as fh:',
    '    for line in fh:',
    '        parts = line.rstrip("\\n").split("\\t")',
    '        if len(parts) >= 5:',
    '            w = int(parts[6]) if len(parts) >= 7 and parts[6].isdigit() else 1',
    '            edges[int(parts[3], 16)][int(parts[4], 16)] += w',
    'added = 0',
    'for f_off, targets in edges.items():',
    '    if len(targets) < 2: continue',
    '    f_ea = _to_ea(f_off)',
    '    idc.set_cmt(f_ea, f"[ADH TraceDB] {sum(targets.values())} hits -> {len(targets)} targets: " + ", ".join(f"0x{t:x}({c})" for t, c in targets.most_common(12)), 1)',
    '    for t_off in targets:',
    '        t_ea = _to_ea(t_off)',
    '        if ida_bytes.is_mapped(f_ea) and ida_bytes.is_mapped(t_ea):',
    '            ida_xref.add_cref(f_ea, t_ea, ida_xref.fl_JN | ida_xref.XREF_USER); added += 1',
    'print(f"[ADH TraceDB] Applied {added} indirect-branch XREFs across {len(edges)} sources (base={BASE:#x}).")',
    '',
  ].join('\n'), { mode: 0o600 });
  writeFileSync(ghidraScriptPath, [
    '# Auto-generated by ADH TraceDB (xdec-compatible). Run in Ghidra Script Manager.',
    '# @category DecryptHub',
    'import json, os',
    'from collections import Counter, defaultdict',
    'from ghidra.program.model.symbol import RefType, SourceType',
    'DIR = os.path.dirname(os.path.abspath(sourceFile.getAbsolutePath()))',
    'MANIFEST = os.path.join(DIR, "manifest.json")',
    'base = currentProgram.getImageBase().getOffset()',
    'rebased = True',
    'if os.path.isfile(MANIFEST):',
    '    try:',
    '        _m = json.load(open(MANIFEST, "r", encoding="utf-8"))',
    '        rebased = bool(_m["rebased"]) if "rebased" in _m else bool(_m.get("moduleBase"))',
    '    except Exception: pass',
    'af = currentProgram.getAddressFactory().getDefaultAddressSpace()',
    'rm = currentProgram.getReferenceManager(); listing = currentProgram.getListing()',
    'def _to_addr(off): return af.getAddress(base + off if (rebased and off < 0x40000000) else off)',
    'edges = defaultdict(Counter)',
    'with open(os.path.join(DIR, "flow.row"), "r", encoding="utf-8") as fh:',
    '    for line in fh:',
    '        parts = line.rstrip("\\n").split("\\t")',
    '        if len(parts) >= 5:',
    '            w = int(parts[6]) if len(parts) >= 7 and parts[6].isdigit() else 1',
    '            edges[int(parts[3], 16)][int(parts[4], 16)] += w',
    'added = 0',
    'for f_off, targets in edges.items():',
    '    if len(targets) < 2: continue',
    '    f_addr = _to_addr(f_off)',
    '    cu = listing.getCodeUnitAt(f_addr)',
    '    if cu is not None:',
    '        cu.setComment(cu.EOL_COMMENT, "[ADH TraceDB] %d hits -> %d targets: %s" % (sum(targets.values()), len(targets), ", ".join("0x%x(%d)" % (t, c) for t, c in targets.most_common(12))))',
    '    for t_off in targets:',
    '        rm.addMemoryReference(f_addr, _to_addr(t_off), RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, 0); added += 1',
    'println("[ADH TraceDB] Applied %d indirect-branch refs across %d sources." % (added, len(edges)))',
    '',
  ].join('\n'), { mode: 0o600 });

  const vmpSummary = acc.finish();
  const manifest = {
    format: 'adh-tracedb/v6-compat',
    rebased: modBase !== null,
    traceId: id,
    mode: meta.mode ?? vmpSummary.traceKind,
    complete: meta.complete === true,
    seen: meta.seen ?? totalRows,
    recorded: meta.recorded ?? totalRows,
    moduleBase: modBase !== null ? `0x${modBase.toString(16)}` : null,
    moduleEnd: modEnd !== null ? `0x${modEnd.toString(16)}` : null,
    totalRows,
    edgeCount,
    uniquePcs: uniquePcs.size,
    callEvents,
    topDispatchers: vmpSummary.likelyVmpDispatchers.slice(0, 8),
    files: {
      trace: tracePath,
      flow: flowPath,
      callgraph: callgraphPath,
      manifest: manifestPath,
      idaScript: idaScriptPath,
      ghidraScript: ghidraScriptPath,
    },
    exportedAt: new Date().toISOString(),
  };
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), { mode: 0o600 });
  return { ok: true, id, outDir: targetDir, ...manifest };
}
