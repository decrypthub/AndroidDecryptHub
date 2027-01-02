// Multi-DEX search, class-definition resolution, and sibling-DEX fallback helpers.
// Shares one implementation across MCP tools (`dex_index_search`, `dex_method_code`) and REST routes.
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { dumps } from './artifact_store.ts';
import { dumpBuf } from './artifact_service.ts';
import { disassembleDex, type DalvikResult } from './dalvik.ts';
import {
  extractMethodCode, isInnerClassOfQuery, listDexClassDefs, matchDexClassTier, parseDex, parseDexClassQuery,
  type MethodCode,
} from './dex.ts';
import {
  findClassDefsInIndex, findIndexedDexByPrefix, findInnerClassDefsInIndex, isDexIndexed, listIndexedDexDocuments,
  searchDexIndex, searchDexIndexMulti, type IndexedDexSummary,
} from './dex_index.ts';
import { getObservedArtDexCount } from './dump_service.ts';
import { type DumpMeta } from './host_types.ts';
import { sessions } from './session_store.ts';

export const MAX_MULTI_DEX_FANOUT = 128;

export interface DexScopeArgs {
  session?: string;
  package?: string;
  deviceId?: string;
}

export interface DexSearchArgs extends DexScopeArgs {
  sha?: string;
  query: string;
  limit?: number;
  verbose?: boolean;
}

export interface DexMethodCodeArgs extends DexScopeArgs {
  b64?: string;
  sha?: string;
  class: string;
  method?: string;
  disasm?: boolean;
  maxInsns?: number;
  limit?: number;
}

export interface SiblingDexDef {
  sha: string;
  dexName: string;
  className: string;
  methodCount: number;
  matchingMethodCount?: number;
}

function cleanStr(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

export function isMultiShaSelector(rawSha: string): boolean {
  return !rawSha || rawSha === '*' || rawSha.toLowerCase() === 'all';
}

function dexNameOf(sha: string, meta?: DumpMeta): string {
  if (meta?.path) return basename(meta.path);
  return `${sha.slice(0, 16)}.dex`;
}

function resolveSingleDumpSha(rawSha: string): string {
  if (dumps.has(rawSha)) return rawSha;
  const low = rawSha.toLowerCase();
  if (dumps.has(low)) return low;
  if (/^[a-f0-9]{8,63}$/.test(low)) {
    const matches = [...dumps.keys()].filter((k) => k.toLowerCase().startsWith(low));
    if (matches.length === 1) return matches[0];
    if (matches.length > 1) {
      throw Object.assign(
        new Error(`ambiguous sha prefix '${rawSha}' matched ${matches.length} artifacts (${matches.slice(0, 4).join(', ')})`),
        { status: 409 },
      );
    }
  }
  return rawSha;
}

function resolveSingleIndexedSha(rawSha: string): string {
  if (isDexIndexed(rawSha)) return rawSha;
  const low = rawSha.toLowerCase();
  if (low !== rawSha && isDexIndexed(low)) return low;
  const byPrefix = findIndexedDexByPrefix(low);
  if (byPrefix.sha) return byPrefix.sha;
  if (byPrefix.ambiguous) {
    throw Object.assign(
      new Error(`ambiguous sha prefix '${rawSha}' matched ${byPrefix.ambiguous.length} indexed DEXes (${byPrefix.ambiguous.slice(0, 4).join(', ')})`),
      { status: 409 },
    );
  }
  return rawSha;
}

interface ResolvedDexScope {
  hasScope: boolean;
  appliedScope: { session?: string; package?: string; deviceId?: string };
  resolvedPackage: string;
  scopeSummary: string;
  indexedShas: string[];
  allIndexedShas: string[];
  totalIndexedCount: number;
  globalIndexedCount: number;
  dexListTruncated: boolean;
  unindexedShas: string[];
  allDumpedDexesCount: number;
  cdexDumpsCount: number;
  dexNames: Map<string, string>;
}

function resolveDexScope(args: DexScopeArgs): ResolvedDexScope {
  const session = cleanStr(args.session);
  const pkg = cleanStr(args.package);
  const deviceId = cleanStr(args.deviceId);
  const hasScope = Boolean(session || pkg || deviceId);

  const appliedScope: { session?: string; package?: string; deviceId?: string } = {
    ...(session ? { session } : {}),
    ...(pkg ? { package: pkg } : {}),
    ...(deviceId ? { deviceId } : {}),
  };
  const scopeParts: string[] = [];
  if (session) scopeParts.push(`session=${session}`);
  if (pkg) scopeParts.push(`package=${pkg}`);
  if (deviceId) scopeParts.push(`deviceId=${deviceId}`);

  const indexedDocs = listIndexedDexDocuments();
  const indexedBySha = new Map<string, IndexedDexSummary>(indexedDocs.map((d) => [d.sha, d]));

  const sessionObj = session ? sessions.get(session) : undefined;
  const sessionPkg = sessionObj?.package && sessionObj.package !== '?' ? sessionObj.package : '';

  const devSessionIds = new Set<string>();
  const devPackages = new Set<string>();
  if (deviceId) {
    for (const s of sessions.values()) {
      const sDev = s.route?.target?.deviceId
        ?? (s.deviceBinding?.kind === 'device-runtime' ? s.deviceBinding.deviceId : undefined);
      if (sDev !== deviceId) continue;
      devSessionIds.add(s.sessionId);
      if (s.package && s.package !== '?') devPackages.add(s.package);
    }
  }

  const dexDumps: DumpMeta[] = [];
  let cdexDumpsCount = 0;
  for (const m of dumps.values()) {
    if (m.kind !== 'dex' && m.kind !== 'cdex') continue;
    if (hasScope) {
      const matchesSession = !session || m.sessionId === session || (sessionPkg !== '' && m.package === sessionPkg);
      const matchesPkg = !pkg || m.package === pkg;
      const matchesDevice = !deviceId || devSessionIds.has(m.sessionId) || (m.package !== '' && devPackages.has(m.package));
      if (!matchesSession || !matchesPkg || !matchesDevice) continue;
    }
    if (m.kind === 'cdex') { cdexDumpsCount++; continue; }
    dexDumps.push(m);
  }

  let resolvedPackage = pkg || sessionPkg;
  if (!resolvedPackage && dexDumps.length > 0) {
    const pkgsInDumps = new Set(dexDumps.map((m) => m.package).filter((p) => p && p !== '?'));
    if (pkgsInDumps.size === 1) resolvedPackage = [...pkgsInDumps][0];
  }

  const dexNames = new Map<string, string>();
  const indexedCandidates: Array<{ sha: string; meta?: DumpMeta; doc: IndexedDexSummary }> = [];
  const unindexedDumps: DumpMeta[] = [];
  const seenIndexed = new Set<string>();

  for (const m of dexDumps) {
    dexNames.set(m.sha256, dexNameOf(m.sha256, m));
    const doc = indexedBySha.get(m.sha256);
    if (doc) {
      seenIndexed.add(m.sha256);
      indexedCandidates.push({ sha: m.sha256, meta: m, doc });
    } else {
      unindexedDumps.push(m);
    }
  }

  // Unscoped queries also include DEXes indexed directly via `dex_index(b64=...)` without a dump entry.
  if (!hasScope) {
    for (const doc of indexedDocs) {
      if (seenIndexed.has(doc.sha)) continue;
      const meta = dumps.get(doc.sha);
      dexNames.set(doc.sha, dexNameOf(doc.sha, meta));
      indexedCandidates.push({ sha: doc.sha, meta, doc });
    }
  }

  // Prioritize: exact session match -> non-carrier (classCount > 0) -> newest capture/index -> largest size -> sha.
  indexedCandidates.sort((a, b) => {
    if (session) {
      const aExact = a.meta?.sessionId === session ? 1 : 0;
      const bExact = b.meta?.sessionId === session ? 1 : 0;
      if (bExact !== aExact) return bExact - aExact;
    }
    const aHasClasses = a.doc.classCount > 0 ? 1 : 0;
    const bHasClasses = b.doc.classCount > 0 ? 1 : 0;
    if (bHasClasses !== aHasClasses) return bHasClasses - aHasClasses;
    const aTime = a.meta?.capturedAt ?? a.doc.createdAt;
    const bTime = b.meta?.capturedAt ?? b.doc.createdAt;
    if (bTime !== aTime) return bTime - aTime;
    if (b.doc.size !== a.doc.size) return b.doc.size - a.doc.size;
    return a.sha.localeCompare(b.sha);
  });

  unindexedDumps.sort((a, b) => {
    if (session) {
      const aExact = a.sessionId === session ? 1 : 0;
      const bExact = b.sessionId === session ? 1 : 0;
      if (bExact !== aExact) return bExact - aExact;
    }
    if (b.capturedAt !== a.capturedAt) return b.capturedAt - a.capturedAt;
    if (b.size !== a.size) return b.size - a.size;
    return a.sha256.localeCompare(b.sha256);
  });

  const allIndexedShas = indexedCandidates.map((c) => c.sha);
  const indexedShas = allIndexedShas.slice(0, MAX_MULTI_DEX_FANOUT);
  const unindexedShas = unindexedDumps.map((m) => m.sha256);

  return {
    hasScope,
    appliedScope,
    resolvedPackage,
    scopeSummary: scopeParts.join(', '),
    indexedShas,
    allIndexedShas,
    totalIndexedCount: allIndexedShas.length,
    globalIndexedCount: indexedDocs.length,
    dexListTruncated: allIndexedShas.length > MAX_MULTI_DEX_FANOUT,
    unindexedShas,
    allDumpedDexesCount: dexDumps.length,
    cdexDumpsCount,
    dexNames,
  };
}

/**
 * Unified `dex_index_search` handler:
 * - Single concrete SHA -> exact backward-compatible `searchDexIndex` response (with `methods` vs `methodRefs`).
 * - `sha: "all" | "*"` or omitted -> multi-DEX fan-out scoped by `session` / `package` / `deviceId`
 *   (capped at `MAX_MULTI_DEX_FANOUT`), annotating every hit with `sha` + `dexName`, separating
 *   defined `methods` (`defined:true`) from external `methodRefs` (`defined:false`), omitting verbose
 *   `dexesSearched` unless `verbose:true`, and surfacing `observedArtDexCount` / `undumpedDexCount`
 *   when live `art_dexfiles` reported more DEXes than are currently indexed.
 */
export function runDexIndexSearch(args: DexSearchArgs) {
  if (args.query === undefined || args.query === null || String(args.query) === '') {
    throw Object.assign(new Error('dex_index_search requires a non-empty query'), { status: 400 });
  }
  const query = String(args.query);
  const rawSha = cleanStr(args.sha);

  if (!isMultiShaSelector(rawSha)) {
    const resolvedSha = resolveSingleIndexedSha(rawSha);
    if (!isDexIndexed(resolvedSha) && dumps.has(resolvedSha)) {
      throw Object.assign(
        new Error(`dex index not found for ${resolvedSha} — run dex_index(sha="${resolvedSha}") first`),
        { status: 404 },
      );
    }
    return searchDexIndex(resolvedSha, query, args.limit);
  }

  const scope = resolveDexScope(args);
  const multi = searchDexIndexMulti(scope.indexedShas, query, {
    limit: args.limit,
    dexNames: scope.dexNames,
  });

  const observedArt = getObservedArtDexCount({
    session: scope.appliedScope.session,
    package: scope.appliedScope.package || scope.resolvedPackage,
  });
  const artGap = observedArt && observedArt.total > scope.totalIndexedCount
    ? observedArt.total - scope.totalIndexedCount
    : 0;
  const undumpedDexCount = observedArt
    ? Math.max(0, observedArt.total - scope.allDumpedDexesCount - scope.cdexDumpsCount)
    : 0;

  const totalHits =
    multi.counts.strings + multi.counts.classes + multi.counts.methods + multi.counts.methodRefs +
    multi.counts.fields + multi.counts.callers + multi.counts.stringCallers + multi.counts.reflections;

  const hints: string[] = [];
  if (scope.indexedShas.length === 0 && scope.unindexedShas.length > 0) {
    hints.push(`No indexed DEXes matched the scope, but ${scope.unindexedShas.length} dumped DEX artifact(s) exist on disk (e.g. ${scope.unindexedShas[0]}). Run dex_index(sha=...) to build the SQLite index (dump_all_dex indexes standard DEXes automatically).`);
  } else if (scope.indexedShas.length === 0 && scope.hasScope && scope.globalIndexedCount > 0) {
    hints.push(`No dumped DEX artifacts matched ${scope.scopeSummary}, though ${scope.globalIndexedCount} DEX(es) exist in the global index without matching metadata. Omit session/package/deviceId or pass sha='all' alone to search all indexed DEXes, or run dump_all_dex.`);
  } else if (scope.indexedShas.length === 0) {
    hints.push('No indexed or dumped DEX artifacts found in scope. Run dump_all_dex(session=...) or dex_index(sha=...) first.');
  } else if (scope.unindexedShas.length > 0) {
    hints.push(`${scope.unindexedShas.length} additional dumped DEX artifact(s) in scope are not yet indexed (e.g. ${scope.unindexedShas[0]}). Run dex_index(sha=...) if expected symbols are missing.`);
  }
  if (artGap > 0 && observedArt) {
    const cdexNote = scope.cdexDumpsCount > 0 ? `, including ${scope.cdexDumpsCount} unindexable compact cdex` : '';
    hints.push(`Only ${scope.totalIndexedCount}/${observedArt.total} ART-loaded DEXes are indexed (${artGap} DEX(es) missing from index${cdexNote}). Run dump_all_dex(session=..., startIndex=...) to capture remaining DEXes before concluding a symbol is absent.`);
  }
  if (scope.indexedShas.length > 0 && multi.counts.classes === 0 && multi.counts.methods === 0 && multi.counts.methodRefs > 0) {
    hints.push(`Matched 0 defined class/method in indexed DEXes (${multi.counts.methodRefs} external method_ref hit(s) in methodRefs only); those DEXes only invoke/reference the target and do not define its bytecode.`);
  }
  if (scope.indexedShas.length > 0 && totalHits === 0 && hints.length === 0) {
    hints.push(`No matches across ${scope.indexedShas.length} indexed DEX(es). Verify spelling or run dump_all_dex if additional dynamic DEXes were loaded.`);
  }
  const hint = hints.length > 0 ? hints.join(' ') : undefined;

  return {
    mode: 'multi' as const,
    sha: rawSha || 'all',
    query,
    ...(scope.hasScope ? { scope: scope.appliedScope } : {}),
    searchedDexCount: scope.indexedShas.length,
    totalIndexedDexCount: scope.totalIndexedCount,
    matchedDexCount: multi.matchedDexCount,
    ...(scope.dexListTruncated ? { dexListTruncated: true, maxDexes: MAX_MULTI_DEX_FANOUT } : {}),
    ...(args.verbose === true ? {
      dexesSearched: scope.indexedShas.map((s) => {
        const meta = dumps.get(s);
        return {
          sha: s,
          dexName: scope.dexNames.get(s) ?? `${s.slice(0, 16)}.dex`,
          ...(meta?.package ? { package: meta.package } : {}),
          ...(meta?.sessionId ? { sessionId: meta.sessionId } : {}),
        };
      }),
    } : {}),
    unindexedDexCount: scope.unindexedShas.length,
    ...(scope.unindexedShas.length > 0 ? { unindexedDexShas: scope.unindexedShas.slice(0, 16) } : {}),
    ...(observedArt && artGap > 0 ? {
      observedArtDexCount: observedArt.total,
      undumpedDexCount,
      ...(scope.cdexDumpsCount > 0 ? { cdexDumpsCount: scope.cdexDumpsCount } : {}),
    } : {}),
    strings: multi.strings,
    classes: multi.classes,
    methods: multi.methods,
    methodRefs: multi.methodRefs,
    fields: multi.fields,
    callers: multi.callers,
    stringCallers: multi.stringCallers,
    reflections: multi.reflections,
    counts: multi.counts,
    ...(multi.truncated ? { truncated: true, truncatedCategories: multi.truncatedCategories } : {}),
    elapsedMs: multi.elapsedMs,
    ...(hint ? { hint } : {}),
  };
}

/**
 * Sub-millisecond SQLite lookup for sibling DEXes that DEFINE `classPat` when a single-SHA
 * `dex_method_code` call returned 0 matches.
 *
 * Strictly separates exact/target class definitions (`definedInOtherDex`) from related `$Inner`
 * classes (`relatedInnerClasses`) so querying `com.foo.KSecurity` never falsely claims `KSecurity$ENV`
 * is `KSecurity`.
 */
export function findSiblingDexDefinitions(
  classPat: string,
  excludeSha: string,
  scopeArgs: DexScopeArgs,
  method?: string,
): { definedInOtherDex: SiblingDexDef[]; relatedInnerClasses: SiblingDexDef[]; hint?: string } {
  let siblingShas: string[] | undefined;
  let allScopedShas: string[] | undefined;
  let resolvedPkg = cleanStr(scopeArgs.package);
  let resolvedSid = cleanStr(scopeArgs.session);
  const hasExplicitScope = Boolean(resolvedSid || resolvedPkg || cleanStr(scopeArgs.deviceId));
  if (hasExplicitScope) {
    const scope = resolveDexScope(scopeArgs);
    allScopedShas = scope.allIndexedShas;
    siblingShas = scope.allIndexedShas.filter((s) => s !== excludeSha);
    if (!resolvedPkg) resolvedPkg = scope.resolvedPackage;
  } else {
    const meta = dumps.get(excludeSha);
    if (meta?.package && meta.package !== '?') {
      resolvedPkg = meta.package;
      const scope = resolveDexScope({ package: meta.package });
      allScopedShas = scope.allIndexedShas;
      siblingShas = scope.allIndexedShas.filter((s) => s !== excludeSha);
    } else if (meta?.sessionId) {
      resolvedSid = meta.sessionId;
      const scope = resolveDexScope({ session: meta.sessionId });
      allScopedShas = scope.allIndexedShas;
      siblingShas = scope.allIndexedShas.filter((s) => s !== excludeSha);
    }
    // When no dump provenance exists, leave siblingShas undefined so findClassDefsInIndex searches all other indexed DEXes.
  }

  const hits = findClassDefsInIndex(classPat, {
    ...(siblingShas !== undefined ? { shas: siblingShas } : {}),
    excludeSha,
    method,
    limit: 16,
  });
  if (hits.length > 0) {
    const definedInOtherDex: SiblingDexDef[] = hits.map((h) => ({
      sha: h.sha,
      dexName: dexNameOf(h.sha, dumps.get(h.sha)),
      className: h.className,
      methodCount: h.methodCount,
      ...(h.matchingMethodCount !== undefined ? { matchingMethodCount: h.matchingMethodCount } : {}),
    }));
    const top = definedInOtherDex[0];
    const extra = definedInOtherDex.length > 1 ? ` (+${definedInOtherDex.length - 1} more sibling DEX(es))` : '';
    const hint = `Class '${classPat}' is not defined in ${excludeSha}, but is defined in sibling DEX ${top.sha} (${top.className}, ${top.methodCount} method(s))${extra}. Call dex_method_code with sha='${top.sha}' or sha='all'.`;
    return { definedInOtherDex, relatedInnerClasses: [], hint };
  }

  // Exact target class was not found in any indexed sibling DEX — check if related `$Inner` classes exist,
  // and report them separately in `relatedInnerClasses` without ever misclaiming they ARE the target class.
  const innerHits = findInnerClassDefsInIndex(classPat, {
    ...(allScopedShas !== undefined ? { shas: allScopedShas } : {}),
    method,
    limit: 16,
  });
  if (innerHits.length === 0) return { definedInOtherDex: [], relatedInnerClasses: [] };

  const relatedInnerClasses: SiblingDexDef[] = innerHits.map((h) => ({
    sha: h.sha,
    dexName: dexNameOf(h.sha, dumps.get(h.sha)),
    className: h.className,
    methodCount: h.methodCount,
    ...(h.matchingMethodCount !== undefined ? { matchingMethodCount: h.matchingMethodCount } : {}),
  }));
  const topInner = relatedInnerClasses[0];
  const extra = relatedInnerClasses.length > 1 ? ` (+${relatedInnerClasses.length - 1} more)` : '';
  const observedArt = getObservedArtDexCount({ session: resolvedSid, package: resolvedPkg });
  const indexedCount = allScopedShas ? allScopedShas.length : undefined;
  const artGapNote = observedArt && indexedCount !== undefined && observedArt.total > indexedCount
    ? ` Only ${indexedCount}/${observedArt.total} ART-loaded DEXes are indexed; run dump_all_dex(startIndex=...) to capture remaining DEXes.`
    : '';
  const hint = `Exact class '${classPat}' is not defined in ${excludeSha} or any indexed sibling DEX; only related inner class(es) exist (e.g. ${topInner.className} in ${topInner.sha}${extra}). Do not treat an inner class as '${classPat}' — the outer class may live in an undumped/unindexed DEX.${artGapNote}`;
  return { definedInOtherDex: [], relatedInnerClasses, hint };
}

interface MultiDexCandidate {
  sha: string;
  className: string;
  methodCount?: number;
  matchingMethodCount?: number;
  matchTier: 1 | 2 | 3;
  source: 'index' | 'disk-scan';
}

interface MultiDexMethodResolution {
  resolvedSha: string | null;
  resolvedDexName?: string;
  class: string;
  method: string | null;
  searchedDexCount: number;
  matchedDexCount: number;
  code: MethodCode[];
  methodMatches: number;
  disasm?: DalvikResult;
  otherMatchingDexes?: SiblingDexDef[];
  classDefinedIn?: SiblingDexDef[];
  relatedInnerClasses?: SiblingDexDef[];
  unindexedDexesScanned?: number;
  scope?: { session?: string; package?: string; deviceId?: string };
  hint?: string;
}

async function resolveMethodCodeMultiDex(
  cls: string,
  method: string | undefined,
  args: DexMethodCodeArgs,
): Promise<MultiDexMethodResolution> {
  const scope = resolveDexScope(args);
  const rawSha = cleanStr(args.sha);
  if (!rawSha && !scope.hasScope && scope.allDumpedDexesCount === 0 && scope.totalIndexedCount === 0) {
    throw Object.assign(
      new Error('need b64, sha (64-hex or "all"), session, or package — no dumped DEX artifacts are currently loaded'),
      { status: 400 },
    );
  }

  const indexedWithFile = scope.indexedShas.filter((s) => dumps.has(s));
  const indexedWithoutFile = scope.indexedShas.filter((s) => !dumps.has(s));
  const unindexedWithFile = scope.unindexedShas.filter((s) => dumps.has(s));

  const candidates: MultiDexCandidate[] = [];
  const seenCandidateKeys = new Set<string>();

  if (indexedWithFile.length > 0) {
    const idxHits = findClassDefsInIndex(cls, { shas: indexedWithFile, method, limit: 32 });
    for (const h of idxHits) {
      const key = `${h.sha}:${h.className}`;
      if (seenCandidateKeys.has(key)) continue;
      seenCandidateKeys.add(key);
      candidates.push({
        sha: h.sha,
        className: h.className,
        methodCount: h.methodCount,
        matchingMethodCount: h.matchingMethodCount,
        matchTier: h.matchTier,
        source: 'index',
      });
    }
  }

  // If no exact match was found in indexed DEXes, fast-scan unindexed dumped DEXes (class_defs only).
  let unindexedScannedCount = 0;
  const diskRelatedInner: SiblingDexDef[] = [];
  const hasExactIndexHit = candidates.some((c) => c.matchTier === 3 && (!method || (c.matchingMethodCount ?? 0) > 0));
  if (!hasExactIndexHit && unindexedWithFile.length > 0) {
    const remainingBudget = Math.max(0, MAX_MULTI_DEX_FANOUT - indexedWithFile.length);
    const toScan = unindexedWithFile.slice(0, remainingBudget);
    const parsedQuery = parseDexClassQuery(cls);
    for (const sha of toScan) {
      const meta = dumps.get(sha);
      if (!meta) continue;
      let buf: Buffer;
      try { buf = await readFile(meta.path); } catch { continue; }
      unindexedScannedCount++;
      const defs = listDexClassDefs(buf);
      let bestTier: 0 | 1 | 2 | 3 = 0;
      let bestDesc = '';
      for (const desc of defs) {
        const t = matchDexClassTier(desc, parsedQuery);
        if (t > bestTier) { bestTier = t; bestDesc = desc; if (t === 3) break; }
        else if (t === 0 && diskRelatedInner.length < 16 && isInnerClassOfQuery(desc, parsedQuery)) {
          diskRelatedInner.push({ sha, dexName: dexNameOf(sha, meta), className: desc, methodCount: 0 });
        }
      }
      if (bestTier !== 0) {
        const key = `${sha}:${bestDesc}`;
        if (!seenCandidateKeys.has(key)) {
          seenCandidateKeys.add(key);
          candidates.push({ sha, className: bestDesc, matchTier: bestTier, source: 'disk-scan' });
        }
      }
    }
  }

  const searchedDexCount = indexedWithFile.length + unindexedScannedCount;

  // Rank candidates: highest matchTier -> matching method in index -> methodCount -> sha.
  candidates.sort((a, b) => {
    if (b.matchTier !== a.matchTier) return b.matchTier - a.matchTier;
    const am = a.matchingMethodCount ?? 0, bm = b.matchingMethodCount ?? 0;
    if (bm !== am) return bm - am;
    const ac = a.methodCount ?? 0, bc = b.methodCount ?? 0;
    if (bc !== ac) return bc - ac;
    return a.sha.localeCompare(b.sha);
  });

  // Deduplicate by SHA (keeping best-ranked match per DEX) before reading bytes from disk.
  const distinctBySha: MultiDexCandidate[] = [];
  const seenShas = new Set<string>();
  for (const c of candidates) {
    if (seenShas.has(c.sha)) continue;
    seenShas.add(c.sha);
    distinctBySha.push(c);
  }

  const classDefinedNoMethod: SiblingDexDef[] = [];
  const MAX_DEX_OPEN = 8;

  for (let i = 0; i < Math.min(distinctBySha.length, MAX_DEX_OPEN); i++) {
    const cand = distinctBySha[i];
    const meta = dumps.get(cand.sha);
    if (!meta) continue;
    let buf: Buffer;
    try { buf = await readFile(meta.path); } catch { continue; }
    let parsed;
    try { parsed = parseDex(buf); } catch { continue; }

    const code = extractMethodCode(buf, parsed, cls, method);
    if (code.length > 0) {
      let disasm: DalvikResult | undefined;
      if (args.disasm === true) {
        // When an exact class descriptor matched, pin dexdump to that exact descriptor to avoid inner-class noise.
        const allSameExact = cand.matchTier === 3 && code.every((c) => c.method.startsWith(`${cand.className}->`));
        disasm = await disassembleDex(buf, {
          class: allSameExact ? cand.className : cls,
          method: method ?? '',
          maxInsns: args.maxInsns,
        });
      }
      const otherMatchingDexes: SiblingDexDef[] = distinctBySha
        .filter((o) => o.sha !== cand.sha)
        .slice(0, 16)
        .map((o) => ({
          sha: o.sha,
          dexName: dexNameOf(o.sha, dumps.get(o.sha)),
          className: o.className,
          methodCount: o.methodCount ?? 0,
          ...(o.matchingMethodCount !== undefined ? { matchingMethodCount: o.matchingMethodCount } : {}),
        }));
      return {
        resolvedSha: cand.sha,
        resolvedDexName: dexNameOf(cand.sha, meta),
        class: cls,
        method: method ?? null,
        searchedDexCount,
        matchedDexCount: distinctBySha.length,
        code,
        methodMatches: disasm ? (disasm.methodMatches ?? code.length) : code.length,
        ...(disasm ? { disasm } : {}),
        ...(otherMatchingDexes.length > 0 ? { otherMatchingDexes } : {}),
        ...(unindexedScannedCount > 0 ? { unindexedDexesScanned: unindexedScannedCount } : {}),
        ...(scope.hasScope ? { scope: scope.appliedScope } : {}),
      };
    }

    // If caller passed a partial method name with disasm:true (dexdump matches method substrings), try disasm directly.
    if (args.disasm === true && method) {
      const disasm = await disassembleDex(buf, {
        class: cand.matchTier === 3 ? cand.className : cls,
        method,
        maxInsns: args.maxInsns,
      });
      if ((disasm.methodMatches ?? 0) > 0) {
        return {
          resolvedSha: cand.sha,
          resolvedDexName: dexNameOf(cand.sha, meta),
          class: cls,
          method,
          searchedDexCount,
          matchedDexCount: distinctBySha.length,
          code,
          methodMatches: disasm.methodMatches ?? 0,
          disasm,
          ...(unindexedScannedCount > 0 ? { unindexedDexesScanned: unindexedScannedCount } : {}),
          ...(scope.hasScope ? { scope: scope.appliedScope } : {}),
        };
      }
    }

    classDefinedNoMethod.push({
      sha: cand.sha,
      dexName: dexNameOf(cand.sha, meta),
      className: cand.className,
      methodCount: cand.methodCount ?? 0,
    });
  }

  // Check if the class was indexed via b64 without a persisted dump file on disk.
  const indexOnlyHits = indexedWithoutFile.length > 0
    ? findClassDefsInIndex(cls, { shas: indexedWithoutFile, method, limit: 8 })
    : [];

  // When exact target class wasn't found anywhere, surface related `$Inner` classes separately
  // without misclaiming they are the target class.
  let relatedInnerClasses: SiblingDexDef[] = [];
  if (classDefinedNoMethod.length === 0 && indexOnlyHits.length === 0) {
    const seenInner = new Set<string>();
    const idxInner = indexedWithFile.length > 0
      ? findInnerClassDefsInIndex(cls, { shas: indexedWithFile, method, limit: 16 })
      : [];
    for (const h of idxInner) {
      const key = `${h.sha}:${h.className}`;
      if (seenInner.has(key)) continue;
      seenInner.add(key);
      relatedInnerClasses.push({
        sha: h.sha,
        dexName: dexNameOf(h.sha, dumps.get(h.sha)),
        className: h.className,
        methodCount: h.methodCount,
        ...(h.matchingMethodCount !== undefined ? { matchingMethodCount: h.matchingMethodCount } : {}),
      });
    }
    for (const d of diskRelatedInner) {
      const key = `${d.sha}:${d.className}`;
      if (seenInner.has(key) || relatedInnerClasses.length >= 16) continue;
      seenInner.add(key);
      relatedInnerClasses.push(d);
    }
  }

  const observedArt = getObservedArtDexCount({
    session: scope.appliedScope.session,
    package: scope.appliedScope.package || scope.resolvedPackage,
  });
  const artGapNote = observedArt && observedArt.total > scope.totalIndexedCount
    ? ` Only ${scope.totalIndexedCount}/${observedArt.total} ART-loaded DEXes are indexed; run dump_all_dex(startIndex=...) to capture remaining DEXes.`
    : '';

  let hint: string;
  if (classDefinedNoMethod.length > 0 && method) {
    const top = classDefinedNoMethod[0];
    hint = `Class '${cls}' is defined in ${top.sha} (${top.className}), but no method named '${method}' was found there. Omit 'method' to inspect all methods of that class.`;
  } else if (indexOnlyHits.length > 0) {
    const top = indexOnlyHits[0];
    hint = `Class '${cls}' is indexed in ${top.sha} (${top.className}), but its raw DEX bytes are not stored as a dump artifact on disk (it was indexed via b64). Pass b64 directly or run dump_all_dex(session=...) to persist the DEX.`;
  } else if (relatedInnerClasses.length > 0) {
    const topInner = relatedInnerClasses[0];
    const extra = relatedInnerClasses.length > 1 ? ` (+${relatedInnerClasses.length - 1} more)` : '';
    hint = `Exact class '${cls}' was not found in any of ${searchedDexCount} searched DEX(es); only related inner class(es) exist (e.g. ${topInner.className} in ${topInner.sha}${extra}). Do not treat an inner class as '${cls}' — pass the inner class name explicitly if you want it, or check undumped DEXes.${artGapNote}`;
  } else if (searchedDexCount === 0) {
    hint = scope.hasScope
      ? `No dumped DEX artifacts matched ${scope.scopeSummary}. Run dump_all_dex(session=...) or omit the scope filter.`
      : 'No dumped DEX artifacts are currently loaded. Run dump_all_dex(session=...) first.';
  } else {
    hint = `Class '${cls}'${method ? ` / method '${method}'` : ''} was not found in any of ${searchedDexCount} searched DEX(es). It may be an Android framework class, dynamically loaded later, or obfuscated under another name (try dex_index_search with sha='all').${artGapNote}`;
  }

  return {
    resolvedSha: null,
    class: cls,
    method: method ?? null,
    searchedDexCount,
    matchedDexCount: 0,
    code: [],
    methodMatches: 0,
    ...(args.disasm === true ? {
      disasm: {
        available: true,
        methodMatches: 0,
        returned: 0,
        methods: [],
        note: `no DEX among ${searchedDexCount} searched DEX(es) defined matching class/method`,
      },
    } : {}),
    ...(classDefinedNoMethod.length > 0 ? { classDefinedIn: classDefinedNoMethod.slice(0, 8) } : {}),
    ...(relatedInnerClasses.length > 0 ? { relatedInnerClasses: relatedInnerClasses.slice(0, 16) } : {}),
    ...(unindexedScannedCount > 0 ? { unindexedDexesScanned: unindexedScannedCount } : {}),
    ...(scope.hasScope ? { scope: scope.appliedScope } : {}),
    hint,
  };
}

/**
 * Unified MCP `dex_method_code` handler:
 * - `b64` -> 100% backward-compatible single-buffer extraction (+ optional disasm).
 * - Explicit single `sha` -> backward-compatible extraction (+ optional disasm), AND when
 *   `methodMatches === 0`, performs sub-millisecond SQLite lookup to populate exact `definedInOtherDex`
 *   (or separate `relatedInnerClasses` when only `$Inner` classes exist) + actionable `hint`.
 * - `sha: "all" | "*"` or omitted `sha` -> multi-DEX resolution across indexed & dumped DEXes.
 */
export async function runDexMethodCode(args: DexMethodCodeArgs) {
  const cls = cleanStr(args.class);
  if (!cls) throw Object.assign(new Error('need class'), { status: 400 });
  const method = args.method !== undefined && args.method !== null && String(args.method) !== ''
    ? String(args.method)
    : undefined;

  if (args.b64) {
    const buf = await dumpBuf({ b64: args.b64 });
    const code = extractMethodCode(buf, parseDex(buf), cls, method);
    if (args.disasm !== true) return code;
    return { code, disasm: await disassembleDex(buf, { class: cls, method: method ?? '', maxInsns: args.maxInsns }) };
  }

  const rawSha = cleanStr(args.sha);
  if (isMultiShaSelector(rawSha)) {
    return resolveMethodCodeMultiDex(cls, method, args);
  }

  const resolvedSha = resolveSingleDumpSha(rawSha);
  const buf = await dumpBuf({ sha: resolvedSha });
  const code = extractMethodCode(buf, parseDex(buf), cls, method);

  if (args.disasm === true) {
    const disasm = await disassembleDex(buf, { class: cls, method: method ?? '', maxInsns: args.maxInsns });
    if (code.length === 0 && (disasm.methodMatches ?? 0) === 0) {
      const sibling = findSiblingDexDefinitions(cls, resolvedSha, args, method);
      if (sibling.definedInOtherDex.length > 0) {
        return { code, disasm, sha: resolvedSha, definedInOtherDex: sibling.definedInOtherDex, hint: sibling.hint };
      }
      if (sibling.relatedInnerClasses.length > 0) {
        return {
          code, disasm, sha: resolvedSha,
          definedInOtherDex: [],
          relatedInnerClasses: sibling.relatedInnerClasses,
          hint: sibling.hint,
        };
      }
    }
    return { code, disasm };
  }

  if (code.length === 0) {
    const sibling = findSiblingDexDefinitions(cls, resolvedSha, args, method);
    if (sibling.definedInOtherDex.length > 0) {
      return {
        sha: resolvedSha,
        class: cls,
        method: method ?? null,
        code,
        methodMatches: 0,
        definedInOtherDex: sibling.definedInOtherDex,
        hint: sibling.hint,
      };
    }
    if (sibling.relatedInnerClasses.length > 0) {
      return {
        sha: resolvedSha,
        class: cls,
        method: method ?? null,
        code,
        methodMatches: 0,
        definedInOtherDex: [],
        relatedInnerClasses: sibling.relatedInnerClasses,
        hint: sibling.hint,
      };
    }
  }
  return code;
}

/**
 * REST `/api/dex/method_code` adapter sharing the exact same single/multi-DEX & sibling-hint logic
 * while preserving the REST envelope `{ class, method, count, recovered, empty, unresolvable, methods }`.
 */
export async function runDexMethodCodeHttp(args: DexMethodCodeArgs) {
  const cls = cleanStr(args.class);
  if (!cls) throw Object.assign(new Error('need class'), { status: 400 });
  const method = args.method !== undefined && args.method !== null && String(args.method) !== ''
    ? String(args.method)
    : undefined;
  const lim = Math.min(Math.max(Math.trunc(Number(args.limit)) || 200, 1), 5000);

  if (!args.b64 && isMultiShaSelector(cleanStr(args.sha))) {
    const res = await resolveMethodCodeMultiDex(cls, method, args);
    const recovered = res.code.filter((c) => c.codeItemHex).length;
    const unresolvable = res.code.filter((c) => c.unresolvable).length;
    return {
      ...res,
      count: res.code.length,
      recovered,
      empty: res.code.length - recovered - unresolvable,
      unresolvable,
      methods: res.code.slice(0, lim),
    };
  }

  const rawSha = cleanStr(args.sha);
  const resolvedSha = args.b64 ? '' : resolveSingleDumpSha(rawSha);
  const buf = await dumpBuf(args.b64 ? { b64: args.b64 } : { sha: resolvedSha });
  let parsed;
  try { parsed = parseDex(buf); }
  catch (e) { throw Object.assign(new Error((e as Error).message), { status: 422 }); }
  const codes = extractMethodCode(buf, parsed, cls, method);
  const recovered = codes.filter((c) => c.codeItemHex).length;
  const unresolvable = codes.filter((c) => c.unresolvable).length;
  const sibling = (!args.b64 && codes.length === 0 && resolvedSha)
    ? findSiblingDexDefinitions(cls, resolvedSha, args, method)
    : { definedInOtherDex: [], relatedInnerClasses: [] };
  return {
    class: cls,
    method: method ?? null,
    count: codes.length,
    recovered,
    empty: codes.length - recovered - unresolvable,
    unresolvable,
    methods: codes.slice(0, lim),
    ...(sibling.definedInOtherDex.length > 0 ? { definedInOtherDex: sibling.definedInOtherDex, hint: sibling.hint } : {}),
    ...(sibling.definedInOtherDex.length === 0 && sibling.relatedInnerClasses.length > 0
      ? { definedInOtherDex: [], relatedInnerClasses: sibling.relatedInnerClasses, hint: sibling.hint }
      : {}),
  };
}
