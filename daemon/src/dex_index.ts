// Persistent DEX inverted index (WS-F). SQLite stays in the Host ADH Daemon layer; the
// injected agent only supplies bytes. Rows are keyed by dex SHA + parser version so stale
// indexes are rebuilt explicitly instead of returning plausible but mismatched results.
import { createHash } from 'node:crypto';
import { mkdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {DATA_DIR, log} from "./host_environment.ts";
import { analyzeDexCode, parseDex, parseDexClassQuery } from './dex.ts';

const PARSER_VERSION = 2;
export const DEX_INDEX_FILE = join(DATA_DIR, 'dex-index.sqlite');

// Journal mode. Default unchanged (WAL); this exists as an escape hatch, deliberately NOT as a
// changed default.
//
// SQLite's documentation says WAL does not work on a network filesystem — it needs the -shm
// shared-memory file, which network mounts do not provide coherently. Measured 2026-09-30: this
// index lived on a shared SMB tree and came back SQLITE_CORRUPT ("database disk image is
// malformed"), and on SMB the corrupt file could not be renamed from Linux (`mv` → "device or
// resource busy") because another host still held it — i.e. TWO machines had the same DB open.
//
// That second fact is why this default was left alone. Concurrent writers corrupt a SQLite file
// under any journal mode; I did not measure DELETE preventing anything, and this project does not
// change a default on a theory. The real fix is to stop sharing the database at all — set
// ADH_DATA_DIR (daemon/src/host_environment.ts) to local disk, which was measured to take this same index from
// 3-of-4 dexes failing with SQLITE_CORRUPT to 4-of-4 classifying in ~1s.
// Set ADH_SQLITE_JOURNAL to DELETE/TRUNCATE/PERSIST/MEMORY only if you have measured a reason to.
const JOURNAL_MODES = ['DELETE', 'TRUNCATE', 'PERSIST', 'MEMORY', 'WAL'];
const JOURNAL_MODE = (() => {
  const want = (process.env.ADH_SQLITE_JOURNAL ?? 'WAL').toUpperCase();
  return JOURNAL_MODES.includes(want) ? want : 'WAL';
})();

// A damaged index is DROPPED, not reported: everything in this file is a cache of work the DEX
// parser can redo, while the .dex bytes on disk are untouched — so the only cost of starting over
// is the rebuild. Corruption used to be permanent (measured 2026-09-30: this file lived on a shared
// SMB tree held open by two hosts, came back SQLITE_CORRUPT ("database disk image is malformed"),
// and every index query then failed for two days until the file was moved to local disk). The open
// path AND the query path are both covered, because SQLite can serve a readable schema over
// unreadable pages and only fail later.
const CORRUPT_DB_RE = /malformed|not a database|file is encrypted|SQLITE_CORRUPT|SQLITE_NOTADB/i;
function isCorruptDbError(error: unknown): boolean {
  return CORRUPT_DB_RE.test(String((error as Error)?.message ?? error));
}

function discardIndexFile(reason: string): void {
  log(`[dex-index] ${DEX_INDEX_FILE} 损坏，丢弃重建 (${reason})`);
  for (const suffix of ['', '-wal', '-shm']) {
    try { unlinkSync(DEX_INDEX_FILE + suffix); } catch { /* absent is the normal case */ }
  }
}

function openIndexDb(): DatabaseSync {
  mkdirSync(DATA_DIR, { recursive: true });
  const opened = new DatabaseSync(DEX_INDEX_FILE);
  try { createSchema(opened); return opened; }
  catch (error) {
    if (!isCorruptDbError(error)) throw error;
    try { opened.close(); } catch { /* already unusable */ }
    discardIndexFile(String((error as Error)?.message ?? error));
    const fresh = new DatabaseSync(DEX_INDEX_FILE);
    createSchema(fresh);
    return fresh;
  }
}

function createSchema(target: DatabaseSync) {
  target.exec(`
  PRAGMA journal_mode = ${JOURNAL_MODE};
  PRAGMA synchronous = NORMAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS dex_documents (
    sha TEXT PRIMARY KEY, size INTEGER NOT NULL, parser_version INTEGER NOT NULL,
    magic TEXT NOT NULL, string_count INTEGER NOT NULL, type_count INTEGER NOT NULL,
    proto_count INTEGER NOT NULL, field_count INTEGER NOT NULL, method_count INTEGER NOT NULL,
    class_count INTEGER NOT NULL, methods_with_code INTEGER NOT NULL, skipped_methods INTEGER NOT NULL,
    call_count INTEGER NOT NULL, string_use_count INTEGER NOT NULL, reflection_count INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS dex_strings (
    sha TEXT NOT NULL, string_idx INTEGER NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (sha, string_idx), FOREIGN KEY (sha) REFERENCES dex_documents(sha) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_strings_value ON dex_strings(sha, value COLLATE NOCASE);
  CREATE TABLE IF NOT EXISTS dex_classes (
    sha TEXT NOT NULL, class_idx INTEGER NOT NULL, name TEXT NOT NULL, super_name TEXT NOT NULL, access INTEGER NOT NULL,
    PRIMARY KEY (sha, class_idx), FOREIGN KEY (sha) REFERENCES dex_documents(sha) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_classes_name ON dex_classes(sha, name COLLATE NOCASE);
  CREATE TABLE IF NOT EXISTS dex_methods (
    sha TEXT NOT NULL, method_idx INTEGER NOT NULL, class_name TEXT NOT NULL, name TEXT NOT NULL,
    proto TEXT NOT NULL, return_type TEXT NOT NULL, params_json TEXT NOT NULL,
    PRIMARY KEY (sha, method_idx), FOREIGN KEY (sha) REFERENCES dex_documents(sha) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_methods_name ON dex_methods(sha, class_name COLLATE NOCASE, name COLLATE NOCASE);
  CREATE TABLE IF NOT EXISTS dex_fields (
    sha TEXT NOT NULL, field_idx INTEGER NOT NULL, class_name TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
    PRIMARY KEY (sha, field_idx), FOREIGN KEY (sha) REFERENCES dex_documents(sha) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_fields_name ON dex_fields(sha, class_name COLLATE NOCASE, name COLLATE NOCASE);
  CREATE TABLE IF NOT EXISTS dex_field_uses (
    sha TEXT NOT NULL, field_idx INTEGER NOT NULL, caller_idx INTEGER NOT NULL, access TEXT NOT NULL CHECK(access IN ('read','write')),
    PRIMARY KEY (sha, field_idx, caller_idx, access),
    FOREIGN KEY (sha, field_idx) REFERENCES dex_fields(sha, field_idx) ON DELETE CASCADE,
    FOREIGN KEY (sha, caller_idx) REFERENCES dex_methods(sha, method_idx) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_field_callers ON dex_field_uses(sha, field_idx, access);
  CREATE TABLE IF NOT EXISTS dex_string_uses (
    sha TEXT NOT NULL, string_idx INTEGER NOT NULL, caller_idx INTEGER NOT NULL,
    PRIMARY KEY (sha, string_idx, caller_idx),
    FOREIGN KEY (sha, string_idx) REFERENCES dex_strings(sha, string_idx) ON DELETE CASCADE,
    FOREIGN KEY (sha, caller_idx) REFERENCES dex_methods(sha, method_idx) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_string_callers ON dex_string_uses(sha, caller_idx);
  CREATE TABLE IF NOT EXISTS dex_calls (
    sha TEXT NOT NULL, caller_idx INTEGER NOT NULL, callee_idx INTEGER NOT NULL,
    PRIMARY KEY (sha, caller_idx, callee_idx),
    FOREIGN KEY (sha, caller_idx) REFERENCES dex_methods(sha, method_idx) ON DELETE CASCADE,
    FOREIGN KEY (sha, callee_idx) REFERENCES dex_methods(sha, method_idx) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_callers_by_callee ON dex_calls(sha, callee_idx);
  CREATE TABLE IF NOT EXISTS dex_reflections (
    sha TEXT NOT NULL, caller_idx INTEGER NOT NULL, api TEXT NOT NULL,
    target_class TEXT NOT NULL, target_descriptor TEXT NOT NULL,
    PRIMARY KEY (sha, caller_idx, api, target_class),
    FOREIGN KEY (sha, caller_idx) REFERENCES dex_methods(sha, method_idx) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS dex_reflection_target ON dex_reflections(sha, target_class COLLATE NOCASE);
`);
}

let db: DatabaseSync | undefined;
let getDocument: ReturnType<DatabaseSync['prepare']>;

/**
 * Run one index operation against the live handle. SQLite can report corruption at query time (see
 * CORRUPT_DB_RE above), so the retry lives here rather than only at open: drop the file, rebuild
 * the schema, and give the caller one clean attempt. Non-corruption errors are rethrown untouched.
 */
function withIndex<T>(operation: (database: DatabaseSync) => T): T {
  if (!db) { db = openIndexDb(); getDocument = db.prepare('SELECT * FROM dex_documents WHERE sha = ?'); }
  try { return operation(db); }
  catch (error) {
    if (!isCorruptDbError(error)) throw error;
    try { db.close(); } catch { /* already unusable */ }
    discardIndexFile(`${String((error as Error)?.message ?? error)} — 运行期`);
    db = openIndexDb();
    getDocument = db.prepare('SELECT * FROM dex_documents WHERE sha = ?');
    return operation(db);
  }
}

type DocumentRow = {
  sha: string; size: number; parser_version: number; magic: string;
  string_count: number; type_count: number; proto_count: number; field_count: number;
  method_count: number; class_count: number; methods_with_code: number; skipped_methods: number;
  call_count: number; string_use_count: number; reflection_count: number; created_at: number;
};

function publicDocument(row: DocumentRow, cached: boolean, elapsedMs: number, rebuildReason?: string) {
  return {
    sha: row.sha, size: row.size, parserVersion: row.parser_version, magic: row.magic,
    counts: {
      strings: row.string_count, types: row.type_count, protos: row.proto_count,
      fields: row.field_count, methods: row.method_count, classes: row.class_count,
      methodsWithCode: row.methods_with_code, skipped: row.skipped_methods,
      calls: row.call_count, stringUses: row.string_use_count, reflections: row.reflection_count,
    },
    cached, elapsedMs, indexFile: DEX_INDEX_FILE, ...(rebuildReason ? { rebuildReason } : {}),
  };
}

export function ensureDexIndex(buf: Buffer) {
  return withIndex(() => ensureDexIndexInner(buf));
}

function ensureDexIndexInner(buf: Buffer) {
  const started = performance.now();
  const sha = createHash('sha256').update(buf).digest('hex');
  const existing = getDocument.get(sha) as DocumentRow | undefined;
  if (existing && existing.size === buf.length && existing.parser_version === PARSER_VERSION)
    return publicDocument(existing, true, +(performance.now() - started).toFixed(2));

  const parsed = parseDex(buf);
  const analysis = analyzeDexCode(buf, parsed);
  const row: DocumentRow = {
    sha, size: buf.length, parser_version: PARSER_VERSION, magic: parsed.magic,
    string_count: parsed.counts.strings, type_count: parsed.counts.types,
    proto_count: parsed.counts.protos, field_count: parsed.counts.fields,
    method_count: parsed.counts.methods, class_count: parsed.counts.classes,
    methods_with_code: analysis.methodsWithCode, skipped_methods: analysis.skipped,
    call_count: analysis.calls.length, string_use_count: analysis.stringUses.length,
    reflection_count: analysis.reflections.length, created_at: Date.now(),
  };
  const insertDoc = db.prepare(`INSERT INTO dex_documents VALUES (${Array(16).fill('?').join(',')})`);
  const insertString = db.prepare('INSERT INTO dex_strings VALUES (?, ?, ?)');
  const insertClass = db.prepare('INSERT INTO dex_classes VALUES (?, ?, ?, ?, ?)');
  const insertMethod = db.prepare('INSERT INTO dex_methods VALUES (?, ?, ?, ?, ?, ?, ?)');
  const insertField = db.prepare('INSERT INTO dex_fields VALUES (?, ?, ?, ?, ?)');
  const insertFieldUse = db.prepare('INSERT OR IGNORE INTO dex_field_uses VALUES (?, ?, ?, ?)');
  const insertStringUse = db.prepare('INSERT OR IGNORE INTO dex_string_uses VALUES (?, ?, ?)');
  const insertCall = db.prepare('INSERT OR IGNORE INTO dex_calls VALUES (?, ?, ?)');
  const insertReflection = db.prepare('INSERT OR IGNORE INTO dex_reflections VALUES (?, ?, ?, ?, ?)');
  db.exec('BEGIN IMMEDIATE');
  try {
    if (existing) db.prepare('DELETE FROM dex_documents WHERE sha = ?').run(sha);
    insertDoc.run(
      row.sha, row.size, row.parser_version, row.magic, row.string_count, row.type_count,
      row.proto_count, row.field_count, row.method_count, row.class_count, row.methods_with_code,
      row.skipped_methods, row.call_count, row.string_use_count, row.reflection_count, row.created_at,
    );
    parsed.strings.forEach((value, idx) => insertString.run(sha, idx, value));
    parsed.classes.forEach((c, idx) => insertClass.run(sha, idx, c.name, c.superName, c.access));
    parsed.methods.forEach((m, idx) => insertMethod.run(sha, idx, m.cls, m.name, m.proto, m.returnType, JSON.stringify(m.params)));
    parsed.fields.forEach((f, idx) => insertField.run(sha, idx, f.cls, f.name, f.type));
    analysis.fieldAccesses.forEach(x => insertFieldUse.run(sha, x.fieldIdx, x.callerIdx, x.access));
    analysis.stringUses.forEach(x => insertStringUse.run(sha, x.stringIdx, x.callerIdx));
    analysis.calls.forEach(x => insertCall.run(sha, x.callerIdx, x.calleeIdx));
    analysis.reflections.forEach(x => insertReflection.run(sha, x.callerIdx, x.api, x.targetClass, x.targetDescriptor));
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
  const rebuildReason = !existing ? 'new' : existing.size !== buf.length ? 'size-mismatch' : 'parser-version-mismatch';
  return publicDocument(row, false, +(performance.now() - started).toFixed(2), rebuildReason);
}

// Drop a document and everything derived from it (the child tables cascade). Used by artifact
// retention: once the dex file is deleted, an index row for it would answer `dex_index_search`
// with hits whose bytes no longer exist — a stale answer is worse than no answer.
export function deleteDexDocument(sha: string): boolean {
  return withIndex(() => deleteDexDocumentInner(sha));
}

function deleteDexDocumentInner(sha: string): boolean {
  const info = db.prepare('DELETE FROM dex_documents WHERE sha = ?').run(sha);
  return Number(info.changes) > 0;
}

export interface IndexedDexSummary {
  sha: string;
  size: number;
  classCount: number;
  methodCount: number;
  stringCount: number;
  createdAt: number;
}

export function listIndexedDexDocuments(): IndexedDexSummary[] {
  return withIndex((database) =>
    (database.prepare(
      'SELECT sha, size, class_count AS classCount, method_count AS methodCount, string_count AS stringCount, created_at AS createdAt FROM dex_documents ORDER BY created_at DESC, sha ASC',
    ).all() as unknown as IndexedDexSummary[]),
  );
}

export function isDexIndexed(sha: string): boolean {
  return withIndex(() => Boolean(getDocument.get(sha)));
}

export function findIndexedDexByPrefix(prefix: string): { sha?: string; ambiguous?: string[] } {
  const clean = prefix.trim().toLowerCase();
  if (!/^[a-f0-9]{8,63}$/.test(clean)) return {};
  return withIndex((database) => {
    const rows = database.prepare('SELECT sha FROM dex_documents WHERE sha LIKE ? ORDER BY created_at DESC LIMIT 8').all(`${clean}%`) as { sha: string }[];
    if (rows.length === 1) return { sha: rows[0].sha };
    if (rows.length > 1) return { ambiguous: rows.map((r) => r.sha) };
    return {};
  });
}

const DOTTED_CLASS_RE = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/;

function escapeLike(s: string): string {
  return s.replace(/[\\%_]/g, '\\$&');
}

function containsLike(s: string): string {
  return `%${escapeLike(s)}%`;
}

/**
 * Build a SQLite predicate for a JNI class descriptor column (e.g. "Lhs/a;", "Lcom/foo/Bar;").
 * When the query is a dotted Java class name like "hs.a" or "com.example.demo.SampleCrypto", also
 * matches exact/boundary descriptors ("Lhs/a;", "Lhs/a$%", "%/hs/a;", "%/hs/a$%") without matching
 * mid-identifier substrings such as "Lcom/example/auths/api;".
 */
function classDescriptorSqlFilter(column: string, query: string): { sql: string; params: string[]; exactDesc: string | null } {
  const trimmed = query.trim();
  const like = containsLike(query);
  if (DOTTED_CLASS_RE.test(trimmed)) {
    const slash = trimmed.replace(/\./g, '/');
    const esc = escapeLike(slash);
    const exactDesc = `L${slash};`;
    return {
      sql: `(${column} LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${column} = ? COLLATE NOCASE OR ${column} LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${column} LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${column} LIKE ? ESCAPE '\\' COLLATE NOCASE)`,
      params: [like, exactDesc, `%/${esc};`, `L${esc}$%`, `%/${esc}$%`],
      exactDesc,
    };
  }
  return {
    sql: `${column} LIKE ? ESCAPE '\\' COLLATE NOCASE`,
    params: [like],
    exactDesc: null,
  };
}

export function searchDexIndex(sha: string, query: string, limit = 200) {
  return withIndex((database) => searchDexIndexInner(database, sha, query, limit));
}

function searchDexIndexInner(database: DatabaseSync, sha: string, query: string, limit = 200) {
  const started = performance.now();
  const document = getDocument.get(sha) as DocumentRow | undefined;
  if (!document) throw Object.assign(new Error('dex index not found'), { status: 404 });
  const cap = Math.max(1, Math.min(1000, Number(limit) || 200));
  const probeLimit = cap + 1;
  const like = containsLike(query);
  const clsFilter = classDescriptorSqlFilter('name', query);
  const mClsFilter = classDescriptorSqlFilter('class_name', query);
  const fClsFilter = classDescriptorSqlFilter('f.class_name', query);
  const cClsFilter = classDescriptorSqlFilter('callee.class_name', query);
  const rDescFilter = classDescriptorSqlFilter('r.target_descriptor', query);
  const rawStrings = database.prepare("SELECT string_idx AS idx, value FROM dex_strings WHERE sha = ? AND value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?").all(sha, like, probeLimit) as any[];
  const stringsWasTruncated = rawStrings.length > cap;
  const strings = stringsWasTruncated ? rawStrings.slice(0, cap) : rawStrings;
  const classes = database.prepare(
    `SELECT class_idx AS idx, name, super_name AS superName, access FROM dex_classes WHERE sha = ? AND ${clsFilter.sql} ${clsFilter.exactDesc ? 'ORDER BY CASE WHEN name = ? COLLATE NOCASE THEN 0 ELSE 1 END, class_idx' : ''} LIMIT ?`,
  ).all(sha, ...clsFilter.params, ...(clsFilter.exactDesc ? [clsFilter.exactDesc] : []), cap);
  const rawMethods = database.prepare(`SELECT method_idx AS idx, class_name AS cls, name, proto, return_type AS returnType, params_json AS paramsJson
    FROM dex_methods WHERE sha = ? AND (${mClsFilter.sql} OR name LIKE ? ESCAPE '\\' COLLATE NOCASE OR proto LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`).all(sha, ...mClsFilter.params, like, like, probeLimit) as any[];
  const methodsWasTruncated = rawMethods.length > cap;
  const methods = (methodsWasTruncated ? rawMethods.slice(0, cap) : rawMethods)
    .map((m: any) => ({ ...m, params: JSON.parse(m.paramsJson), paramsJson: undefined }));
  const fields = database.prepare(`SELECT f.field_idx AS idx, f.class_name AS cls, f.name, f.type,
      u.access, m.method_idx AS callerIdx, m.class_name AS callerClass, m.name AS callerName, m.proto AS callerProto
    FROM dex_fields f LEFT JOIN dex_field_uses u ON u.sha=f.sha AND u.field_idx=f.field_idx
    LEFT JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx
    WHERE f.sha=? AND (${fClsFilter.sql} OR f.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR f.type LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`).all(sha, ...fClsFilter.params, like, like, cap);

  // Reuse already-matched methods to probe dex_calls via dex_callers_by_callee(sha, callee_idx)
  // in sub-millisecond time instead of letting SQLite scan the entire dex_calls table; when
  // methods hit the cap, force join order with CROSS JOIN so callee drives dex_calls.
  let callers: any[] = [];
  if (rawMethods.length > 0) {
    if (!methodsWasTruncated) {
      const stmt = database.prepare(
        `SELECT c.callee_idx AS calleeIdx, caller.method_idx AS callerIdx,
            caller.class_name AS callerClass, caller.name AS callerName, caller.proto AS callerProto
         FROM dex_calls c INDEXED BY dex_callers_by_callee
         CROSS JOIN dex_methods caller ON caller.sha=c.sha AND caller.method_idx=c.caller_idx
         WHERE c.sha=? AND c.callee_idx=? LIMIT ?`,
      );
      for (const m of rawMethods) {
        const remaining = cap - callers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(sha, m.idx, remaining) as any[];
        for (const r of rows) {
          callers.push({
            calleeIdx: m.idx,
            calleeClass: m.cls,
            calleeName: m.name,
            calleeProto: m.proto,
            callerIdx: r.callerIdx,
            callerClass: r.callerClass,
            callerName: r.callerName,
            callerProto: r.callerProto,
          });
        }
      }
    } else {
      callers = database.prepare(`SELECT callee.method_idx AS calleeIdx, callee.class_name AS calleeClass,
          callee.name AS calleeName, callee.proto AS calleeProto, caller.method_idx AS callerIdx,
          caller.class_name AS callerClass, caller.name AS callerName, caller.proto AS callerProto
        FROM dex_methods callee
        CROSS JOIN dex_calls c INDEXED BY dex_callers_by_callee ON c.sha=callee.sha AND c.callee_idx=callee.method_idx
        CROSS JOIN dex_methods caller ON caller.sha=c.sha AND caller.method_idx=c.caller_idx
        WHERE callee.sha=? AND (${cClsFilter.sql} OR callee.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR callee.proto LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`).all(sha, ...cClsFilter.params, like, like, cap) as any[];
    }
  }

  let stringCallers: any[] = [];
  if (rawStrings.length > 0) {
    if (!stringsWasTruncated) {
      const stmt = database.prepare(
        `SELECT m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
         FROM dex_string_uses u
         CROSS JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx
         WHERE u.sha=? AND u.string_idx=? LIMIT ?`,
      );
      for (const s of rawStrings) {
        const remaining = cap - stringCallers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(sha, s.idx, remaining) as any[];
        for (const r of rows) {
          stringCallers.push({
            stringIdx: s.idx,
            value: s.value,
            callerIdx: r.callerIdx,
            cls: r.cls,
            name: r.name,
            proto: r.proto,
          });
        }
      }
    } else {
      stringCallers = database.prepare(`SELECT s.string_idx AS stringIdx, s.value, m.method_idx AS callerIdx,
          m.class_name AS cls, m.name, m.proto
        FROM dex_strings s
        CROSS JOIN dex_string_uses u ON u.sha=s.sha AND u.string_idx=s.string_idx
        CROSS JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx
        WHERE s.sha=? AND s.value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`).all(sha, like, cap) as any[];
    }
  }

  const reflections = database.prepare(`SELECT r.target_class AS targetClass, r.target_descriptor AS targetDescriptor,
      r.api, m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
    FROM dex_reflections r
    CROSS JOIN dex_methods m ON m.sha=r.sha AND m.method_idx=r.caller_idx
    WHERE r.sha=? AND (r.target_class LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${rDescFilter.sql}) LIMIT ?`).all(sha, like, ...rDescFilter.params, cap);
  return {
    sha, query, strings, classes, methods, fields, callers, stringCallers, reflections,
    counts: { strings: strings.length, classes: classes.length, methods: methods.length, fields: fields.length, callers: callers.length, stringCallers: stringCallers.length, reflections: reflections.length },
    elapsedMs: +(performance.now() - started).toFixed(2),
  };
}

export interface MultiDexSearchResult {
  query: string;
  strings: any[];
  classes: any[];
  methods: any[];
  fields: any[];
  callers: any[];
  stringCallers: any[];
  reflections: any[];
  counts: {
    strings: number; classes: number; methods: number; fields: number;
    callers: number; stringCallers: number; reflections: number;
  };
  truncated: boolean;
  truncatedCategories?: string[];
  matchedShas: string[];
  matchedDexCount: number;
  elapsedMs: number;
}

export function searchDexIndexMulti(
  shas: string[],
  query: string,
  options: { limit?: number; dexNames?: ReadonlyMap<string, string> } = {},
): MultiDexSearchResult {
  return withIndex((database) => searchDexIndexMultiInner(database, shas, query, options));
}

function searchDexIndexMultiInner(
  database: DatabaseSync,
  shas: string[],
  query: string,
  options: { limit?: number; dexNames?: ReadonlyMap<string, string> },
): MultiDexSearchResult {
  const started = performance.now();
  const uniqueShas = [...new Set(shas.filter(Boolean))];
  if (uniqueShas.length === 0) {
    return {
      query,
      strings: [], classes: [], methods: [], fields: [], callers: [], stringCallers: [], reflections: [],
      counts: { strings: 0, classes: 0, methods: 0, fields: 0, callers: 0, stringCallers: 0, reflections: 0 },
      truncated: false,
      matchedShas: [],
      matchedDexCount: 0,
      elapsedMs: +(performance.now() - started).toFixed(2),
    };
  }
  const cap = Math.max(1, Math.min(1000, Number(options.limit) || 200));
  const probeLimit = cap + 1;
  const placeholders = uniqueShas.map(() => '?').join(',');
  const like = containsLike(query);
  const clsFilter = classDescriptorSqlFilter('name', query);
  const mClsFilter = classDescriptorSqlFilter('class_name', query);
  const fClsFilter = classDescriptorSqlFilter('f.class_name', query);
  const cClsFilter = classDescriptorSqlFilter('callee.class_name', query);
  const rDescFilter = classDescriptorSqlFilter('r.target_descriptor', query);

  const dexNameOf = (sha: string) => options.dexNames?.get(sha) ?? `${sha.slice(0, 16)}.dex`;
  const matchedShaSet = new Set<string>();
  const truncatedCategories: string[] = [];

  const finalize = <T extends { sha: string }>(category: string, rows: T[], transform?: (row: T) => any) => {
    const wasTruncated = rows.length > cap;
    if (wasTruncated) truncatedCategories.push(category);
    const sliced = wasTruncated ? rows.slice(0, cap) : rows;
    return sliced.map((r) => {
      matchedShaSet.add(r.sha);
      const base = transform ? transform(r) : r;
      return { ...base, sha: r.sha, dexName: dexNameOf(r.sha) };
    });
  };

  const rawStrings = database.prepare(
    `SELECT sha, string_idx AS idx, value FROM dex_strings WHERE sha IN (${placeholders}) AND value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`,
  ).all(...uniqueShas, like, probeLimit) as any[];
  const stringsWasTruncated = rawStrings.length > cap;
  const strings = finalize('strings', rawStrings);

  const classes = finalize('classes', database.prepare(
    `SELECT sha, class_idx AS idx, name, super_name AS superName, access FROM dex_classes WHERE sha IN (${placeholders}) AND ${clsFilter.sql} ${clsFilter.exactDesc ? 'ORDER BY CASE WHEN name = ? COLLATE NOCASE THEN 0 ELSE 1 END, sha, class_idx' : ''} LIMIT ?`,
  ).all(...uniqueShas, ...clsFilter.params, ...(clsFilter.exactDesc ? [clsFilter.exactDesc] : []), probeLimit) as any[]);

  const rawMethods = database.prepare(
    `SELECT sha, method_idx AS idx, class_name AS cls, name, proto, return_type AS returnType, params_json AS paramsJson
     FROM dex_methods WHERE sha IN (${placeholders}) AND (${mClsFilter.sql} OR name LIKE ? ESCAPE '\\' COLLATE NOCASE OR proto LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`,
  ).all(...uniqueShas, ...mClsFilter.params, like, like, probeLimit) as any[];
  const methodsWasTruncated = rawMethods.length > cap;
  const methods = finalize('methods', rawMethods, (m) => ({
    ...m, params: JSON.parse(m.paramsJson), paramsJson: undefined,
  }));

  const fields = finalize('fields', database.prepare(
    `SELECT f.sha AS sha, f.field_idx AS idx, f.class_name AS cls, f.name, f.type,
        u.access, m.method_idx AS callerIdx, m.class_name AS callerClass, m.name AS callerName, m.proto AS callerProto
     FROM dex_fields f LEFT JOIN dex_field_uses u ON u.sha=f.sha AND u.field_idx=f.field_idx
     LEFT JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx
     WHERE f.sha IN (${placeholders}) AND (${fClsFilter.sql} OR f.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR f.type LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`,
  ).all(...uniqueShas, ...fClsFilter.params, like, like, probeLimit) as any[]);

  // Fast path: when rawMethods is complete (!methodsWasTruncated), probe dex_calls per matched
  // (sha, idx) via dex_callers_by_callee(sha, callee_idx) instead of letting SQLite scan all
  // millions of dex_calls rows. Fallback uses CROSS JOIN to force callee -> c -> caller order.
  let rawCallers: any[] = [];
  if (rawMethods.length > 0) {
    if (!methodsWasTruncated) {
      const stmt = database.prepare(
        `SELECT caller.method_idx AS callerIdx, caller.class_name AS callerClass,
            caller.name AS callerName, caller.proto AS callerProto
         FROM dex_calls c INDEXED BY dex_callers_by_callee
         CROSS JOIN dex_methods caller ON caller.sha=c.sha AND caller.method_idx=c.caller_idx
         WHERE c.sha=? AND c.callee_idx=? LIMIT ?`,
      );
      for (const m of rawMethods) {
        const remaining = probeLimit - rawCallers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(m.sha, m.idx, remaining) as any[];
        for (const r of rows) {
          rawCallers.push({
            sha: m.sha,
            calleeIdx: m.idx,
            calleeClass: m.cls,
            calleeName: m.name,
            calleeProto: m.proto,
            callerIdx: r.callerIdx,
            callerClass: r.callerClass,
            callerName: r.callerName,
            callerProto: r.callerProto,
          });
        }
      }
    } else {
      rawCallers = database.prepare(
        `SELECT callee.sha AS sha, callee.method_idx AS calleeIdx, callee.class_name AS calleeClass,
            callee.name AS calleeName, callee.proto AS calleeProto, caller.method_idx AS callerIdx,
            caller.class_name AS callerClass, caller.name AS callerName, caller.proto AS callerProto
         FROM dex_methods callee
         CROSS JOIN dex_calls c INDEXED BY dex_callers_by_callee ON c.sha=callee.sha AND c.callee_idx=callee.method_idx
         CROSS JOIN dex_methods caller ON caller.sha=c.sha AND caller.method_idx=c.caller_idx
         WHERE callee.sha IN (${placeholders}) AND (${cClsFilter.sql} OR callee.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR callee.proto LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`,
      ).all(...uniqueShas, ...cClsFilter.params, like, like, probeLimit) as any[];
    }
  }
  const callers = finalize('callers', rawCallers);

  let rawStringCallers: any[] = [];
  if (rawStrings.length > 0) {
    if (!stringsWasTruncated) {
      const stmt = database.prepare(
        `SELECT m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
         FROM dex_string_uses u
         CROSS JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx
         WHERE u.sha=? AND u.string_idx=? LIMIT ?`,
      );
      for (const s of rawStrings) {
        const remaining = probeLimit - rawStringCallers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(s.sha, s.idx, remaining) as any[];
        for (const r of rows) {
          rawStringCallers.push({
            sha: s.sha,
            stringIdx: s.idx,
            value: s.value,
            callerIdx: r.callerIdx,
            cls: r.cls,
            name: r.name,
            proto: r.proto,
          });
        }
      }
    } else {
      rawStringCallers = database.prepare(
        `SELECT s.sha AS sha, s.string_idx AS stringIdx, s.value, m.method_idx AS callerIdx,
            m.class_name AS cls, m.name, m.proto
         FROM dex_strings s
         CROSS JOIN dex_string_uses u ON u.sha=s.sha AND u.string_idx=s.string_idx
         CROSS JOIN dex_methods m ON m.sha=u.sha AND m.method_idx=u.caller_idx
         WHERE s.sha IN (${placeholders}) AND s.value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`,
      ).all(...uniqueShas, like, probeLimit) as any[];
    }
  }
  const stringCallers = finalize('stringCallers', rawStringCallers);

  const reflections = finalize('reflections', database.prepare(
    `SELECT r.sha AS sha, r.target_class AS targetClass, r.target_descriptor AS targetDescriptor,
        r.api, m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
     FROM dex_reflections r
     CROSS JOIN dex_methods m ON m.sha=r.sha AND m.method_idx=r.caller_idx
     WHERE r.sha IN (${placeholders}) AND (r.target_class LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${rDescFilter.sql}) LIMIT ?`,
  ).all(...uniqueShas, like, ...rDescFilter.params, probeLimit) as any[]);

  const matchedShas = [...matchedShaSet];
  return {
    query,
    strings, classes, methods, fields, callers, stringCallers, reflections,
    counts: {
      strings: strings.length, classes: classes.length, methods: methods.length, fields: fields.length,
      callers: callers.length, stringCallers: stringCallers.length, reflections: reflections.length,
    },
    truncated: truncatedCategories.length > 0,
    ...(truncatedCategories.length > 0 ? { truncatedCategories } : {}),
    matchedShas,
    matchedDexCount: matchedShas.length,
    elapsedMs: +(performance.now() - started).toFixed(2),
  };
}

export interface DexClassDefMatch {
  sha: string;
  className: string;
  methodCount: number;
  matchingMethodCount?: number;
  matchTier: 1 | 2 | 3;
}

/**
 * Sub-millisecond SQLite lookup of which indexed DEX(es) actually DEFINE `classPat` in `dex_classes`
 * (as opposed to merely referencing it in `dex_methods`). Ranked exact (3) > boundary (2) > substring (1).
 */
export function findClassDefsInIndex(
  classPat: string,
  options: { shas?: string[]; excludeSha?: string; method?: string; limit?: number } = {},
): DexClassDefMatch[] {
  return withIndex((database) => findClassDefsInIndexInner(database, classPat, options));
}

function findClassDefsInIndexInner(
  database: DatabaseSync,
  classPat: string,
  options: { shas?: string[]; excludeSha?: string; method?: string; limit?: number },
): DexClassDefMatch[] {
  const q = parseDexClassQuery(classPat);
  if (!q.raw) return [];
  const cap = Math.max(1, Math.min(200, Number(options.limit) || 32));
  const scopeClauses: string[] = [];
  const scopeParams: string[] = [];
  if (options.shas !== undefined) {
    const uniq = [...new Set(options.shas.filter(Boolean))];
    if (uniq.length === 0) return [];
    scopeClauses.push(`c.sha IN (${uniq.map(() => '?').join(',')})`);
    scopeParams.push(...uniq);
  }
  if (options.excludeSha) {
    scopeClauses.push('c.sha != ?');
    scopeParams.push(options.excludeSha);
  }
  const scopeWhere = scopeClauses.length ? `${scopeClauses.join(' AND ')} AND ` : '';
  const wantMethod = typeof options.method === 'string' && options.method.trim() ? options.method.trim() : '';
  const methodCols = wantMethod
    ? `, (SELECT COUNT(*) FROM dex_methods m WHERE m.sha = c.sha AND m.class_name = c.name AND m.name = ?) AS exactMethodCount,
         (SELECT COUNT(*) FROM dex_methods m WHERE m.sha = c.sha AND m.class_name = c.name AND m.name LIKE ? ESCAPE '\\' COLLATE NOCASE) AS likeMethodCount`
    : '';
  const methodParams = wantMethod ? [wantMethod, containsLike(wantMethod)] : [];

  const runTier = (whereSql: string, whereParams: string[], tier: 1 | 2 | 3): DexClassDefMatch[] => {
    const rows = database.prepare(
      `SELECT c.sha AS sha, c.name AS className,
          (SELECT COUNT(*) FROM dex_methods m WHERE m.sha = c.sha AND m.class_name = c.name) AS methodCount${methodCols}
       FROM dex_classes c
       WHERE ${scopeWhere}(${whereSql})
       LIMIT ?`,
    ).all(...methodParams, ...scopeParams, ...whereParams, cap) as Array<{
      sha: string; className: string; methodCount: number; exactMethodCount?: number; likeMethodCount?: number;
    }>;
    if (rows.length === 0) return [];
    rows.sort((a, b) => {
      if (wantMethod) {
        const ae = Number(a.exactMethodCount ?? 0), be = Number(b.exactMethodCount ?? 0);
        if (be !== ae) return be - ae;
        const al = Number(a.likeMethodCount ?? 0), bl = Number(b.likeMethodCount ?? 0);
        if (bl !== al) return bl - al;
      }
      if (Number(b.methodCount) !== Number(a.methodCount)) return Number(b.methodCount) - Number(a.methodCount);
      return a.sha.localeCompare(b.sha);
    });
    return rows.map((r) => ({
      sha: r.sha,
      className: r.className,
      methodCount: Number(r.methodCount) || 0,
      ...(wantMethod ? { matchingMethodCount: Number(r.exactMethodCount ?? 0) || Number(r.likeMethodCount ?? 0) } : {}),
      matchTier: tier,
    }));
  };

  // Tier 3: exact JNI descriptor match (e.g. "hs.a" / "Lhs/a;" -> "Lhs/a;")
  if (q.exactLow) {
    const exactSql = q.altExactLow
      ? 'c.name = ? COLLATE NOCASE OR c.name = ? COLLATE NOCASE'
      : 'c.name = ? COLLATE NOCASE';
    const exactParams = q.altExactLow ? [q.exactLow, q.altExactLow] : [q.exactLow];
    const exact = runTier(exactSql, exactParams, 3);
    if (exact.length > 0 || q.explicitDescriptor) return exact;
  }

  // Tier 2: package/class boundary match (suffix "/Bar;", inner class "Lhs/a$%", "/hs/a$%")
  if (q.normPath && !q.normPath.endsWith('/')) {
    const esc = escapeLike(q.normPath);
    const boundary = runTier(
      "c.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR c.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR c.name LIKE ? ESCAPE '\\' COLLATE NOCASE",
      [`%/${esc};`, `l${esc}$%`, `%/${esc}$%`],
      2,
    );
    if (boundary.length > 0 || q.qualified) return boundary;
  }

  // Tier 1: general substring fallback for unqualified tokens ("Probe", "JavaCrypto") or package prefixes
  return runTier("c.name LIKE ? ESCAPE '\\' COLLATE NOCASE", [containsLike(q.rawSlashLow)], 1);
}

export function listDexReflections(sha: string, limit = 500) {
  return withIndex(() => listDexReflectionsInner(sha, limit));
}

function listDexReflectionsInner(sha: string, limit = 500) {
  const document = getDocument.get(sha) as DocumentRow | undefined;
  if (!document) throw Object.assign(new Error('dex index not found'), { status: 404 });
  return db.prepare(`SELECT r.target_class AS targetClass, r.target_descriptor AS targetDescriptor,
      r.api, m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
    FROM dex_reflections r JOIN dex_methods m ON m.sha=r.sha AND m.method_idx=r.caller_idx
    WHERE r.sha=? ORDER BY r.target_class, m.class_name, m.name LIMIT ?`).all(sha, Math.max(1, Math.min(5000, Number(limit) || 500)));
}
