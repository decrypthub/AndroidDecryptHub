// Persistent DEX inverted index (WS-F). SQLite stays in the Host ADH Daemon layer; the
// injected agent only supplies bytes. Rows are keyed by compact integer doc_id (mapped to
// dex SHA-256 + parser version in dex_documents) and WITHOUT ROWID child tables so commercial
// 50-100 DEX apps stay compact and fast without 64-byte SHA duplication across B-trees.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DATA_DIR, log } from './host_environment.ts';
import { analyzeDexCode, parseDex, parseDexClassQuery, type ParsedDex } from './dex.ts';

export const DEX_INDEX_SCHEMA_VERSION = 3;
const PARSER_VERSION = 3;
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

// A damaged or superseded-schema index is DROPPED, not kept: everything in this file is a cache
// of work the DEX parser can redo, while the .dex bytes on disk are untouched — so the only cost
// of starting over is the rebuild.
const CORRUPT_DB_RE = /malformed|not a database|file is encrypted|SQLITE_CORRUPT|SQLITE_NOTADB/i;
function isCorruptDbError(error: unknown): boolean {
  return CORRUPT_DB_RE.test(String((error as Error)?.message ?? error));
}

function discardIndexFile(reason: string): void {
  log(`[dex-index] ${DEX_INDEX_FILE} 重建 (${reason})`);
  for (const suffix of ['', '-wal', '-shm']) {
    try { unlinkSync(DEX_INDEX_FILE + suffix); } catch { /* absent is the normal case */ }
  }
}

function readSchemaUserVersion(target: DatabaseSync): { userVersion: number; hasLegacyTables: boolean } {
  const uvRow = target.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined;
  const userVersion = Number(uvRow?.user_version ?? 0) || 0;
  const tbl = target.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='dex_documents'").get() as { present?: number } | undefined;
  return { userVersion, hasLegacyTables: Boolean(tbl?.present) };
}

function openIndexDb(): DatabaseSync {
  mkdirSync(DATA_DIR, { recursive: true });
  let opened = new DatabaseSync(DEX_INDEX_FILE);
  try {
    const { userVersion, hasLegacyTables } = readSchemaUserVersion(opened);
    if (hasLegacyTables && userVersion < DEX_INDEX_SCHEMA_VERSION) {
      // Drop legacy bloated v2 DB (64-byte sha TEXT duplicated across all child tables & dead indexes)
      // to immediately reclaim gigabytes of disk + WAL space.
      try { opened.close(); } catch { /* ignore */ }
      discardIndexFile(`schema upgrade v${userVersion || 2} -> v${DEX_INDEX_SCHEMA_VERSION} (compact doc_id + WITHOUT ROWID)`);
      opened = new DatabaseSync(DEX_INDEX_FILE);
    }
    createSchema(opened);
    return opened;
  } catch (error) {
    if (!isCorruptDbError(error)) throw error;
    try { opened.close(); } catch { /* already unusable */ }
    discardIndexFile(String((error as Error)?.message ?? error));
    const fresh = new DatabaseSync(DEX_INDEX_FILE);
    createSchema(fresh);
    return fresh;
  }
}

function createSchema(target: DatabaseSync) {
  // Compact schema v3:
  // - Integer `doc_id` replaces 64-byte ASCII `sha TEXT` in all 8 child tables & secondary indexes.
  // - `WITHOUT ROWID` eliminates duplicate rowid B-trees on all composite-PK child tables.
  // - Drops 4 dead/redundant secondary indexes (dex_strings_value, dex_fields_name, dex_field_callers,
  //   dex_string_callers) that could not be used by leading-wildcard LIKE or duplicated PK prefixes.
  // - Drops redundant dex_methods.return_type & params_json (derived cleanly from `proto` on read).
  // - Disables per-row FK verification during 400k-row bulk inserts (child deletes are done explicitly
  //   by doc_id inside one transaction) and sets a 64 MiB page cache + bounded WAL autocheckpoint.
  target.exec(`
  PRAGMA journal_mode = ${JOURNAL_MODE};
  PRAGMA synchronous = NORMAL;
  PRAGMA temp_store = MEMORY;
  PRAGMA cache_size = -65536;
  PRAGMA wal_autocheckpoint = 1000;
  PRAGMA foreign_keys = OFF;
  CREATE TABLE IF NOT EXISTS dex_documents (
    doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, parser_version INTEGER NOT NULL,
    magic TEXT NOT NULL, string_count INTEGER NOT NULL, type_count INTEGER NOT NULL,
    proto_count INTEGER NOT NULL, field_count INTEGER NOT NULL, method_count INTEGER NOT NULL,
    class_count INTEGER NOT NULL, methods_with_code INTEGER NOT NULL, skipped_methods INTEGER NOT NULL,
    call_count INTEGER NOT NULL, string_use_count INTEGER NOT NULL, reflection_count INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS dex_strings (
    doc_id INTEGER NOT NULL, string_idx INTEGER NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (doc_id, string_idx)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS dex_classes (
    doc_id INTEGER NOT NULL, class_idx INTEGER NOT NULL, name TEXT NOT NULL, super_name TEXT NOT NULL, access INTEGER NOT NULL,
    PRIMARY KEY (doc_id, class_idx)
  ) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS dex_classes_name ON dex_classes(doc_id, name COLLATE NOCASE);
  CREATE TABLE IF NOT EXISTS dex_methods (
    doc_id INTEGER NOT NULL, method_idx INTEGER NOT NULL, class_name TEXT NOT NULL, name TEXT NOT NULL, proto TEXT NOT NULL,
    PRIMARY KEY (doc_id, method_idx)
  ) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS dex_methods_class ON dex_methods(doc_id, class_name);
  CREATE TABLE IF NOT EXISTS dex_fields (
    doc_id INTEGER NOT NULL, field_idx INTEGER NOT NULL, class_name TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
    PRIMARY KEY (doc_id, field_idx)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS dex_field_uses (
    doc_id INTEGER NOT NULL, field_idx INTEGER NOT NULL, caller_idx INTEGER NOT NULL, access INTEGER NOT NULL,
    PRIMARY KEY (doc_id, field_idx, caller_idx, access)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS dex_string_uses (
    doc_id INTEGER NOT NULL, string_idx INTEGER NOT NULL, caller_idx INTEGER NOT NULL,
    PRIMARY KEY (doc_id, string_idx, caller_idx)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS dex_calls (
    doc_id INTEGER NOT NULL, caller_idx INTEGER NOT NULL, callee_idx INTEGER NOT NULL,
    PRIMARY KEY (doc_id, caller_idx, callee_idx)
  ) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS dex_callers_by_callee ON dex_calls(doc_id, callee_idx);
  CREATE TABLE IF NOT EXISTS dex_reflections (
    doc_id INTEGER NOT NULL, caller_idx INTEGER NOT NULL, api TEXT NOT NULL,
    target_class TEXT NOT NULL, target_descriptor TEXT NOT NULL,
    PRIMARY KEY (doc_id, caller_idx, api, target_class)
  ) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS dex_reflection_target ON dex_reflections(doc_id, target_class COLLATE NOCASE);
  PRAGMA user_version = ${DEX_INDEX_SCHEMA_VERSION};
`);
}

let db: DatabaseSync | undefined;
let getDocument: ReturnType<DatabaseSync['prepare']>;

/** Close cached SQLite handle (used in tests or clean reload). */
export function closeDexIndexForTest(): void {
  if (db) {
    try { db.close(); } catch { /* ignore */ }
    db = undefined;
  }
}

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
  doc_id: number;
  sha: string; size: number; parser_version: number; magic: string;
  string_count: number; type_count: number; proto_count: number; field_count: number;
  method_count: number; class_count: number; methods_with_code: number; skipped_methods: number;
  call_count: number; string_use_count: number; reflection_count: number; created_at: number;
};

/** Parse a Dalvik/JVM method prototype descriptor like "(ILjava/lang/String;[B)V" into returnType + params[]. */
export function parseDexProto(proto: string): { returnType: string; params: string[] } {
  if (!proto || proto[0] !== '(') return { returnType: '', params: [] };
  const close = proto.indexOf(')');
  if (close < 1) return { returnType: '', params: [] };
  const params: string[] = [];
  let i = 1;
  while (i < close) {
    const start = i;
    while (i < close && proto[i] === '[') i++;
    if (i >= close) break;
    if (proto[i] === 'L') {
      const semi = proto.indexOf(';', i + 1);
      if (semi < 0 || semi >= close) break;
      i = semi + 1;
    } else {
      i++;
    }
    params.push(proto.slice(start, i));
  }
  return { returnType: proto.slice(close + 1), params };
}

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

function deleteChildrenByDocId(database: DatabaseSync, docId: number): void {
  database.prepare('DELETE FROM dex_reflections WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_calls WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_string_uses WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_field_uses WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_fields WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_methods WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_classes WHERE doc_id = ?').run(docId);
  database.prepare('DELETE FROM dex_strings WHERE doc_id = ?').run(docId);
}

export function ensureDexIndex(buf: Buffer, precomputed?: { sha?: string; parsed?: ParsedDex }) {
  return withIndex((database) => ensureDexIndexInner(database, buf, precomputed));
}

function ensureDexIndexInner(database: DatabaseSync, buf: Buffer, precomputed?: { sha?: string; parsed?: ParsedDex }) {
  const started = performance.now();
  const sha = precomputed?.sha || createHash('sha256').update(buf).digest('hex');
  const existing = getDocument.get(sha) as DocumentRow | undefined;
  if (existing && existing.size === buf.length && existing.parser_version === PARSER_VERSION)
    return publicDocument(existing, true, +(performance.now() - started).toFixed(2));

  const parsed = precomputed?.parsed ?? parseDex(buf);
  const analysis = analyzeDexCode(buf, parsed);
  const row: Omit<DocumentRow, 'doc_id'> = {
    sha, size: buf.length, parser_version: PARSER_VERSION, magic: parsed.magic,
    string_count: parsed.counts.strings, type_count: parsed.counts.types,
    proto_count: parsed.counts.protos, field_count: parsed.counts.fields,
    method_count: parsed.counts.methods, class_count: parsed.counts.classes,
    methods_with_code: analysis.methodsWithCode, skipped_methods: analysis.skipped,
    call_count: analysis.calls.length, string_use_count: analysis.stringUses.length,
    reflection_count: analysis.reflections.length, created_at: Date.now(),
  };
  const insertDoc = database.prepare(
    `INSERT INTO dex_documents (
      sha, size, parser_version, magic, string_count, type_count, proto_count, field_count,
      method_count, class_count, methods_with_code, skipped_methods, call_count, string_use_count,
      reflection_count, created_at
    ) VALUES (${Array(16).fill('?').join(',')})`,
  );
  const insertString = database.prepare('INSERT INTO dex_strings VALUES (?, ?, ?)');
  const insertClass = database.prepare('INSERT INTO dex_classes VALUES (?, ?, ?, ?, ?)');
  const insertMethod = database.prepare('INSERT INTO dex_methods VALUES (?, ?, ?, ?, ?)');
  const insertField = database.prepare('INSERT INTO dex_fields VALUES (?, ?, ?, ?, ?)');
  const insertFieldUse = database.prepare('INSERT OR IGNORE INTO dex_field_uses VALUES (?, ?, ?, ?)');
  const insertStringUse = database.prepare('INSERT OR IGNORE INTO dex_string_uses VALUES (?, ?, ?)');
  const insertCall = database.prepare('INSERT OR IGNORE INTO dex_calls VALUES (?, ?, ?)');
  const insertReflection = database.prepare('INSERT OR IGNORE INTO dex_reflections VALUES (?, ?, ?, ?, ?)');

  let docId = 0;
  database.exec('BEGIN IMMEDIATE');
  try {
    if (existing) {
      deleteChildrenByDocId(database, existing.doc_id);
      database.prepare('DELETE FROM dex_documents WHERE doc_id = ?').run(existing.doc_id);
    }
    const info = insertDoc.run(
      row.sha, row.size, row.parser_version, row.magic, row.string_count, row.type_count,
      row.proto_count, row.field_count, row.method_count, row.class_count, row.methods_with_code,
      row.skipped_methods, row.call_count, row.string_use_count, row.reflection_count, row.created_at,
    );
    docId = Number(info.lastInsertRowid);
    for (let idx = 0; idx < parsed.strings.length; idx++) insertString.run(docId, idx, parsed.strings[idx]);
    for (let idx = 0; idx < parsed.classes.length; idx++) {
      const c = parsed.classes[idx];
      insertClass.run(docId, idx, c.name, c.superName, c.access);
    }
    for (let idx = 0; idx < parsed.methods.length; idx++) {
      const m = parsed.methods[idx];
      insertMethod.run(docId, idx, m.cls, m.name, m.proto);
    }
    for (let idx = 0; idx < parsed.fields.length; idx++) {
      const f = parsed.fields[idx];
      insertField.run(docId, idx, f.cls, f.name, f.type);
    }
    for (let i = 0; i < analysis.fieldAccesses.length; i++) {
      const x = analysis.fieldAccesses[i];
      insertFieldUse.run(docId, x.fieldIdx, x.callerIdx, x.access === 'write' ? 1 : 0);
    }
    for (let i = 0; i < analysis.stringUses.length; i++) {
      const x = analysis.stringUses[i];
      insertStringUse.run(docId, x.stringIdx, x.callerIdx);
    }
    for (let i = 0; i < analysis.calls.length; i++) {
      const x = analysis.calls[i];
      insertCall.run(docId, x.callerIdx, x.calleeIdx);
    }
    for (let i = 0; i < analysis.reflections.length; i++) {
      const x = analysis.reflections[i];
      insertReflection.run(docId, x.callerIdx, x.api, x.targetClass, x.targetDescriptor);
    }
    database.exec('COMMIT');
  } catch (error) {
    database.exec('ROLLBACK');
    throw error;
  }
  const rebuildReason = !existing ? 'new' : existing.size !== buf.length ? 'size-mismatch' : 'parser-version-mismatch';
  return publicDocument({ ...row, doc_id: docId }, false, +(performance.now() - started).toFixed(2), rebuildReason);
}

// ---- Bounded, event-loop-friendly background DEX indexer ---------------------------------
// When dump_all_dex(indexMode="auto") reaches its synchronous indexing time budget on a huge
// 70+ DEX app, remaining dumped DEX files are queued here and indexed one per timer tick so
// the Host MCP server and ADB heartbeat never stall.
const BG_INDEX_MAX_QUEUE = 1024;
const bgQueue = new Map<string, string>(); // sha -> path
let bgTimer: ReturnType<typeof setTimeout> | null = null;
let bgActive = false;
const bgDrainWaiters: Array<() => void> = [];

function notifyBgWaiters(): void {
  if (bgQueue.size === 0 && !bgActive && bgTimer === null) {
    while (bgDrainWaiters.length) bgDrainWaiters.shift()!();
  }
}

function scheduleBgPump(delayMs = 20): void {
  if (bgTimer !== null || bgQueue.size === 0) return;
  bgTimer = setTimeout(() => {
    bgTimer = null;
    const first = bgQueue.entries().next();
    if (first.done) {
      notifyBgWaiters();
      return;
    }
    const [sha, filePath] = first.value;
    bgQueue.delete(sha);
    bgActive = true;
    try {
      if (!isDexIndexed(sha) && existsSync(filePath)) {
        const buf = readFileSync(filePath);
        if (buf.length >= 112 && buf[0] === 0x64 && buf[1] === 0x65 && buf[2] === 0x78 && buf[3] === 0x0a) {
          ensureDexIndex(buf, { sha });
        }
      }
    } catch (err) {
      log(`[dex-index] background index failed for ${sha.slice(0, 16)}: ${(err as Error)?.message ?? err}`);
    } finally {
      bgActive = false;
    }
    if (bgQueue.size > 0) scheduleBgPump(20);
    else notifyBgWaiters();
  }, delayMs);
  bgTimer.unref();
}

export function enqueueBackgroundDexIndex(items: Array<{ sha: string; path: string }>): number {
  let added = 0;
  for (const item of items) {
    if (!item?.sha || !item?.path) continue;
    if (bgQueue.size >= BG_INDEX_MAX_QUEUE) break;
    if (bgQueue.has(item.sha)) continue;
    if (isDexIndexed(item.sha)) continue;
    bgQueue.set(item.sha, item.path);
    added++;
  }
  if (bgQueue.size > 0) scheduleBgPump(10);
  return added;
}

export function backgroundDexIndexStatus(): { pending: number; active: boolean } {
  return { pending: bgQueue.size, active: bgActive || bgTimer !== null };
}

export function drainBackgroundDexIndex(): Promise<void> {
  if (bgQueue.size === 0 && !bgActive && bgTimer === null) return Promise.resolve();
  return new Promise((resolve) => {
    bgDrainWaiters.push(resolve);
    if (bgTimer === null && !bgActive && bgQueue.size > 0) scheduleBgPump(1);
  });
}

// Drop a document and everything derived from it. Used by artifact retention: once the dex file
// is deleted, an index row for it would answer `dex_index_search` with hits whose bytes no longer
// exist — a stale answer is worse than no answer.
export function deleteDexDocument(sha: string): boolean {
  bgQueue.delete(sha);
  return withIndex((database) => deleteDexDocumentInner(database, sha));
}

function deleteDexDocumentInner(database: DatabaseSync, sha: string): boolean {
  const existing = getDocument.get(sha) as DocumentRow | undefined;
  if (!existing) return false;
  database.exec('BEGIN IMMEDIATE');
  try {
    deleteChildrenByDocId(database, existing.doc_id);
    const info = database.prepare('DELETE FROM dex_documents WHERE doc_id = ?').run(existing.doc_id);
    database.exec('COMMIT');
    return Number(info.changes) > 0;
  } catch (error) {
    database.exec('ROLLBACK');
    throw error;
  }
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

function resolveDocIds(database: DatabaseSync, shas: string[]): { docIds: number[]; docIdToSha: Map<number, string> } {
  const uniqueShas = [...new Set(shas.filter(Boolean))];
  if (uniqueShas.length === 0) return { docIds: [], docIdToSha: new Map() };
  const placeholders = uniqueShas.map(() => '?').join(',');
  const rows = database.prepare(
    `SELECT doc_id AS docId, sha FROM dex_documents WHERE sha IN (${placeholders})`,
  ).all(...uniqueShas) as Array<{ docId: number; sha: string }>;
  const docIdToSha = new Map<number, string>();
  const docIds: number[] = [];
  for (const r of rows) {
    const id = Number(r.docId);
    docIds.push(id);
    docIdToSha.set(id, r.sha);
  }
  return { docIds, docIdToSha };
}

export function searchDexIndex(sha: string, query: string, limit = 200) {
  return withIndex((database) => searchDexIndexInner(database, sha, query, limit));
}

function searchDexIndexInner(database: DatabaseSync, sha: string, query: string, limit = 200) {
  const started = performance.now();
  const document = getDocument.get(sha) as DocumentRow | undefined;
  if (!document) throw Object.assign(new Error('dex index not found'), { status: 404 });
  const docId = Number(document.doc_id);
  const cap = Math.max(1, Math.min(1000, Number(limit) || 200));
  const probeLimit = cap + 1;
  const like = containsLike(query);
  const clsFilter = classDescriptorSqlFilter('name', query);
  const mClsFilter = classDescriptorSqlFilter('m.class_name', query);
  const fClsFilter = classDescriptorSqlFilter('f.class_name', query);
  const cClsFilter = classDescriptorSqlFilter('callee.class_name', query);
  const rDescFilter = classDescriptorSqlFilter('r.target_descriptor', query);

  const rawStrings = database.prepare(
    "SELECT string_idx AS idx, value FROM dex_strings WHERE doc_id = ? AND value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?",
  ).all(docId, like, probeLimit) as any[];
  const stringsWasTruncated = rawStrings.length > cap;
  const strings = stringsWasTruncated ? rawStrings.slice(0, cap) : rawStrings;

  const classes = database.prepare(
    `SELECT class_idx AS idx, name, super_name AS superName, access FROM dex_classes WHERE doc_id = ? AND ${clsFilter.sql} ${clsFilter.exactDesc ? 'ORDER BY CASE WHEN name = ? COLLATE NOCASE THEN 0 ELSE 1 END, class_idx' : ''} LIMIT ?`,
  ).all(docId, ...clsFilter.params, ...(clsFilter.exactDesc ? [clsFilter.exactDesc] : []), cap);

  // Separate methods whose class is actually DEFINED in this DEX's `class_defs` (`dex_classes`)
  // from external `method_ref`-only entries in `method_ids`. Using `c.name = m.class_name COLLATE NOCASE`
  // hits the covering `dex_classes_name(doc_id, name COLLATE NOCASE)` index, while `AND c.name = m.class_name`
  // keeps exact case sensitivity for ProGuard obfuscated descriptors (e.g. Lnbn/g; vs Lnbn/G;).
  const definedExistsSql = 'EXISTS (SELECT 1 FROM dex_classes c WHERE c.doc_id = m.doc_id AND c.name = m.class_name COLLATE NOCASE AND c.name = m.class_name)';
  const methodWhereSql = `m.doc_id = ? AND (${mClsFilter.sql} OR m.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR m.proto LIKE ? ESCAPE '\\' COLLATE NOCASE)`;
  const rawDefinedMethods = database.prepare(
    `SELECT m.method_idx AS idx, m.class_name AS cls, m.name, m.proto
     FROM dex_methods m WHERE ${methodWhereSql} AND ${definedExistsSql} LIMIT ?`,
  ).all(docId, ...mClsFilter.params, like, like, probeLimit) as any[];
  const rawRefMethods = database.prepare(
    `SELECT m.method_idx AS idx, m.class_name AS cls, m.name, m.proto
     FROM dex_methods m WHERE ${methodWhereSql} AND NOT ${definedExistsSql} LIMIT ?`,
  ).all(docId, ...mClsFilter.params, like, like, probeLimit) as any[];
  const rawMethods = [...rawDefinedMethods, ...rawRefMethods];
  const methodsWasTruncated = rawDefinedMethods.length > cap || rawRefMethods.length > cap;
  const formatMethod = (m: any, defined: boolean) => {
    const { returnType, params } = parseDexProto(String(m.proto ?? ''));
    return { idx: m.idx, cls: m.cls, name: m.name, proto: m.proto, returnType, params, defined };
  };
  const methods = (rawDefinedMethods.length > cap ? rawDefinedMethods.slice(0, cap) : rawDefinedMethods)
    .map((m: any) => formatMethod(m, true));
  const methodRefs = (rawRefMethods.length > cap ? rawRefMethods.slice(0, cap) : rawRefMethods)
    .map((m: any) => formatMethod(m, false));

  const fields = database.prepare(`SELECT f.field_idx AS idx, f.class_name AS cls, f.name, f.type,
      CASE u.access WHEN 0 THEN 'read' WHEN 1 THEN 'write' ELSE NULL END AS access,
      m.method_idx AS callerIdx, m.class_name AS callerClass, m.name AS callerName, m.proto AS callerProto
    FROM dex_fields f LEFT JOIN dex_field_uses u ON u.doc_id=f.doc_id AND u.field_idx=f.field_idx
    LEFT JOIN dex_methods m ON m.doc_id=u.doc_id AND m.method_idx=u.caller_idx
    WHERE f.doc_id=? AND (${fClsFilter.sql} OR f.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR f.type LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`).all(docId, ...fClsFilter.params, like, like, cap);

  // Reuse already-matched methods to probe dex_calls via dex_callers_by_callee(doc_id, callee_idx)
  // in sub-millisecond time instead of letting SQLite scan the entire dex_calls table; when
  // methods hit the cap, force join order with CROSS JOIN so callee drives dex_calls.
  let callers: any[] = [];
  if (rawMethods.length > 0) {
    if (!methodsWasTruncated) {
      const stmt = database.prepare(
        `SELECT c.callee_idx AS calleeIdx, caller.method_idx AS callerIdx,
            caller.class_name AS callerClass, caller.name AS callerName, caller.proto AS callerProto
         FROM dex_calls c INDEXED BY dex_callers_by_callee
         CROSS JOIN dex_methods caller ON caller.doc_id=c.doc_id AND caller.method_idx=c.caller_idx
         WHERE c.doc_id=? AND c.callee_idx=? LIMIT ?`,
      );
      for (const m of rawMethods) {
        const remaining = cap - callers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(docId, m.idx, remaining) as any[];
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
        CROSS JOIN dex_calls c INDEXED BY dex_callers_by_callee ON c.doc_id=callee.doc_id AND c.callee_idx=callee.method_idx
        CROSS JOIN dex_methods caller ON caller.doc_id=c.doc_id AND caller.method_idx=c.caller_idx
        WHERE callee.doc_id=? AND (${cClsFilter.sql} OR callee.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR callee.proto LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`).all(docId, ...cClsFilter.params, like, like, cap) as any[];
    }
  }

  let stringCallers: any[] = [];
  if (rawStrings.length > 0) {
    if (!stringsWasTruncated) {
      const stmt = database.prepare(
        `SELECT m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
         FROM dex_string_uses u
         CROSS JOIN dex_methods m ON m.doc_id=u.doc_id AND m.method_idx=u.caller_idx
         WHERE u.doc_id=? AND u.string_idx=? LIMIT ?`,
      );
      for (const s of rawStrings) {
        const remaining = cap - stringCallers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(docId, s.idx, remaining) as any[];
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
        CROSS JOIN dex_string_uses u ON u.doc_id=s.doc_id AND u.string_idx=s.string_idx
        CROSS JOIN dex_methods m ON m.doc_id=u.doc_id AND m.method_idx=u.caller_idx
        WHERE s.doc_id=? AND s.value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`).all(docId, like, cap) as any[];
    }
  }

  const reflections = database.prepare(`SELECT r.target_class AS targetClass, r.target_descriptor AS targetDescriptor,
      r.api, m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
    FROM dex_reflections r
    CROSS JOIN dex_methods m ON m.doc_id=r.doc_id AND m.method_idx=r.caller_idx
    WHERE r.doc_id=? AND (r.target_class LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${rDescFilter.sql}) LIMIT ?`).all(docId, like, ...rDescFilter.params, cap);
  return {
    sha, query, strings, classes, methods, methodRefs, fields, callers, stringCallers, reflections,
    counts: { strings: strings.length, classes: classes.length, methods: methods.length, methodRefs: methodRefs.length, fields: fields.length, callers: callers.length, stringCallers: stringCallers.length, reflections: reflections.length },
    elapsedMs: +(performance.now() - started).toFixed(2),
  };
}

export interface MultiDexSearchResult {
  query: string;
  strings: any[];
  classes: any[];
  methods: any[];
  methodRefs: any[];
  fields: any[];
  callers: any[];
  stringCallers: any[];
  reflections: any[];
  counts: {
    strings: number; classes: number; methods: number; methodRefs: number; fields: number;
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
  const { docIds, docIdToSha } = resolveDocIds(database, shas);
  if (docIds.length === 0) {
    return {
      query,
      strings: [], classes: [], methods: [], methodRefs: [], fields: [], callers: [], stringCallers: [], reflections: [],
      counts: { strings: 0, classes: 0, methods: 0, methodRefs: 0, fields: 0, callers: 0, stringCallers: 0, reflections: 0 },
      truncated: false,
      matchedShas: [],
      matchedDexCount: 0,
      elapsedMs: +(performance.now() - started).toFixed(2),
    };
  }
  const cap = Math.max(1, Math.min(1000, Number(options.limit) || 200));
  const probeLimit = cap + 1;
  const placeholders = docIds.map(() => '?').join(',');
  const like = containsLike(query);
  const clsFilter = classDescriptorSqlFilter('name', query);
  const mClsFilter = classDescriptorSqlFilter('m.class_name', query);
  const fClsFilter = classDescriptorSqlFilter('f.class_name', query);
  const cClsFilter = classDescriptorSqlFilter('callee.class_name', query);
  const rDescFilter = classDescriptorSqlFilter('r.target_descriptor', query);

  const dexNameOf = (sha: string) => options.dexNames?.get(sha) ?? `${sha.slice(0, 16)}.dex`;
  const matchedShaSet = new Set<string>();
  const truncatedCategories: string[] = [];

  const finalize = <T extends { docId: number }>(category: string, rows: T[], transform?: (row: T) => any) => {
    const wasTruncated = rows.length > cap;
    if (wasTruncated) truncatedCategories.push(category);
    const sliced = wasTruncated ? rows.slice(0, cap) : rows;
    return sliced.map((r) => {
      const sha = docIdToSha.get(Number(r.docId)) ?? '';
      matchedShaSet.add(sha);
      const base = transform ? transform(r) : (() => { const { docId: _d, ...rest } = r as any; return rest; })();
      return { ...base, sha, dexName: dexNameOf(sha) };
    });
  };

  const rawStrings = database.prepare(
    `SELECT doc_id AS docId, string_idx AS idx, value FROM dex_strings WHERE doc_id IN (${placeholders}) AND value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`,
  ).all(...docIds, like, probeLimit) as any[];
  const stringsWasTruncated = rawStrings.length > cap;
  const strings = finalize('strings', rawStrings);

  const classes = finalize('classes', database.prepare(
    `SELECT doc_id AS docId, class_idx AS idx, name, super_name AS superName, access FROM dex_classes WHERE doc_id IN (${placeholders}) AND ${clsFilter.sql} ${clsFilter.exactDesc ? 'ORDER BY CASE WHEN name = ? COLLATE NOCASE THEN 0 ELSE 1 END, doc_id, class_idx' : ''} LIMIT ?`,
  ).all(...docIds, ...clsFilter.params, ...(clsFilter.exactDesc ? [clsFilter.exactDesc] : []), probeLimit) as any[]);

  // Pass 1: defined methods (class exists in dex_classes for that DEX).
  // Pass 2: external method_ref-only hits (class is NOT defined in that DEX, only referenced in method_ids).
  // Both feed `rawMethods` for cross-DEX caller lookups (`dex_calls`), while staying cleanly separated
  // in the returned `methods` (`defined: true`) vs `methodRefs` (`defined: false`) arrays.
  const definedExistsSql = 'EXISTS (SELECT 1 FROM dex_classes c WHERE c.doc_id = m.doc_id AND c.name = m.class_name COLLATE NOCASE AND c.name = m.class_name)';
  const methodWhereSql = `m.doc_id IN (${placeholders}) AND (${mClsFilter.sql} OR m.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR m.proto LIKE ? ESCAPE '\\' COLLATE NOCASE)`;
  const rawDefinedMethods = database.prepare(
    `SELECT m.doc_id AS docId, m.method_idx AS idx, m.class_name AS cls, m.name, m.proto
     FROM dex_methods m WHERE ${methodWhereSql} AND ${definedExistsSql} LIMIT ?`,
  ).all(...docIds, ...mClsFilter.params, like, like, probeLimit) as any[];
  const rawRefMethods = database.prepare(
    `SELECT m.doc_id AS docId, m.method_idx AS idx, m.class_name AS cls, m.name, m.proto
     FROM dex_methods m WHERE ${methodWhereSql} AND NOT ${definedExistsSql} LIMIT ?`,
  ).all(...docIds, ...mClsFilter.params, like, like, probeLimit) as any[];
  const rawMethods = [...rawDefinedMethods, ...rawRefMethods];
  const methodsWasTruncated = rawDefinedMethods.length > cap || rawRefMethods.length > cap;
  const methods = finalize('methods', rawDefinedMethods, (m) => {
    const { returnType, params } = parseDexProto(String(m.proto ?? ''));
    return { idx: m.idx, cls: m.cls, name: m.name, proto: m.proto, returnType, params, defined: true as const };
  });
  const methodRefs = finalize('methodRefs', rawRefMethods, (m) => {
    const { returnType, params } = parseDexProto(String(m.proto ?? ''));
    return { idx: m.idx, cls: m.cls, name: m.name, proto: m.proto, returnType, params, defined: false as const };
  });

  const fields = finalize('fields', database.prepare(
    `SELECT f.doc_id AS docId, f.field_idx AS idx, f.class_name AS cls, f.name, f.type,
        CASE u.access WHEN 0 THEN 'read' WHEN 1 THEN 'write' ELSE NULL END AS access,
        m.method_idx AS callerIdx, m.class_name AS callerClass, m.name AS callerName, m.proto AS callerProto
     FROM dex_fields f LEFT JOIN dex_field_uses u ON u.doc_id=f.doc_id AND u.field_idx=f.field_idx
     LEFT JOIN dex_methods m ON m.doc_id=u.doc_id AND m.method_idx=u.caller_idx
     WHERE f.doc_id IN (${placeholders}) AND (${fClsFilter.sql} OR f.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR f.type LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`,
  ).all(...docIds, ...fClsFilter.params, like, like, probeLimit) as any[]);

  // Fast path: when rawMethods is complete (!methodsWasTruncated), probe dex_calls per matched
  // (doc_id, idx) via dex_callers_by_callee(doc_id, callee_idx) instead of letting SQLite scan all
  // millions of dex_calls rows. Fallback uses CROSS JOIN to force callee -> c -> caller order.
  let rawCallers: any[] = [];
  if (rawMethods.length > 0) {
    if (!methodsWasTruncated) {
      const stmt = database.prepare(
        `SELECT caller.method_idx AS callerIdx, caller.class_name AS callerClass,
            caller.name AS callerName, caller.proto AS callerProto
         FROM dex_calls c INDEXED BY dex_callers_by_callee
         CROSS JOIN dex_methods caller ON caller.doc_id=c.doc_id AND caller.method_idx=c.caller_idx
         WHERE c.doc_id=? AND c.callee_idx=? LIMIT ?`,
      );
      for (const m of rawMethods) {
        const remaining = probeLimit - rawCallers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(m.docId, m.idx, remaining) as any[];
        for (const r of rows) {
          rawCallers.push({
            docId: m.docId,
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
        `SELECT callee.doc_id AS docId, callee.method_idx AS calleeIdx, callee.class_name AS calleeClass,
            callee.name AS calleeName, callee.proto AS calleeProto, caller.method_idx AS callerIdx,
            caller.class_name AS callerClass, caller.name AS callerName, caller.proto AS callerProto
         FROM dex_methods callee
         CROSS JOIN dex_calls c INDEXED BY dex_callers_by_callee ON c.doc_id=callee.doc_id AND c.callee_idx=callee.method_idx
         CROSS JOIN dex_methods caller ON caller.doc_id=c.doc_id AND caller.method_idx=c.caller_idx
         WHERE callee.doc_id IN (${placeholders}) AND (${cClsFilter.sql} OR callee.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR callee.proto LIKE ? ESCAPE '\\' COLLATE NOCASE) LIMIT ?`,
      ).all(...docIds, ...cClsFilter.params, like, like, probeLimit) as any[];
    }
  }
  const callers = finalize('callers', rawCallers);

  let rawStringCallers: any[] = [];
  if (rawStrings.length > 0) {
    if (!stringsWasTruncated) {
      const stmt = database.prepare(
        `SELECT m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
         FROM dex_string_uses u
         CROSS JOIN dex_methods m ON m.doc_id=u.doc_id AND m.method_idx=u.caller_idx
         WHERE u.doc_id=? AND u.string_idx=? LIMIT ?`,
      );
      for (const s of rawStrings) {
        const remaining = probeLimit - rawStringCallers.length;
        if (remaining <= 0) break;
        const rows = stmt.all(s.docId, s.idx, remaining) as any[];
        for (const r of rows) {
          rawStringCallers.push({
            docId: s.docId,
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
        `SELECT s.doc_id AS docId, s.string_idx AS stringIdx, s.value, m.method_idx AS callerIdx,
            m.class_name AS cls, m.name, m.proto
         FROM dex_strings s
         CROSS JOIN dex_string_uses u ON u.doc_id=s.doc_id AND u.string_idx=s.string_idx
         CROSS JOIN dex_methods m ON m.doc_id=u.doc_id AND m.method_idx=u.caller_idx
         WHERE s.doc_id IN (${placeholders}) AND s.value LIKE ? ESCAPE '\\' COLLATE NOCASE LIMIT ?`,
      ).all(...docIds, like, probeLimit) as any[];
    }
  }
  const stringCallers = finalize('stringCallers', rawStringCallers);

  const reflections = finalize('reflections', database.prepare(
    `SELECT r.doc_id AS docId, r.target_class AS targetClass, r.target_descriptor AS targetDescriptor,
        r.api, m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
     FROM dex_reflections r
     CROSS JOIN dex_methods m ON m.doc_id=r.doc_id AND m.method_idx=r.caller_idx
     WHERE r.doc_id IN (${placeholders}) AND (r.target_class LIKE ? ESCAPE '\\' COLLATE NOCASE OR ${rDescFilter.sql}) LIMIT ?`,
  ).all(...docIds, like, ...rDescFilter.params, probeLimit) as any[]);

  const matchedShas = [...matchedShaSet];
  return {
    query,
    strings, classes, methods, methodRefs, fields, callers, stringCallers, reflections,
    counts: {
      strings: strings.length, classes: classes.length, methods: methods.length, methodRefs: methodRefs.length, fields: fields.length,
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

function buildDocScopeWhere(
  database: DatabaseSync,
  options: { shas?: string[]; excludeSha?: string },
): { empty: boolean; wherePrefix: string; params: number[] } {
  const scopeClauses: string[] = [];
  const scopeParams: number[] = [];
  if (options.shas !== undefined) {
    const { docIds } = resolveDocIds(database, options.shas);
    if (docIds.length === 0) return { empty: true, wherePrefix: '', params: [] };
    scopeClauses.push(`c.doc_id IN (${docIds.map(() => '?').join(',')})`);
    scopeParams.push(...docIds);
  }
  if (options.excludeSha) {
    const ex = getDocument.get(options.excludeSha) as DocumentRow | undefined;
    if (ex) {
      scopeClauses.push('c.doc_id != ?');
      scopeParams.push(Number(ex.doc_id));
    }
  }
  return {
    empty: false,
    wherePrefix: scopeClauses.length ? `${scopeClauses.join(' AND ')} AND ` : '',
    params: scopeParams,
  };
}

function findClassDefsInIndexInner(
  database: DatabaseSync,
  classPat: string,
  options: { shas?: string[]; excludeSha?: string; method?: string; limit?: number },
): DexClassDefMatch[] {
  const q = parseDexClassQuery(classPat);
  if (!q.raw) return [];
  const cap = Math.max(1, Math.min(200, Number(options.limit) || 32));
  const scope = buildDocScopeWhere(database, options);
  if (scope.empty) return [];

  const wantMethod = typeof options.method === 'string' && options.method.trim() ? options.method.trim() : '';
  const methodCols = wantMethod
    ? `, (SELECT COUNT(*) FROM dex_methods m WHERE m.doc_id = c.doc_id AND m.class_name = c.name AND m.name = ?) AS exactMethodCount,
         (SELECT COUNT(*) FROM dex_methods m WHERE m.doc_id = c.doc_id AND m.class_name = c.name AND m.name LIKE ? ESCAPE '\\' COLLATE NOCASE) AS likeMethodCount`
    : '';
  const methodParams = wantMethod ? [wantMethod, containsLike(wantMethod)] : [];

  const runTier = (whereSql: string, whereParams: string[], tier: 1 | 2 | 3): DexClassDefMatch[] => {
    const rows = database.prepare(
      `SELECT d.sha AS sha, c.name AS className,
          (SELECT COUNT(*) FROM dex_methods m WHERE m.doc_id = c.doc_id AND m.class_name = c.name) AS methodCount${methodCols}
       FROM dex_classes c
       JOIN dex_documents d ON d.doc_id = c.doc_id
       WHERE ${scope.wherePrefix}(${whereSql})
       LIMIT ?`,
    ).all(...methodParams, ...scope.params, ...whereParams, cap) as Array<{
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

  // Tier 2: package/class boundary suffix match ONLY ("%/Bar;", e.g. "AdhJavaHookBridge" -> "L.../AdhJavaHookBridge;").
  // Inner classes ("L...$Inner;") are intentionally excluded here so querying "com.foo.KSecurity"
  // never falsely claims "com.foo.KSecurity$ENV" is the target class!
  if (q.normPath && !q.normPath.endsWith('/')) {
    const esc = escapeLike(q.normPath);
    const boundary = runTier(
      "c.name LIKE ? ESCAPE '\\' COLLATE NOCASE",
      [`%/${esc};`],
      2,
    );
    if (boundary.length > 0 || q.qualified) return boundary;
  }

  // Tier 1: general substring fallback for unqualified tokens ("Probe", "JavaCrypto") or package prefixes
  return runTier("c.name LIKE ? ESCAPE '\\' COLLATE NOCASE", [containsLike(q.rawSlashLow)], 1);
}

/**
 * Sub-millisecond SQLite lookup of related `$Inner` classes (e.g. `Lcom/foo/KSecurity$ENV;`)
 * for an outer class query (`com.foo.KSecurity`). Kept strictly separate from `findClassDefsInIndex`
 * so callers surface them in `relatedInnerClasses` instead of misclaiming an inner class is the target class.
 */
export function findInnerClassDefsInIndex(
  classPat: string,
  options: { shas?: string[]; excludeSha?: string; method?: string; limit?: number } = {},
): DexClassDefMatch[] {
  return withIndex((database) => findInnerClassDefsInIndexInner(database, classPat, options));
}

function findInnerClassDefsInIndexInner(
  database: DatabaseSync,
  classPat: string,
  options: { shas?: string[]; excludeSha?: string; method?: string; limit?: number },
): DexClassDefMatch[] {
  const q = parseDexClassQuery(classPat);
  if (!q.normPath || q.normPath.endsWith('/')) return [];
  const cap = Math.max(1, Math.min(200, Number(options.limit) || 16));
  const scope = buildDocScopeWhere(database, options);
  if (scope.empty) return [];

  const wantMethod = typeof options.method === 'string' && options.method.trim() ? options.method.trim() : '';
  const methodCols = wantMethod
    ? `, (SELECT COUNT(*) FROM dex_methods m WHERE m.doc_id = c.doc_id AND m.class_name = c.name AND m.name = ?) AS exactMethodCount,
         (SELECT COUNT(*) FROM dex_methods m WHERE m.doc_id = c.doc_id AND m.class_name = c.name AND m.name LIKE ? ESCAPE '\\' COLLATE NOCASE) AS likeMethodCount`
    : '';
  const methodParams = wantMethod ? [wantMethod, containsLike(wantMethod)] : [];
  const esc = escapeLike(q.normPath);
  const rows = database.prepare(
    `SELECT d.sha AS sha, c.name AS className,
        (SELECT COUNT(*) FROM dex_methods m WHERE m.doc_id = c.doc_id AND m.class_name = c.name) AS methodCount${methodCols}
     FROM dex_classes c
     JOIN dex_documents d ON d.doc_id = c.doc_id
     WHERE ${scope.wherePrefix}(c.name LIKE ? ESCAPE '\\' COLLATE NOCASE OR c.name LIKE ? ESCAPE '\\' COLLATE NOCASE)
     LIMIT ?`,
  ).all(...methodParams, ...scope.params, `l${esc}$%`, `%/${esc}$%`, cap) as Array<{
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
    matchTier: 2,
  }));
}

export function listDexReflections(sha: string, limit = 500) {
  return withIndex((database) => listDexReflectionsInner(database, sha, limit));
}

function listDexReflectionsInner(database: DatabaseSync, sha: string, limit = 500) {
  const document = getDocument.get(sha) as DocumentRow | undefined;
  if (!document) throw Object.assign(new Error('dex index not found'), { status: 404 });
  return database.prepare(`SELECT r.target_class AS targetClass, r.target_descriptor AS targetDescriptor,
      r.api, m.method_idx AS callerIdx, m.class_name AS cls, m.name, m.proto
    FROM dex_reflections r JOIN dex_methods m ON m.doc_id=r.doc_id AND m.method_idx=r.caller_idx
    WHERE r.doc_id=? ORDER BY r.target_class, m.class_name, m.name LIMIT ?`).all(Number(document.doc_id), Math.max(1, Math.min(5000, Number(limit) || 500)));
}
