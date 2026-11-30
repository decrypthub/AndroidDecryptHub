// Local-only documentation router checks. No Git, network, ADB, Host imports or user data.
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, extname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const INDEX_PATH = 'docs/implementation/index.json';
const historical = p => typeof p === 'string' && p.startsWith('docs/archive/');
const nonempty = x => typeof x === 'string' && x.trim().length > 0;
const inside = (root, path) => {
  const rel = relative(root, path);
  return rel !== '..' && !rel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) && !isAbsolute(rel);
};

function headings(text) {
  const result = new Set(), seen = new Map();
  // GitHub-style Unicode heading slugs; fenced code is not a document heading.
  let fenced = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*(`{3,}|~{3,})/.test(line)) { fenced = !fenced; continue; }
    if (fenced) continue;
    const match = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (!match) continue;
    const slug = match[1].replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/<[^>]*>/g, '')
      .toLowerCase().trim().replace(/[^\p{L}\p{N}_\-\s]/gu, '').replace(/\s/g, '-');
    const count = seen.get(slug) ?? 0;
    seen.set(slug, count + 1);
    result.add(count ? `${slug}-${count}` : slug);
  }
  return result;
}

export function checkDocsIndex(root = DEFAULT_ROOT) {
  const errors = [], cache = new Map();
  let base;
  const fail = message => errors.push(message);
  try { base = realpathSync(root); } catch { return { ok: false, errors: ['ROOT_MISSING'], entries: 0, documents: 0, links: 0 }; }
  const read = path => {
    if (cache.has(path)) return cache.get(path);
    const value = new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path));
    cache.set(path, value);
    return value;
  };
  function file(name, context) {
    if (!nonempty(name) || name.includes('\\') || name.includes(':') || name.includes('#') || name.includes('?') ||
        name.startsWith('/') || name.split('/').some(p => !p || p === '.' || p === '..')) {
      fail(`INVALID_PATH ${context}: ${String(name)}`); return null;
    }
    const path = resolve(base, name);
    try {
      if (!inside(base, realpathSync(path))) { fail(`PATH_ESCAPE ${context}: ${name}`); return null; }
      if (!statSync(path).isFile()) { fail(`NOT_FILE ${context}: ${name}`); return null; }
      return path;
    } catch { fail(`MISSING_FILE ${context}: ${name}`); return null; }
  }
  let index;
  try {
    const path = file(INDEX_PATH, 'index');
    if (!path) return { ok: false, errors, entries: 0, documents: 0, links: 0 };
    index = JSON.parse(read(path));
  } catch (error) { return { ok: false, errors: [...errors, `INVALID_INDEX ${error.message}`], entries: 0, documents: 0, links: 0 }; }
  if (!index || index.schemaVersion !== 1 || index.entrypoint !== 'docs/INDEX.md' ||
      index.workflow !== 'docs/implementation/DEVELOPMENT.md' || !Array.isArray(index.documents) ||
      !Array.isArray(index.entries) || index.entries.length === 0 || !Array.isArray(index.entrypoints) ||
      !['AGENTS.md', 'CLAUDE.md', 'README.md'].every(p => index.entrypoints.includes(p))) {
    return { ok: false, errors: [...errors, 'INVALID_SCHEMA: schemaVersion, entrypoint, workflow, documents, entries and entrypoints required'], entries: 0, documents: 0, links: 0 };
  }
  const docs = new Set(), ids = new Set();
  for (const doc of index.documents) {
    if (docs.has(doc)) fail(`DUPLICATE_DOCUMENT ${doc}`);
    docs.add(doc);
    if (typeof doc !== 'string' || !doc.startsWith('docs/') || extname(doc) !== '.md' || historical(doc)) fail(`INVALID_DOCUMENT ${String(doc)}`);
    file(doc, 'document');
  }
  for (const required of [index.entrypoint, index.workflow]) if (!docs.has(required)) fail(`UNMANAGED_DOCUMENT ${required}`);
  for (const entry of index.entries) {
    if (!entry || !nonempty(entry.id) || !/^[a-z][a-z0-9-]*$/.test(entry.id) || !nonempty(entry.summary) || !nonempty(entry.doc) ||
        !['current', 'gap', 'historical'].includes(entry.status) || !Array.isArray(entry.sources) || !Array.isArray(entry.tests) || !nonempty(entry.testMeaning)) {
      fail(`INVALID_ENTRY ${String(entry?.id)}`); continue;
    }
    if (ids.has(entry.id)) fail(`DUPLICATE_ID ${entry.id}`);
    ids.add(entry.id);
    file(entry.doc, `${entry.id}.doc`);
    if (entry.status !== 'historical' && (historical(entry.doc) || !docs.has(entry.doc))) fail(`CURRENT_DOCUMENT_REQUIRED ${entry.id}`);
    if (entry.status === 'gap' && !nonempty(entry.limitation)) fail(`GAP_REASON_REQUIRED ${entry.id}`);
    if (entry.status !== 'historical' && (!entry.sources.length || !entry.tests.length)) fail(`IMPLEMENTATION_AND_TEST_REQUIRED ${entry.id}`);
    for (const source of entry.sources) {
      const path = file(source?.path, `${entry.id}.source`);
      if (source?.symbol !== undefined && !nonempty(source.symbol)) fail(`INVALID_SYMBOL ${entry.id}`);
      if (path && source.symbol) {
        try { if (!read(path).includes(source.symbol)) fail(`MISSING_SYMBOL ${entry.id}: ${source.path} :: ${source.symbol}`); }
        catch (error) { fail(`SOURCE_UNREADABLE ${entry.id}: ${error.message}`); }
      }
      if (entry.status !== 'historical' && historical(String(source?.path))) fail(`HISTORICAL_SOURCE ${entry.id}`);
    }
    for (const test of entry.tests) file(test, `${entry.id}.test`);
  }
  for (const name of index.entrypoints) {
    const path = file(name, 'entrypoint');
    try { if (path && !read(path).includes(index.entrypoint)) fail(`ENTRYPOINT_NOT_ROUTED ${name}`); }
    catch (error) { fail(`ENTRYPOINT_UNREADABLE ${name}: ${error.message}`); }
  }
  let links = 0;
  for (const name of docs) {
    const path = file(name, 'links');
    if (!path) continue;
    let text;
    try { text = read(path); } catch (error) { fail(`DOCUMENT_UNREADABLE ${name}: ${error.message}`); continue; }
    for (const match of text.matchAll(/!?\[[^\]\n]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
      const href = match[1];
      if (/^(https?:|mailto:)/i.test(href)) continue; // Offline by design; external reachability is a separate check.
      links++;
      if (/^[a-z][a-z0-9+.-]*:|^\/\//i.test(href) || href.includes('\\')) { fail(`INVALID_LINK ${name}: ${href}`); continue; }
      try {
        const [encodedPath, encodedAnchor] = href.split('#');
        const target = resolve(dirname(path), decodeURIComponent(encodedPath || ''));
        const actual = encodedPath ? target : path;
        if (!inside(base, actual) || !inside(base, realpathSync(actual))) { fail(`LINK_ESCAPE ${name}: ${href}`); continue; }
        if (!statSync(actual).isFile()) { fail(`LINK_NOT_FILE ${name}: ${href}`); continue; }
        if (encodedAnchor && extname(actual) === '.md' && !headings(read(actual)).has(decodeURIComponent(encodedAnchor))) fail(`MISSING_ANCHOR ${name}: ${href}`);
      } catch { fail(`BROKEN_LINK ${name}: ${href}`); }
    }
  }
  return { ok: errors.length === 0, errors, entries: index.entries.length, documents: docs.size, links };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length && !(args.length === 2 && args[0] === '--root')) { console.error('usage: node tools/check_docs_index.mjs [--root REPO_COPY]'); process.exitCode = 64; return; }
  const result = checkDocsIndex(args[1] || DEFAULT_ROOT);
  if (!result.ok) { console.error(result.errors.join('\n')); process.exitCode = 1; return; }
  console.log(`DOC_INDEX_PASS entries=${result.entries} documents=${result.documents} links=${result.links}; local-only; semantics require review`);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
