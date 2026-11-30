import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, realpathSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { checkDocsIndex } from './check_docs_index.mjs';

function removeOwnedTemp(dir) {
  const target = realpathSync(dir);
  assert.equal(dirname(target), realpathSync(tmpdir()));
  assert.match(basename(target), /^adh-doc-(index|outside)-/);
  rmSync(target, { recursive: true, force: true });
}

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'adh-doc-index-'));
  t.after(() => removeOwnedTemp(root));
  const put = (path, value) => { const dest = join(root, path); mkdirSync(join(dest, '..'), { recursive: true }); writeFileSync(dest, value); };
  put('docs/INDEX.md', '# 索引\n\n[开发](implementation/DEVELOPMENT.md#开发)\n');
  put('docs/implementation/DEVELOPMENT.md', '# 开发\n');
  put('daemon/src/example.ts', 'export class Engine {}\n');
  put('daemon/test/example.test.ts', 'test fixture\n');
  for (const path of ['AGENTS.md', 'CLAUDE.md', 'README.md']) put(path, 'Read docs/INDEX.md first.\n');
  const index = { schemaVersion: 1, entrypoint: 'docs/INDEX.md', workflow: 'docs/implementation/DEVELOPMENT.md',
    entrypoints: ['AGENTS.md', 'CLAUDE.md', 'README.md'], documents: ['docs/INDEX.md', 'docs/implementation/DEVELOPMENT.md'],
    entries: [{ id: 'example', status: 'current', summary: 'Current path', doc: 'docs/INDEX.md', sources: [{ path: 'daemon/src/example.ts', symbol: 'class Engine' }], tests: ['daemon/test/example.test.ts'], testMeaning: 'Fixture only' }] };
  const save = () => put('docs/implementation/index.json', JSON.stringify(index));
  save();
  return { root, put, index, save };
}

test('valid Unicode index, literal symbol and heading anchor pass', t => {
  const f = fixture(t); const r = checkDocsIndex(f.root);
  assert.equal(r.ok, true, r.errors.join('\n')); assert.equal(r.links, 1);
});
for (const [name, mutate, expected] of [
  ['missing source', f => { f.index.entries[0].sources[0].path = 'daemon/src/missing.ts'; }, 'MISSING_FILE'],
  ['duplicate entry', f => { f.index.entries.push({ ...f.index.entries[0] }); }, 'DUPLICATE_ID'],
  ['escaping source', f => { f.index.entries[0].sources[0].path = '../secret.ts'; }, 'INVALID_PATH'],
  ['renamed symbol', f => { f.index.entries[0].sources[0].symbol = 'class Missing'; }, 'MISSING_SYMBOL'],
  ['missing document field', f => { delete f.index.entries[0].doc; }, 'INVALID_ENTRY'],
  ['missing test', f => { f.index.entries[0].tests[0] = 'daemon/test/missing.ts'; }, 'MISSING_FILE'],
  ['unexplained gap', f => { f.index.entries[0].status = 'gap'; }, 'GAP_REASON_REQUIRED'],
  ['historical doc advertised current', f => { f.put('docs/archive/old.md', '# Old'); f.index.entries[0].doc = 'docs/archive/old.md'; }, 'CURRENT_DOCUMENT_REQUIRED'],
  ['entrypoint bypasses index', f => { f.put('AGENTS.md', 'Start from obsolete history.'); }, 'ENTRYPOINT_NOT_ROUTED'],
  ['missing heading', f => { f.put('docs/INDEX.md', '[bad](implementation/DEVELOPMENT.md#不存在)'); }, 'MISSING_ANCHOR'],
  ['link escapes repository', f => { f.put('docs/INDEX.md', '[bad](../../outside.md)'); }, 'LINK_ESCAPE'],
  ['broken link', f => { f.put('docs/INDEX.md', '[bad](missing.md)'); }, 'BROKEN_LINK'],
  ['unsupported URL scheme', f => { f.put('docs/INDEX.md', '[bad](file:///outside)'); }, 'INVALID_LINK'],
  ['invalid document encoding', f => { f.put('docs/INDEX.md', Buffer.from([0xff, 0xfe])); }, 'DOCUMENT_UNREADABLE'],
]) test(`${name} is rejected`, t => {
  const f = fixture(t); mutate(f); f.save(); const r = checkDocsIndex(f.root);
  assert.equal(r.ok, false); assert.ok(r.errors.some(e => e.includes(expected)), r.errors.join('\n'));
});
test('invalid JSON is rejected', t => {
  const f = fixture(t); f.put('docs/implementation/index.json', '{');
  assert.match(checkDocsIndex(f.root).errors.join('\n'), /INVALID_INDEX/);
});
test('duplicate Unicode headings resolve with suffix; fenced headings do not count', t => {
  const f = fixture(t);
  f.put('docs/implementation/DEVELOPMENT.md', '# 开发\n# 开发\n```\n# fake\n```\n');
  f.put('docs/INDEX.md', '[second](implementation/DEVELOPMENT.md#开发-1)');
  assert.equal(checkDocsIndex(f.root).ok, true);
  f.put('docs/INDEX.md', '[code](implementation/DEVELOPMENT.md#fake)');
  assert.match(checkDocsIndex(f.root).errors.join('\n'), /MISSING_ANCHOR/);
});
test('symlink source cannot escape root', t => {
  const f = fixture(t), outside = mkdtempSync(join(tmpdir(), 'adh-doc-outside-'));
  t.after(() => removeOwnedTemp(outside));
  writeFileSync(join(outside, 'external.ts'), 'class Engine {}');
  try { symlinkSync(outside, join(f.root, 'linked'), process.platform === 'win32' ? 'junction' : 'dir'); }
  catch (error) { if (['EPERM', 'EACCES', 'ENOTSUP'].includes(error.code)) { t.skip('symlink privilege unavailable'); return; } throw error; }
  f.index.entries[0].sources[0].path = 'linked/external.ts'; f.save();
  assert.match(checkDocsIndex(f.root).errors.join('\n'), /PATH_ESCAPE/);
});
test('real repository router is valid', () => {
  const r = checkDocsIndex(); assert.equal(r.ok, true, r.errors.join('\n'));
});
