import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import config from '../vite.config.ts';

test('normal Host start builds the current panel instead of a tracked stale bundle', () => {
  const pkg = JSON.parse(fs.readFileSync(new URL('../../daemon/package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.scripts.prestart, 'npm --prefix ../panel run build');
  assert.equal(pkg.scripts.pretest, 'npm --prefix ../panel run build');
  assert.equal(pkg.scripts.start, 'node --env-file-if-exists=.env.local src/index.ts');
  const ignored = fs.readFileSync(new URL('../../.gitignore', import.meta.url), 'utf8').split(/\r?\n/);
  assert.ok(ignored.includes('/daemon/public/'));
  const panel = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(panel.scripts.build, 'node build.mjs');
});

test('panel publish creates its output directory and leaves only the completed artifact', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'adh-panel-publish-'));
  const previous = process.cwd();
  try {
    fs.mkdirSync(path.join(directory, 'panel/dist'), { recursive: true });
    process.chdir(path.join(directory, 'panel'));
    fs.writeFileSync('dist/index.html', 'CURRENT_PANEL');
    const plugin = config.plugins.find(plugin => plugin.name === 'emit-index');
    await plugin.writeBundle();
    assert.equal(fs.readFileSync('../daemon/public/index.html', 'utf8'), 'CURRENT_PANEL');
    assert.deepEqual(fs.readdirSync('../daemon/public'), ['index.html']);
    fs.unlinkSync('dist/index.html');
    assert.throws(() => plugin.writeBundle());
    assert.equal(fs.readFileSync('../daemon/public/index.html', 'utf8'), 'CURRENT_PANEL');
    assert.deepEqual(fs.readdirSync('../daemon/public'), ['index.html']);
  } finally {
    process.chdir(previous);
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
