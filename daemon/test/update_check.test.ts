import test from 'node:test';
import assert from 'node:assert/strict';
import {
  UPDATE_MANIFEST_MIRRORS,
  UPDATE_MANIFEST_URL,
  checkHostUpdate,
  compareSemver,
  evaluateHostUpdate,
  parseUpdateManifest,
  updateCheckDisabled,
} from '../src/update_check.ts';

test('parseUpdateManifest extracts version and derives human-readable GitHub Release URL', () => {
  const raw = JSON.stringify({
    version: 'v3.1.0',
    versionCode: 39,
    zipUrl: 'https://github.com/decrypthub/AndroidDecryptHub/releases/download/v3.1.0/adh-bundle-v3.1.0.zip',
    changelog: 'https://raw.githubusercontent.com/decrypthub/AndroidDecryptHub/v3.1.0/docs/RELEASE_3.1.0.md',
  });
  const m = parseUpdateManifest(raw);
  assert.ok(m);
  assert.equal(m.version, '3.1.0');
  assert.equal(m.versionCode, 39);
  assert.equal(m.releaseUrl, 'https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v3.1.0');
});

test('parseUpdateManifest rejects invalid payloads', () => {
  assert.equal(parseUpdateManifest('{broken'), null);
  assert.equal(parseUpdateManifest(JSON.stringify({ version: '', versionCode: 1 })), null);
  assert.equal(parseUpdateManifest(JSON.stringify({ version: 'v3.0.0' })), null);
});

test('compareSemver and evaluateHostUpdate compare versions accurately', () => {
  assert.equal(compareSemver('3.1.0', '3.0.0'), 1);
  assert.equal(compareSemver('3.0.0', '3.0.0'), 0);
  assert.equal(compareSemver('2.9.9', '3.0.0'), -1);

  const manifest = parseUpdateManifest(JSON.stringify({
    version: 'v3.1.0',
    versionCode: 39,
    zipUrl: 'https://github.com/decrypthub/AndroidDecryptHub/releases/download/v3.1.0/adh-bundle-v3.1.0.zip',
    changelog: 'https://raw.githubusercontent.com/decrypthub/AndroidDecryptHub/v3.1.0/docs/RELEASE_3.1.0.md',
  }))!;
  const newer = evaluateHostUpdate('3.0.0', manifest, new Date('2026-12-16T00:00:00Z'));
  assert.equal(newer.available, true);
  assert.equal(newer.current, '3.0.0');
  assert.equal(newer.latest, '3.1.0');
  assert.equal(evaluateHostUpdate('3.1.0', manifest).available, false);
});

test('checkHostUpdate degrades silently on network failure and honors env disable switches', async () => {
  assert.equal(updateCheckDisabled({ ADH_NO_UPDATE_CHECK: '1' }), true);
  assert.equal(updateCheckDisabled({ CI: 'true' }), true);
  assert.equal(updateCheckDisabled({}), false);

  const failed = await checkHostUpdate({
    currentVersion: '3.0.0',
    fetchImpl: (async () => { throw new Error('offline'); }) as any,
  });
  assert.equal(failed, null);

  const ok = await checkHostUpdate({
    currentVersion: '3.0.0',
    fetchImpl: (async () => ({
      ok: true,
      text: async () => JSON.stringify({
        version: 'v3.2.0',
        versionCode: 40,
        zipUrl: 'https://github.com/decrypthub/AndroidDecryptHub/releases/download/v3.2.0/adh-bundle-v3.2.0.zip',
        changelog: '',
      }),
    })) as any,
  });
  assert.equal(ok?.available, true);
  assert.equal(ok?.latest, '3.2.0');
});

test('checkHostUpdate falls back to jsDelivr mirrors when raw GitHub fails or returns invalid JSON', async () => {
  const seen: string[] = [];
  const res = await checkHostUpdate({
    currentVersion: '3.2.0',
    fetchImpl: (async (url: string) => {
      seen.push(url);
      if (url === UPDATE_MANIFEST_URL) throw new Error('ETIMEDOUT');
      if (url === UPDATE_MANIFEST_MIRRORS[0]) return { ok: true, text: async () => '<html>blocked</html>' };
      if (url === UPDATE_MANIFEST_MIRRORS[1]) {
        return {
          ok: true,
          text: async () => JSON.stringify({
            version: 'v3.2.4',
            versionCode: 46,
            zipUrl: 'https://github.com/decrypthub/AndroidDecryptHub/releases/download/v3.2.4/adh-bundle-v3.2.4.zip',
            changelog: '',
          }),
        };
      }
      return { ok: false, text: async () => '' };
    }) as any,
  });
  assert.equal(res?.available, true);
  assert.equal(res?.latest, '3.2.4');
  assert.deepEqual(seen, [UPDATE_MANIFEST_URL, UPDATE_MANIFEST_MIRRORS[0], UPDATE_MANIFEST_MIRRORS[1]]);

  const customSeen: string[] = [];
  const custom = await checkHostUpdate({
    url: 'https://custom.invalid/update.json',
    currentVersion: '3.2.0',
    fetchImpl: (async (url: string) => {
      customSeen.push(url);
      throw new Error('fail');
    }) as any,
  });
  assert.equal(custom, null);
  assert.deepEqual(customSeen, ['https://custom.invalid/update.json']);
});
