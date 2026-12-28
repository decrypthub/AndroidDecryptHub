import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearPackageIconCacheForTests,
  PACKAGE_ICON_CACHE_MAX,
  packageIconCacheSizeForTests,
  readPackageIcon,
} from '../src/package_icon.ts';

test('host APK icon parsing is not an implicit product fallback', async () => {
  const fallback = process.env.ADH_ICON_HOST_FALLBACK;
  delete process.env.ADH_ICON_HOST_FALLBACK;
  try {
    await assert.rejects(
      () => readPackageIcon('com.example.nosuchpackage', ''),
      (error: unknown) => (error as { code?: string }).code === 'DEVICE_ICON_UNAVAILABLE',
    );
  } finally {
    if (fallback === undefined) delete process.env.ADH_ICON_HOST_FALLBACK;
    else process.env.ADH_ICON_HOST_FALLBACK = fallback;
  }
});

test('invalid package names and oversized versions are rejected before resolving or caching', async () => {
  clearPackageIconCacheForTests();
  let calls = 0;
  const resolver = async () => { calls++; return null; };
  for (const pkg of ['', '..', '../etc', 'a/b', 'com..example', 'x'.repeat(256)]) {
    assert.equal(await readPackageIcon(pkg, 'serial1', 'v1', resolver), null);
  }
  assert.equal(calls, 0);
  assert.equal(packageIconCacheSizeForTests(), 0);

  // Versions longer than the bound share the truncated cache key instead of creating unbounded keys.
  await readPackageIcon('com.example.app', 'serial1', 'v'.repeat(120), resolver);
  await readPackageIcon('com.example.app', 'serial1', 'v'.repeat(300), resolver);
  assert.equal(calls, 1);
  assert.equal(packageIconCacheSizeForTests(), 1);
  clearPackageIconCacheForTests();
});

test('the icon cache is bounded for many distinct keys, including negative entries', async () => {
  clearPackageIconCacheForTests();
  try {
    let calls = 0;
    const resolver = async () => { calls++; return null; };
    for (let i = 0; i < PACKAGE_ICON_CACHE_MAX + 100; i++) {
      await readPackageIcon(`com.example.pkg${i}`, 'serial1', '1', resolver);
    }
    assert.equal(calls, PACKAGE_ICON_CACHE_MAX + 100);
    assert.ok(packageIconCacheSizeForTests() <= PACKAGE_ICON_CACHE_MAX);

    // The oldest key was evicted; the newest key is still a cache hit.
    let reread = 0;
    await readPackageIcon('com.example.pkg0', 'serial1', '1', async () => { reread++; return null; });
    assert.equal(reread, 1);
    let newest = 0;
    await readPackageIcon(`com.example.pkg${PACKAGE_ICON_CACHE_MAX + 99}`, 'serial1', '1', async () => { newest++; return null; });
    assert.equal(newest, 0);
  } finally {
    clearPackageIconCacheForTests();
  }
});
