import test from 'node:test';
import assert from 'node:assert/strict';
import { matchesAnalyzeQuery } from '../src/http/routes_analysis.ts';
import { runUnpackBundle } from '../src/unpack_service.ts';

test('native analyze query filtering is a literal substring match, not a caller RegExp', () => {
  const input = 'a'.repeat(10_000) + '!';
  const started = Date.now();
  assert.equal(matchesAnalyzeQuery(input, '(a+)+$'), false);
  assert.equal(matchesAnalyzeQuery('EVP_EncryptUpdate', 'encrypt'), true);
  assert.equal(matchesAnalyzeQuery('EVP_EncryptUpdate', 'ENCRYPT'), true);
  assert.ok(Date.now() - started < 500);
});

test('unpack refuses dot/dot-dot package names before any side effect', async () => {
  const a = await runUnpackBundle({ package: '..', launch: false });
  assert.equal(a.ok, false);
  const b = await runUnpackBundle({ package: '.', launch: false });
  assert.equal(b.ok, false);
});
