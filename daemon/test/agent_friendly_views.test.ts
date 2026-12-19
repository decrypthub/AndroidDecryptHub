import test from 'node:test';
import assert from 'node:assert/strict';
import { queryMaps, summarizeMaps } from '../src/maps_query.ts';
import { assembleHttpExchanges, formatHttpExchangesView, type TlsChunk } from '../src/http_exchange.ts';

test('queryMaps supports offset/nextOffset pagination and summarizeMaps groups modules cleanly', () => {
  const raw = [
    { start: '0x7000000000', end: '0x7000010000', perms: 'r--p', offset: '0x0', path: '/data/app/split_config.arm64_v8a.apk!/lib/arm64-v8a/liborbit-jni-spotify.so' },
    { start: '0x7000010000', end: '0x7000050000', perms: 'r-xp', offset: '0x10000', path: '/data/app/split_config.arm64_v8a.apk!/lib/arm64-v8a/liborbit-jni-spotify.so' },
    { start: '0x7000050000', end: '0x7000060000', perms: 'rw-p', offset: '0x50000', path: '/data/app/split_config.arm64_v8a.apk!/lib/arm64-v8a/liborbit-jni-spotify.so' },
    { start: '0x7100000000', end: '0x7100020000', perms: 'r-xp', offset: '0x0', path: '/system/lib64/libc.so' },
    { start: '0x7200000000', end: '0x7200010000', perms: 'rw-p', offset: '0x0', path: '' },
  ];

  const page1 = queryMaps(raw, { limit: 2, offset: 0 });
  assert.equal(page1.total, 5);
  assert.equal(page1.matched, 5);
  assert.equal(page1.returned, 2);
  assert.equal(page1.truncated, true);
  assert.equal(page1.nextOffset, 2);

  const page2 = queryMaps(raw, { limit: 2, offset: page1.nextOffset });
  assert.equal(page2.offset, 2);
  assert.equal(page2.returned, 2);
  assert.equal(page2.truncated, true);
  assert.equal(page2.nextOffset, 4);

  const page3 = queryMaps(raw, { limit: 2, offset: page2.nextOffset });
  assert.equal(page3.returned, 1);
  assert.equal(page3.truncated, false);
  assert.equal(page3.nextOffset, undefined);

  const summary = summarizeMaps(raw, { limit: 2, offset: 0 });
  assert.equal(summary.mode, 'summary');
  assert.equal(summary.totalRegions, 5);
  assert.equal(summary.totalModules, 3);
  assert.equal(summary.returned, 2);
  assert.equal(summary.truncated, true);
  assert.equal(summary.nextOffset, 2);
  assert.equal(summary.modules[0].path.endsWith('liborbit-jni-spotify.so'), true);
  assert.equal(summary.modules[0].regionCount, 3);
  assert.equal(summary.modules[0].totalSize, 0x60000);
  assert.equal(summary.modules[0].exec, true);
});

test('formatHttpExchangesView defaults to compact summary with pagination and drills down by seq', () => {
  const bigBody = JSON.stringify({ items: Array.from({ length: 200 }, (_, i) => ({ id: i, payload: 'x'.repeat(40) })) });
  const req1 = `POST /v1/track HTTP/1.1\r\nHost: api.spotify.com\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(bigBody)}\r\n\r\n${bigBody}`;
  const res1 = `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(bigBody)}\r\n\r\n${bigBody}`;
  const req2 = `GET /v1/me HTTP/1.1\r\nHost: spclient.wg.spotify.com\r\nContent-Length: 0\r\n\r\n`;
  const res2 = `HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nnot found`;

  const chunks: TlsChunk[] = [
    { id: 10, sessionId: 's1', func: 'SSL_write', hex: Buffer.from(req1).toString('hex'), inl: req1.length, tsNs: 10, ts: 1000, conn: '0x1' },
    { id: 11, sessionId: 's1', func: 'SSL_read', hex: Buffer.from(res1).toString('hex'), inl: res1.length, tsNs: 11, ts: 1001, conn: '0x1' },
    { id: 20, sessionId: 's1', func: 'SSL_write', hex: Buffer.from(req2).toString('hex'), inl: req2.length, tsNs: 20, ts: 2000, conn: '0x2' },
    { id: 21, sessionId: 's1', func: 'SSL_read', hex: Buffer.from(res2).toString('hex'), inl: res2.length, tsNs: 21, ts: 2001, conn: '0x2' },
  ];
  const assembled = assembleHttpExchanges(chunks);
  assert.equal(assembled.exchanges.length, 2);

  // Default view: compact summary, dramatically smaller than raw full bodies
  const summaryView = formatHttpExchangesView(assembled, { limit: 1 });
  assert.equal(summaryView.mode, 'summary');
  assert.equal(summaryView.total, 2);
  assert.equal(summaryView.matched, 2);
  assert.equal(summaryView.returned, 1);
  assert.equal(summaryView.truncated, true);
  assert.equal(summaryView.nextOffset, 1);
  assert.ok(JSON.stringify(summaryView).length < 2000, 'summary view must stay compact');
  const first: any = summaryView.exchanges[0];
  assert.equal(first.request.bodyText, undefined);
  assert.equal(first.request.bodyBytes, Buffer.byteLength(bigBody));
  assert.equal(first.request.contentType, 'application/json');
  assert.ok(first.request.bodyPreview.length <= 160);

  // Filter by host / status
  const filtered = formatHttpExchangesView(assembled, { host: 'spclient', status: '404' });
  assert.equal(filtered.matched, 1);
  assert.equal(filtered.exchanges[0].seq, 20);

  // Drill down by seq: defaults to full mode with complete body
  const detail = formatHttpExchangesView(assembled, { seq: 10 });
  assert.equal(detail.mode, 'full');
  assert.equal(detail.returned, 1);
  assert.equal((detail.exchanges[0] as any).response.bodyText, bigBody);
});
