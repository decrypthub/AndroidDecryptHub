import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';

import { assembleHttpExchanges, HTTP_DECODE_MAX_BYTES, type TlsChunk } from '../src/http_exchange.ts';

let seq = 1;
function chunk(func: 'SSL_write' | 'SSL_read', text: string | Buffer, extra: Partial<TlsChunk> = {}): TlsChunk {
  const buf = Buffer.isBuffer(text) ? text : Buffer.from(text, 'latin1');
  return {
    id: extra.id ?? seq++,
    sessionId: extra.sessionId ?? 's',
    func,
    hex: buf.toString('hex'),
    inl: extra.inl ?? buf.length,
    tsNs: extra.tsNs ?? seq * 1000,
    ts: extra.ts ?? seq,
    conn: extra.conn === undefined ? '0x10' : extra.conn,
  };
}

test('a split request and a gzip response on the same SSL become one exchange', () => {
  seq = 1;
  const body = Buffer.from('{"ok":1}');
  const gz = zlib.gzipSync(body);
  const head = 'POST /api/v549/user/login/password HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 7\r\n\r\n';
  const req = head + 'a=1&b=2';
  const mid = Math.floor(head.length / 2);
  const resp = Buffer.concat([
    Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${gz.length}\r\n\r\n`),
    gz,
  ]);
  const out = assembleHttpExchanges([
    chunk('SSL_write', req.slice(0, mid), { tsNs: 1 }),
    chunk('SSL_read', resp, { tsNs: 2 }),
    chunk('SSL_write', req.slice(mid), { tsNs: 3 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  const ex = out.exchanges[0];
  assert.equal(ex.label, 'POST https://api.example.com/api/v549/user/login/password');
  assert.equal(ex.status, '200');
  assert.equal(ex.request?.bodyText, 'a=1&b=2');
  assert.equal(ex.request?.complete, true);
  assert.equal(ex.response?.bodyText, '{"ok":1}');
  assert.equal(ex.response?.decoded, true);
  assert.equal(ex.response?.complete, true);
});

test('chunked response bytes split across SSL_read calls reassemble', () => {
  seq = 1;
  const a = 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n';
  const b = '0\r\n\r\n';
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /x HTTP/1.1\r\nHost: h\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', a, { tsNs: 2 }),
    chunk('SSL_read', b, { tsNs: 3 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].response?.bodyText, 'hello');
  assert.equal(out.exchanges[0].response?.complete, true);
});

test('each exchange is anchored to the capture record that carried its own request', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n', { id: 10, tsNs: 1_000, ts: 100 }),
    chunk('SSL_write', 'POST /b HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\nZ', { id: 11, tsNs: 4_000, ts: 400 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n',
      { id: 12, tsNs: 5_000, ts: 500 }),
  ]);
  assert.deepEqual(
    out.exchanges.map((e) => ({ label: e.label, seq: e.seq, ts: e.ts, tsNs: e.tsNs })),
    [
      { label: 'GET https://h/a', seq: 10, ts: 100, tsNs: 1_000 },
      { label: 'POST https://h/b', seq: 11, ts: 400, tsNs: 4_000 },
    ],
  );
  // 一条请求只认自己那几条记录；两条响应落在同一个 SSL_read 里，所以 12 在两条里都出现。
  assert.deepEqual(out.exchanges[0].captureIds, [10, 12]);
  assert.deepEqual(out.exchanges[1].captureIds, [11, 12]);
  // captureIds ∪ consumedIds 必须覆盖这条连接的全部记录。面板已不再显示「未拼成 HTTP」条数，
  // 这个契约仍由 API/MCP 消费者使用（不完整消息的场景见下一个测试）。
  assert.deepEqual([...new Set(out.exchanges.flatMap((e) => e.captureIds))].sort((a, b) => a - b), [10, 11, 12]);
  assert.deepEqual(out.consumedIds, []);
});

test('records of a parsed connection that no row names are consumed, not counted as non-HTTP', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n', { id: 10 }),
    // 响应头还没写完：读侧一条消息都解析不出，记录 11 不属于任何一行。
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Le', { id: 11 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].label, 'GET https://h/a');
  assert.deepEqual(out.exchanges[0].captureIds, [10]);
  assert.deepEqual(out.consumedIds, [11]);
  // captureIds ∪ consumedIds 仍然覆盖这条连接的全部记录（这条断言守的是数据契约，不是面板显示）。
  const used = new Set([...out.exchanges.flatMap((e) => e.captureIds), ...out.consumedIds]);
  assert.deepEqual([...used].sort((a, b) => a - b), [10, 11]);
});

test('a tail chunk ahead of the first request is consumed, not reported as non-HTTP', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    // 上一条响应的尾巴：读侧从这里开始解析，头部不是 HTTP/1.1。
    chunk('SSL_read', 'XY', { id: 40 }),
    chunk('SSL_write', 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n', { id: 41 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', { id: 42 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.deepEqual(out.exchanges[0].captureIds, [41]);
  assert.deepEqual(out.consumedIds, [40, 42]);
});

test('eleven requests carried by one record keep their order and a sortable id', () => {
  seq = 1;
  const reqs = Array.from({ length: 11 }, (_, i) => `GET /p${i} HTTP/1.1\r\nHost: h\r\n\r\n`).join('');
  const resps = Array.from({ length: 11 }, () => 'HTTP/1.1 204 No Content\r\n\r\n').join('');
  const out = assembleHttpExchanges([
    chunk('SSL_write', reqs, { id: 50, tsNs: 1, ts: 100 }),
    chunk('SSL_read', resps, { id: 51, tsNs: 2, ts: 200 }),
  ]);
  const ps = Array.from({ length: 11 }, (_, i) => i);
  assert.deepEqual(out.exchanges.map((e) => e.label), ps.map((i) => `GET https://h/p${i}`));
  assert.deepEqual(out.exchanges.map((e) => e.seq), ps.map(() => 50));
  // id 的尾段是排序 tie-break，必须补零，否则 :10 会排在 :2 前面。
  assert.deepEqual(out.exchanges.map((e) => e.id.split(':').pop()), ps.map((i) => String(i).padStart(6, '0')));
  assert.deepEqual([...out.exchanges].sort((a, b) => a.id.localeCompare(b.id)).map((e) => e.label),
    ps.map((i) => `GET https://h/p${i}`));
});

test('ordering trusts the host timestamp first and uses tsNs only inside one batch', () => {
  seq = 1;
  // 设备重启后 CLOCK_MONOTONIC 归零：旧记录 host 时间早但设备时间戳更大。排序必须以 host ts
  // 为准，否则「显示时间新、却排在旧记录下面」。
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /old HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '0x1', id: 1, ts: 100, tsNs: 9_000_000 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', { conn: '0x1', id: 2, ts: 150, tsNs: 9_000_100 }),
    chunk('SSL_write', 'GET /new HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '0x2', id: 3, ts: 2_000, tsNs: 5 }),
    chunk('SSL_read', 'HTTP/1.1 204 No Content\r\n\r\n', { conn: '0x2', id: 4, ts: 2_050, tsNs: 6 }),
  ]);
  assert.deepEqual(out.exchanges.map((e) => e.label), ['GET https://h/old', 'GET https://h/new']);
  assert.deepEqual(out.exchanges.map((e) => e.ts), [100, 2_000]);

  // 同一 drain 批次里 host ts 相同，tsNs 仍要能分先后。
  const batch = assembleHttpExchanges([
    chunk('SSL_write', 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '0x3', id: 5, ts: 5_000, tsNs: 1_000 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', { conn: '0x3', id: 6, ts: 5_000, tsNs: 1_100 }),
    chunk('SSL_write', 'GET /b HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '0x4', id: 7, ts: 5_000, tsNs: 2_000 }),
    chunk('SSL_read', 'HTTP/1.1 204 No Content\r\n\r\n', { conn: '0x4', id: 8, ts: 5_000, tsNs: 2_100 }),
  ]);
  assert.deepEqual(batch.exchanges.map((e) => e.label), ['GET https://h/a', 'GET https://h/b']);
});

test('two exchanges on one connection stay in order, and a second connection stays apart', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '0x1', tsNs: 1 }),
    chunk('SSL_write', 'GET /b HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '0x2', tsNs: 2 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA', { conn: '0x1', tsNs: 3 }),
    chunk('SSL_write', 'POST /c HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\nZ', { conn: '0x1', tsNs: 4 }),
    chunk('SSL_read', 'HTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\nB', { conn: '0x2', tsNs: 5 }),
    chunk('SSL_read', 'HTTP/1.1 204 No Content\r\n\r\n', { conn: '0x1', tsNs: 6 }),
  ]);
  const one = out.exchanges.filter((e) => e.conn === '0x1');
  const two = out.exchanges.filter((e) => e.conn === '0x2');
  assert.deepEqual(one.map((e) => e.label), ['GET https://h/a', 'POST https://h/c']);
  assert.deepEqual(one.map((e) => e.status), ['200', '204']);
  assert.equal(one[0].response?.bodyText, 'A');
  assert.equal(one[1].request?.bodyText, 'Z');
  assert.equal(one[1].response?.bodyBytes, 0);
  assert.equal(two.length, 1);
  assert.equal(two[0].label, 'GET https://h/b');
  assert.equal(two[0].status, '201');
});

test('HEAD does not swallow the next response, even when Content-Length is set', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'HEAD /b HTTP/1.1\r\nHost: h\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n', { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 2);
  assert.equal(out.exchanges[0].request?.startLine.startsWith('HEAD '), true);
  assert.equal(out.exchanges[0].response?.bodyBytes, 0);
  assert.equal(out.exchanges[0].response?.complete, true);
  assert.equal(out.exchanges[1].status, '204');
});

test('a truncated capture stops the stream and does not glue the next request onto it', () => {
  seq = 1;
  const first = 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n';
  const cut = Buffer.from('POST /secret HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nABCD', 'latin1');
  const out = assembleHttpExchanges([
    chunk('SSL_write', first, { id: 1, tsNs: 1 }),
    chunk('SSL_write', cut.subarray(0, 8), { id: 2, tsNs: 2, inl: cut.length }),
    chunk('SSL_write', 'GET /after HTTP/1.1\r\nHost: h\r\n\r\n', { id: 3, tsNs: 3 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', { id: 4, tsNs: 4 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].label, 'GET https://h/a');
  assert.match(out.exchanges[0].note ?? '', /#2/);
  assert.equal(out.exchanges[0].captureIds.includes(3), false);
});

function h2Frame(type: number, flags: number, stream: number, payload: Buffer): Buffer {
  const h = Buffer.alloc(9 + payload.length);
  h.writeUIntBE(payload.length, 0, 3);
  h[3] = type;
  h[4] = flags;
  h.writeUInt32BE(stream & 0x7fffffff, 5);
  payload.copy(h, 9);
  return h;
}

test('HTTP/2 streams split across SSL records become whole requests, paired by stream id', () => {
  seq = 1;
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
  const settings = h2Frame(4, 0, 0, Buffer.alloc(0));
  const authority = Buffer.from('418cf1e3c2e5f23a6ba0ab90f4ff', 'hex');
  const postHeaders = Buffer.concat([
    Buffer.from('8387', 'hex'),
    Buffer.from([0x44, 0x08]), Buffer.from('/v1/feed'),
    authority,
  ]);
  const post = h2Frame(1, 0x4, 1, postHeaders);
  const postBody = h2Frame(0, 0x1, 1, Buffer.from('a=1&b=2'));
  // Stream 3 reuses the dynamic-table :authority from stream 1 (index 62).
  const getHeaders = Buffer.concat([
    Buffer.from('8287be', 'hex'),
    Buffer.from([0x44, 0x07]), Buffer.from('/health'),
  ]);
  const get = h2Frame(1, 0x5, 3, getHeaders);
  const client = Buffer.concat([preface, settings, post, postBody, get]);
  const cut = 40;
  const gz = zlib.gzipSync(Buffer.from('{"ok":1}'));
  const res1Headers = Buffer.concat([
    Buffer.from([0x48, 0x03]), Buffer.from('201'),
    Buffer.from([0x40, 0x10]), Buffer.from('content-encoding'),
    Buffer.from([0x04]), Buffer.from('gzip'),
  ]);
  const server = Buffer.concat([
    settings,
    h2Frame(1, 0x5, 3, Buffer.from([0x88])),
    h2Frame(1, 0x4, 1, res1Headers),
    h2Frame(0, 0x1, 1, gz),
  ]);
  const out = assembleHttpExchanges([
    chunk('SSL_write', client.subarray(0, cut), { tsNs: 1 }),
    chunk('SSL_write', client.subarray(cut), { tsNs: 2 }),
    chunk('SSL_read', server, { tsNs: 3 }),
  ]);
  assert.equal(out.http2, 1);
  assert.equal(out.http2Idle, 0);
  assert.equal(out.exchanges.length, 2);
  const [first, second] = out.exchanges;
  assert.equal(first.label, 'POST https://www.example.com/v1/feed');
  assert.equal(first.status, '201');
  assert.equal(first.request?.bodyText, 'a=1&b=2');
  assert.equal(first.request?.complete, true);
  assert.equal(first.response?.bodyText, '{"ok":1}');
  assert.equal(first.response?.decoded, true);
  assert.equal(second.label, 'GET https://www.example.com/health');
  assert.equal(second.status, '200');
  assert.equal(second.request?.complete, true);
  assert.equal(second.response?.bodyBytes, 0);
  // 每条流锚在自己的 HEADERS 记录上：POST 的头部跨了记录 1→2，GET 整条在记录 2 里。
  assert.equal(first.seq, 1);
  assert.equal(first.tsNs, 1);
  assert.equal(second.seq, 2);
  assert.equal(second.tsNs, 2);
  assert.equal(out.consumedIds.length, 0);
});

test('an HTTP/2 connection that has not sent a request does not stay as raw frames', () => {
  seq = 1;
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
  const settings = Buffer.alloc(9);
  settings[3] = 4;
  const out = assembleHttpExchanges([
    chunk('SSL_write', Buffer.concat([preface, settings]), { id: 7, tsNs: 1 }),
  ]);
  assert.equal(out.http2, 1);
  assert.equal(out.http2Idle, 1);
  assert.equal(out.exchanges.length, 0);
  assert.deepEqual(out.consumedIds, [7]);
});

test('an HTTP/2 GOAWAY is not a request', () => {
  seq = 1;
  const goaway = Buffer.from('0000080700000000000000001300000000', 'hex');
  const out = assembleHttpExchanges([
    chunk('SSL_read', goaway, { id: 528, tsNs: 1 }),
  ]);
  assert.equal(out.exchanges.length, 0);
  assert.deepEqual(out.consumedIds, [528]);
});

test('HTTP/2 preface is counted and not turned into a fake HTTP/1 exchange', () => {
  seq = 1;
  const preface = 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n';
  const out = assembleHttpExchanges([
    chunk('SSL_write', preface + '\x00\x00\x00\x04', { tsNs: 1 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nZ', { tsNs: 2 }),
  ]);
  assert.equal(out.http2, 1);
  assert.equal(out.exchanges.length, 0);
});

test('records without an SSL pointer are counted and not paired', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /a HTTP/1.1\r\nHost: h\r\n\r\n', { conn: '', tsNs: 1 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', { conn: '', tsNs: 2 }),
  ]);
  assert.equal(out.noConn, 2);
  assert.equal(out.exchanges.length, 0);
});

test('deflate response body is inflated', () => {
  seq = 1;
  const raw = Buffer.from('hello-deflate');
  const z = zlib.deflateSync(raw);
  const resp = Buffer.concat([
    Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: ${z.length}\r\n\r\n`),
    z,
  ]);
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /d HTTP/1.1\r\nHost: h\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', resp, { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges[0].response?.bodyText, 'hello-deflate');
  assert.equal(out.exchanges[0].response?.decoded, true);
});

test('#7: truncated gzip response performs best-effort streaming decompression instead of empty bodyText', () => {
  seq = 1;
  const fullJson = JSON.stringify({ ok: true, items: Array.from({ length: 80 }, (_, i) => `item-${i}-payload`) });
  const gz = zlib.gzipSync(Buffer.from(fullJson));
  // Simulate an SSL_read capture truncation cutting off the tail of the gzip stream.
  const partialGz = gz.subarray(0, Math.max(40, Math.floor(gz.length * 0.65)));
  const resp = Buffer.concat([
    Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${gz.length}\r\n\r\n`),
    partialGz,
  ]);
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /api/list HTTP/1.1\r\nHost: api.example.com\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', resp, { inl: resp.length + 512, tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  const res = out.exchanges[0].response!;
  assert.equal(res.complete, false);
  assert.equal(res.decoded, true);
  assert.equal(res.binary, false);
  assert.match(res.bodyText, /\{"ok":true,"items":\["item-0-payload"/);
  assert.match(res.note ?? '', /流式解压/);
});

test('#7: unmatched SSL_read response is explicitly labeled instead of posing as a request startLine', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK', { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].request, null);
  assert.equal(out.exchanges[0].label, '(unmatched response) HTTP/1.1 200 OK');
  assert.equal(out.exchanges[0].status, '200');
  assert.match(out.exchanges[0].note ?? '', /未捕获到配对请求/);
});

test('truncated chunked + gzip CJK response strips chunk framing and trims partial UTF-8 tail', () => {
  seq = 1;
  const fullJson = JSON.stringify({ code: 2000, msg: '茅台社区动态列表', items: Array.from({ length: 40 }, (_, i) => `社区内容第${i}条测试数据`) });
  const gz = zlib.gzipSync(Buffer.from(fullJson, 'utf8'));
  const chunk1 = gz.subarray(0, 60);
  const chunk2 = gz.subarray(60);
  // Build valid chunked framing, then truncate mid-way inside chunk2 so both framing and UTF-8 tail are cut.
  const chunked = Buffer.concat([
    Buffer.from(`${chunk1.length.toString(16)}\r\n`),
    chunk1,
    Buffer.from('\r\n'),
    Buffer.from(`${chunk2.length.toString(16)}\r\n`),
    chunk2.subarray(0, Math.max(20, Math.floor(chunk2.length * 0.5))),
  ]);
  const resp = Buffer.concat([
    Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n'),
    chunked,
  ]);
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'POST /xhr/front/user/community/index HTTP/1.1\r\nHost: app.example.com\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', resp, { inl: resp.length + 512, tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  const res = out.exchanges[0].response!;
  assert.equal(out.exchanges[0].status, '200');
  assert.equal(res.complete, false);
  assert.equal(res.decoded, true);
  assert.equal(res.binary, false);
  assert.match(res.bodyText, /茅台社区动态列表/);
});

test('empty 0-byte chunked gzip response does not emit bogus gzip decode failure', () => {
  seq = 1;
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /popup HTTP/1.1\r\nHost: app.example.com\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n0\r\n\r\n', { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  const res = out.exchanges[0].response!;
  assert.equal(res.complete, true);
  assert.equal(res.bodyBytes, 0);
  assert.equal(res.binary, false);
  assert.equal(res.note, undefined);
});

test('bad chunked tail after a valid chunk preserves response status, headers, and earlier chunk bytes', () => {
  seq = 1;
  const resp = 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Req: abc\r\n\r\n5\r\nhello\r\nZZZZ\r\n';
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'POST /floating HTTP/1.1\r\nHost: app.example.com\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', resp, { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].status, '200');
  const res = out.exchanges[0].response!;
  assert.equal(res.complete, false);
  assert.equal(res.bodyText, 'hello');
  assert.match(res.note ?? '', /分块格式不对/);
});

test('stacked Content-Encoding values are decoded in reverse order', () => {
  seq = 1;
  const plain = Buffer.from('{"stacked":true}');
  const encoded = zlib.brotliCompressSync(zlib.gzipSync(plain));
  const resp = Buffer.concat([
    Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\nContent-Length: ${encoded.length}\r\n\r\n`),
    encoded,
  ]);
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /stacked HTTP/1.1\r\nHost: h\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', resp, { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].response?.decoded, true);
  assert.equal(out.exchanges[0].response?.bodyText, '{"stacked":true}');
});

test('informational 1xx responses do not shift request/response pairing', () => {
  seq = 1;
  const resp = Buffer.from('HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok');
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\nZ', { tsNs: 1 }),
    chunk('SSL_read', resp, { tsNs: 2 }),
  ]);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].status, '200');
  assert.equal(out.exchanges[0].response?.bodyText, 'ok');
});

test('decompression bombs are rejected instead of inflating without bound', () => {
  seq = 1;
  const bomb = zlib.gzipSync(Buffer.alloc(HTTP_DECODE_MAX_BYTES + 4096, 0x41));
  const resp = Buffer.concat([
    Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${bomb.length}\r\n\r\n`),
    bomb,
  ]);
  const started = Date.now();
  const out = assembleHttpExchanges([
    chunk('SSL_write', 'GET /bomb HTTP/1.1\r\nHost: h\r\n\r\n', { tsNs: 1 }),
    chunk('SSL_read', resp, { tsNs: 2 }),
  ]);
  assert.ok(Date.now() - started < 10000);
  assert.equal(out.exchanges.length, 1);
  assert.equal(out.exchanges[0].response?.decoded, false);
  assert.ok((out.exchanges[0].response?.bodyText ?? '').length < 1024);
});
