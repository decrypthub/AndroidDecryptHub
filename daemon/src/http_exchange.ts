// http_exchange.ts — pair TLS plaintext into whole HTTP requests.
//
// SSL_read and SSL_write are byte streams, one record per call. The agent stamps the SSL*
// on each record (`conn`). This module concatenates one connection's writes and reads
// separately. HTTP/1.1 is split on Content-Length or chunked and paired in order.
// HTTP/2 (client preface) is framed and HPACK-decoded, then paired by stream id.
// gzip / deflate / br are decoded here. Records with no conn cannot be joined.
//
// Pure: no daemon state. Callers filter the capture store and pass the records in.
import zlib from 'node:zlib';
import { parseHttp2, type Http2FrameSpan, type Http2Message } from './http2.ts';

const TEXT_CAP = 65_536;
const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
const REQUEST_LINE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT) (\S+) HTTP\/(?:1\.[01]|2)$/;
const STATUS_LINE = /^HTTP\/(?:1\.[01]|2) (\d{3})(?: |$)/;

export const HTTP_EXCHANGE_CAVEAT =
  'On each SSL* connection, SSL_write (sent) and SSL_read (received) byte streams are reassembled chronologically. ' +
  'HTTP/1.1 messages are split by Content-Length or chunked framing and paired in order; HTTP/2 frames are reassembled per stream. ' +
  'gzip, deflate, and br bodies are decoded here. Records without an SSL* conn pointer cannot be joined.';

export interface TlsChunk {
  id: number;
  sessionId: string;
  func: string;
  hex: string;
  /** Byte length of the original call. The hex may be shorter when the capture cap cut it. */
  inl: number;
  tsNs: number;
  ts?: number;
  /** SSL* as printed by the agent (`0x…`). Empty when this build did not stamp one. */
  conn?: string;
}

export interface HttpPart {
  startLine: string;
  headerText: string;
  bodyText: string;
  bodyBytes: number;
  binary: boolean;
  complete: boolean;
  textTruncated: boolean;
  /** Present when the body is not text. Capped; `bodyBytes` is the full length. */
  bodyHex?: string;
  contentEncoding?: string;
  decoded: boolean;
  interimStatuses?: number[];
  note?: string;
}

export interface HttpExchange {
  id: string;
  /**
   * The capture record that carried this exchange's first parsed byte (the request line, or the
   * response when only that side parsed) - the same numbering the crypto and system lists print
   * as `#id`, so the network row shows it as 序号. Requests are not separate captures; this is
   * the closest stable identity. It is stable while the connection's earlier records stay in the
   * store: once the memory ring evicts them the row itself disappears.
   */
  seq: number;
  sessionId: string;
  conn: string;
  label: string;
  status: string;
  /** Time of that same record, not of the connection's first write. */
  ts: number;
  tsNs: number;
  captureIds: number[];
  request: HttpPart | null;
  response: HttpPart | null;
  note?: string;
}

export interface HttpAssembly {
  exchanges: HttpExchange[];
  /** TLS records that carried no SSL*. */
  noConn: number;
  /** Connections whose client bytes are an HTTP/2 preface. */
  http2: number;
  /** HTTP/2 connections that did not contain a request or a response yet. */
  http2Idle: number;
  /**
   * Records the network list must not show as its own row even though no exchange names them:
   * a connection with no parsable message at all, a half-written message, or a tail chunk that
   * belongs to a parsed connection but to no single request. Together with each exchange's
   * captureIds this covers every record of a connection the assembler looked at.
   */
  consumedIds: number[];
  caveat: string;
}

interface RawMsg {
  /** Offset of this message's first byte in the direction buffer it was parsed from. */
  at: number;
  /** Exclusive end offset of this message in that buffer. */
  end: number;
  startLine: string;
  headerText: string;
  headers: Map<string, string>;
  body: Buffer;
  complete: boolean;
  note?: string;
  method?: string;
  status?: number;
  interimStatuses?: number[];
}

/** Where one SSL record's plaintext sits inside the concatenated direction buffer. */
interface ChunkSpan {
  /** Inclusive start offset in the direction buffer. */
  at: number;
  /** Exclusive end offset in the direction buffer. */
  end: number;
  id: number;
  ts: number;
  tsNs: number;
}

interface BuiltSide {
  buf: Buffer;
  ids: number[];
  /** One entry per accepted record, in buffer order. Maps a byte offset back to its record. */
  spans: ChunkSpan[];
  hole: string | null;
  ts: number;
  tsNs: number;
}

function hexBytes(hex: string): Buffer | null {
  if (!hex || hex.length % 2) return null;
  return Buffer.from(hex, 'hex');
}

function headerValue(headers: Map<string, string>, name: string): string {
  return headers.get(name) ?? '';
}

function parseHeaderBlock(buf: Buffer, at: number):
  { startLine: string; headerText: string; headers: Map<string, string>; next: number } | 'need' | 'bad' {
  const end = buf.indexOf('\r\n\r\n', at);
  if (end < 0) return 'need';
  const raw = buf.subarray(at, end).toString('latin1');
  const lines = raw.split('\r\n');
  if (!lines[0]) return 'bad';
  const headers = new Map<string, string>();
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    const prev = headers.get(key);
    headers.set(key, prev ? `${prev}, ${value}` : value);
  }
  return { startLine: lines[0], headerText: lines.slice(1).join('\n'), headers, next: end + 4 };
}

function readChunked(buf: Buffer, at: number): { body: Buffer; end: number; complete: boolean; note?: string } {
  const parts: Buffer[] = [];
  let i = at;
  for (;;) {
    const lineEnd = buf.indexOf('\r\n', i);
    if (lineEnd < 0) return { body: Buffer.concat(parts), end: buf.length, complete: false, note: '正文还不完整' };
    const sizeHex = buf.subarray(i, lineEnd).toString('latin1').split(';')[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
      return { body: Buffer.concat(parts), end: buf.length, complete: false, note: '正文分块格式不对' };
    }
    const size = Number.parseInt(sizeHex, 16);
    const dataAt = lineEnd + 2;
    if (size === 0) {
      if (buf.length < dataAt + 2) return { body: Buffer.concat(parts), end: buf.length, complete: true };
      if (buf[dataAt] === 0x0d && buf[dataAt + 1] === 0x0a) return { body: Buffer.concat(parts), end: dataAt + 2, complete: true };
      const trailer = buf.indexOf('\r\n\r\n', dataAt);
      if (trailer < 0) return { body: Buffer.concat(parts), end: buf.length, complete: true };
      return { body: Buffer.concat(parts), end: trailer + 4, complete: true };
    }
    const dataEnd = dataAt + size;
    if (buf.length < dataEnd + 2) {
      if (buf.length > dataAt) parts.push(buf.subarray(dataAt, Math.min(buf.length, dataEnd)));
      return { body: Buffer.concat(parts), end: buf.length, complete: false, note: '正文还不完整' };
    }
    if (buf[dataEnd] !== 0x0d || buf[dataEnd + 1] !== 0x0a) {
      return { body: Buffer.concat(parts), end: buf.length, complete: false, note: '正文分块格式不对' };
    }
    parts.push(buf.subarray(dataAt, dataEnd));
    i = dataEnd + 2;
  }
}

function takeBody(buf: Buffer, at: number, headers: Map<string, string>, kind: 'request' | 'response', method: string | undefined, status: number | undefined):
  { body: Buffer; end: number; complete: boolean; note?: string } | 'need' | 'bad' {
  if (kind === 'response' && status != null && ((status >= 100 && status < 200) || status === 204 || status === 304)) {
    return { body: Buffer.alloc(0), end: at, complete: true };
  }
  if (kind === 'response' && method === 'HEAD') return { body: Buffer.alloc(0), end: at, complete: true };
  const te = headerValue(headers, 'transfer-encoding').toLowerCase();
  if (te.split(',').some((part) => part.trim() === 'chunked')) {
    return readChunked(buf, at);
  }
  const cl = headerValue(headers, 'content-length').split(',')[0].trim();
  if (cl) {
    if (!/^\d+$/.test(cl)) return 'bad';
    const n = Number(cl);
    if (buf.length < at + n) return 'need';
    return { body: buf.subarray(at, at + n), end: at + n, complete: true };
  }
  if (kind === 'request') return { body: Buffer.alloc(0), end: at, complete: true };
  return {
    body: buf.subarray(at),
    end: buf.length,
    complete: false,
    note: '响应没有 Content-Length 或 chunked，正文要等到这条连接结束',
  };
}

function parseSide(buf: Buffer, kind: 'request' | 'response', methods: (string | undefined)[]): { messages: RawMsg[]; note?: string } {
  const messages: RawMsg[] = [];
  let at = 0;
  let pendingInterim: { at: number; statuses: number[] } | null = null;
  while (at < buf.length && messages.length < 500) {
    const head = parseHeaderBlock(buf, at);
    if (head === 'need') {
      return { messages, note: messages.length ? '下一条的头部还不完整' : undefined };
    }
    if (head === 'bad') return { messages, note: '头部无法解析' };
    const ok = kind === 'request' ? REQUEST_LINE.test(head.startLine) : STATUS_LINE.test(head.startLine);
    if (!ok) return { messages, note: messages.length ? '后面的字节不是下一条 HTTP/1.1' : undefined };
    const method = kind === 'request' ? head.startLine.slice(0, head.startLine.indexOf(' ')).toUpperCase() : methods[messages.length];
    const status = kind === 'response' ? Number(head.startLine.split(' ')[1]) : undefined;
    const body = takeBody(buf, head.next, head.headers, kind, method, status);
    if (body === 'bad') return { messages, note: '正文分块格式不对' };
    if (body === 'need') {
      const startAt = pendingInterim ? pendingInterim.at : at;
      const interimNote = pendingInterim ? `收到中间响应 ${pendingInterim.statuses.join('/')}` : '';
      const combinedNote = [interimNote, '正文还不完整'].filter(Boolean).join('；');
      messages.push({
        at: startAt, end: buf.length,
        startLine: head.startLine, headerText: head.headerText, headers: head.headers,
        body: buf.subarray(head.next), complete: false, note: combinedNote, method, status,
        ...(pendingInterim ? { interimStatuses: pendingInterim.statuses } : {}),
      });
      return { messages };
    }
    // Interim 1xx responses (100 Continue, 102, 103 Early Hints — excluding 101 Switching Protocols)
    // precede the final response for the SAME request and must not consume a separate pairing slot.
    if (kind === 'response' && status !== undefined && status >= 100 && status < 200 && status !== 101) {
      if (!pendingInterim) pendingInterim = { at, statuses: [status] };
      else pendingInterim.statuses.push(status);
      at = body.end;
      continue;
    }
    const startAt = pendingInterim ? pendingInterim.at : at;
    const interimNote = pendingInterim ? `收到中间响应 ${pendingInterim.statuses.join('/')}` : '';
    const combinedNote = [interimNote, body.note].filter(Boolean).join('；') || undefined;
    messages.push({
      at: startAt, end: body.end,
      startLine: head.startLine, headerText: head.headerText, headers: head.headers,
      body: body.body, complete: body.complete, note: combinedNote, method, status,
      ...(pendingInterim ? { interimStatuses: pendingInterim.statuses } : {}),
    });
    pendingInterim = null;
    at = body.end;
    if (!body.complete) return { messages };
  }
  return { messages };
}

function decodeBody(body: Buffer, encoding: string, complete = true): { body: Buffer; decoded: boolean; note?: string } {
  const steps = encoding.split(',').map((s) => s.trim().toLowerCase()).filter((s) => s && s !== 'identity');
  if (!steps.length || !body.length) return { body, decoded: false };
  if (!complete) {
    // Best-effort streaming prefix decompression for truncated gzip/deflate/br responses so
    // an SSL_read capture cap does not turn an entire compressed JSON response into empty bodyText.
    let cur = body;
    let anyDecoded = false;
    for (const step of steps) {
      try {
        if (step === 'gzip' || step === 'x-gzip') {
          cur = zlib.gunzipSync(cur, { finishFlush: zlib.constants.Z_SYNC_FLUSH });
          anyDecoded = true;
        } else if (step === 'deflate') {
          try { cur = zlib.inflateSync(cur, { finishFlush: zlib.constants.Z_SYNC_FLUSH }); }
          catch { cur = zlib.inflateRawSync(cur, { finishFlush: zlib.constants.Z_SYNC_FLUSH }); }
          anyDecoded = true;
        } else if (step === 'br') {
          cur = zlib.brotliDecompressSync(cur, { finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH });
          anyDecoded = true;
        } else {
          return { body: cur, decoded: anyDecoded, note: '正文还不完整，先不解压' };
        }
      } catch {
        return { body: cur, decoded: anyDecoded, note: anyDecoded ? '正文还不完整，已流式解压可用前缀' : '正文还不完整，先不解压' };
      }
    }
    if (anyDecoded && cur.length > 0) {
      return { body: cur, decoded: true, note: '正文还不完整，已流式解压可用前缀' };
    }
    return { body, decoded: false, note: '正文还不完整，先不解压' };
  }
  let cur = body;
  for (const step of steps) {
    try {
      if (step === 'gzip' || step === 'x-gzip') cur = zlib.gunzipSync(cur);
      else if (step === 'deflate') {
        try { cur = zlib.inflateSync(cur); }
        catch { cur = zlib.inflateRawSync(cur); }
      } else if (step === 'br') cur = zlib.brotliDecompressSync(cur);
      else return { body: cur, decoded: false, note: `未解的 Content-Encoding: ${step}` };
    } catch {
      return { body: cur, decoded: false, note: `${step} 解开失败` };
    }
  }
  return { body: cur, decoded: steps.length > 0 };
}

function trimTrailingIncompleteUtf8(buf: Buffer): Buffer {
  // Trim 1..3 trailing bytes only when they form an incomplete multi-byte UTF-8 sequence
  // (common when streaming gzip decompression or TEXT_CAP slices inside a CJK character).
  const len = buf.length;
  for (let back = 1; back <= 3 && back <= len; back++) {
    const b = buf[len - back];
    if ((b & 0xc0) === 0x80) continue; // continuation byte
    let need = 0;
    if ((b & 0xe0) === 0xc0) need = 2;
    else if ((b & 0xf0) === 0xe0) need = 3;
    else if ((b & 0xf8) === 0xf0) need = 4;
    if (need > back) return buf.subarray(0, len - back);
    break;
  }
  return buf;
}

function asText(body: Buffer, allowTrailingPartialUtf8 = false): { text: string; binary: boolean; textTruncated: boolean } {
  const truncatedByCap = body.length > TEXT_CAP;
  const cut = body.subarray(0, TEXT_CAP);
  if (cut.includes(0)) return { text: '', binary: true, textTruncated: truncatedByCap };
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(cut);
    return { text, binary: false, textTruncated: truncatedByCap };
  } catch {
    if (allowTrailingPartialUtf8 || truncatedByCap) {
      const trimmed = trimTrailingIncompleteUtf8(cut);
      if (trimmed.length > 0 && trimmed.length < cut.length) {
        try {
          const text = new TextDecoder('utf-8', { fatal: true }).decode(trimmed);
          return { text, binary: false, textTruncated: true };
        } catch { /* fall through to binary */ }
      }
    }
    return { text: '', binary: true, textTruncated: truncatedByCap };
  }
}

function toPart(msg: RawMsg): HttpPart {
  const encoding = headerValue(msg.headers, 'content-encoding');
  const decoded = encoding
    ? decodeBody(msg.body, encoding, msg.complete)
    : { body: msg.body, decoded: false };
  const text = asText(decoded.body, !msg.complete);
  const hexCap = 4096;
  const bodyHex = text.binary && decoded.body.length ? decoded.body.subarray(0, hexCap).toString('hex') : '';
  const notes = [
    msg.note, decoded.note,
    text.textTruncated ? `正文只返回前 ${TEXT_CAP} 字符` : '',
    bodyHex && decoded.body.length > hexCap ? `二进制正文只展示前 ${hexCap} 字节` : '',
  ].filter(Boolean);
  return {
    startLine: msg.startLine,
    headerText: msg.headerText,
    bodyText: text.text,
    bodyBytes: decoded.body.length,
    binary: text.binary,
    complete: msg.complete,
    textTruncated: text.textTruncated,
    ...(bodyHex ? { bodyHex } : {}),
    ...(encoding ? { contentEncoding: encoding } : {}),
    decoded: decoded.decoded,
    ...(msg.interimStatuses?.length ? { interimStatuses: msg.interimStatuses } : {}),
    ...(notes.length ? { note: notes.join('；') } : {}),
  };
}

function requestLabel(startLine: string, headerText: string): string {
  const m = startLine.match(REQUEST_LINE);
  if (!m) return startLine;
  const method = m[1].toUpperCase();
  const target = m[2];
  if (/^https?:\/\//i.test(target)) return `${method} ${target}`;
  const host = headerText.match(/^(?:host|:authority):\s*(\S+)/im)?.[1] ?? '';
  const scheme = /:scheme:\s*http$/im.test(headerText) ? 'http' : 'https';
  if (host && target.startsWith('/')) return `${method} ${scheme}://${host}${target}`;
  return `${method} ${target}`;
}

function isH2(buf: Buffer): boolean {
  if (!buf.length) return false;
  if (buf.length >= H2_PREFACE.length) return buf.subarray(0, H2_PREFACE.length).equals(H2_PREFACE);
  return H2_PREFACE.subarray(0, buf.length).equals(buf);
}

function buildSide(chunks: TlsChunk[], func: string): BuiltSide {
  const mine = chunks.filter((c) => c.func === func);
  const parts: Buffer[] = [];
  const ids: number[] = [];
  const spans: ChunkSpan[] = [];
  let cursor = 0;
  let hole: string | null = null;
  let ts = mine.length ? (mine[0].ts ?? Math.floor(mine[0].tsNs / 1e6)) : 0;
  let tsNs = mine.length ? mine[0].tsNs : 0;
  for (const c of mine) {
    const bytes = hexBytes(c.hex);
    if (!bytes) {
      hole = `捕获 #${c.id} 的明文不是完整的十六进制，这条连接后面的字节不再拼进去`;
      break;
    }
    parts.push(bytes);
    ids.push(c.id);
    spans.push({
      at: cursor, end: cursor + bytes.length, id: c.id,
      ts: c.ts ?? Math.floor(c.tsNs / 1e6), tsNs: c.tsNs,
    });
    cursor += bytes.length;
    const at = c.ts ?? Math.floor(c.tsNs / 1e6);
    if (at && (ts === 0 || at < ts)) ts = at;
    if (c.tsNs && (tsNs === 0 || c.tsNs < tsNs)) tsNs = c.tsNs;
    const stored = bytes.length;
    const inl = c.inl > 0 ? c.inl : stored;
    if (stored < inl) {
      hole = `捕获 #${c.id} 只记下 ${stored}/${inl} 字节，这条连接后面的字节不再拼进去`;
      break;
    }
  }
  return { buf: Buffer.concat(parts), ids, spans, hole, ts, tsNs };
}

/** The record whose plaintext contains `off`. Falls back to the nearest end so a message that
 *  starts on a boundary still resolves to a real record instead of 0. */
function spanAt(spans: ChunkSpan[], off: number): ChunkSpan | null {
  if (!spans.length) return null;
  let lo = 0, hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const span = spans[mid];
    if (off < span.at) hi = mid - 1;
    else if (off >= span.end) lo = mid + 1;
    else return span;
  }
  return off >= spans[spans.length - 1].end ? spans[spans.length - 1] : spans[0];
}

/** Ids of the records whose plaintext overlaps one parsed message. */
function idsFor(spans: ChunkSpan[], msg: RawMsg | undefined): number[] {
  if (!msg || !spans.length) return [];
  let lo = 0, hi = spans.length - 1, start = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (spans[mid].end > msg.at) { start = mid; hi = mid - 1; } else lo = mid + 1;
  }
  if (start < 0) return [];
  const out: number[] = [];
  for (let i = start; i < spans.length && spans[i].at < msg.end; i++) out.push(spans[i].id);
  return out;
}

/** Ids of the records whose plaintext overlaps any of the given byte spans `[at, end)`. */
function idsForSpans(spans: ChunkSpan[], ranges: ReadonlyArray<Http2FrameSpan>): number[] {
  if (!ranges.length || !spans.length) return [];
  const seen = new Set<number>();
  for (const r of ranges) {
    if (r.end <= r.at) continue;
    let lo = 0, hi = spans.length - 1, start = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (spans[mid].end > r.at) { start = mid; hi = mid - 1; } else lo = mid + 1;
    }
    if (start < 0) continue;
    for (let i = start; i < spans.length && spans[i].at < r.end; i++) seen.add(spans[i].id);
  }
  return [...seen];
}

function startsH2PrefaceAt(chunks: TlsChunk[], startIdx: number): boolean {
  const first = chunks[startIdx];
  if (first.func !== 'SSL_write') return false;
  const b0 = hexBytes(first.hex);
  if (!b0 || !b0.length) return false;
  if (b0.length >= H2_PREFACE.length) {
    return b0.subarray(0, H2_PREFACE.length).equals(H2_PREFACE);
  }
  if (!H2_PREFACE.subarray(0, b0.length).equals(b0)) return false;
  // Reassemble across immediately following SSL_write chunks in case the 24-byte preface was split.
  const parts: Buffer[] = [b0];
  let total = b0.length;
  for (let j = startIdx + 1; j < chunks.length && total < H2_PREFACE.length; j++) {
    if (chunks[j].func !== 'SSL_write') continue;
    const bj = hexBytes(chunks[j].hex);
    if (!bj) break;
    parts.push(bj);
    total += bj.length;
  }
  const combined = Buffer.concat(parts);
  return combined.length >= H2_PREFACE.length && combined.subarray(0, H2_PREFACE.length).equals(H2_PREFACE);
}

function startsHttp1RequestLine(bytes: Buffer): boolean {
  const lineEnd = bytes.indexOf('\r\n');
  if (lineEnd <= 0 || lineEnd > 8192) return false;
  return REQUEST_LINE.test(bytes.subarray(0, lineEnd).toString('latin1'));
}

/**
 * Split a chronologically sorted `SSL*` chunk stream into sequential connection epochs when allocator
 * pointer reuse attaches a new TLS connection to the same `SSL*` address:
 *  - A new HTTP/2 client preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) appearing after prior writes or a hole.
 *  - An HTTP/1.1 request line appearing on `SSL_write` after an HTTP/2 epoch (cannot occur on one H2 conn).
 */
function splitConnEpochs(chunks: TlsChunk[]): TlsChunk[][] {
  const epochs: TlsChunk[][] = [];
  let current: TlsChunk[] = [];
  let seenWrite = false;
  let inH2 = false;
  let hadHole = false;

  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i];
    if (c.func === 'SSL_write') {
      const bytes = hexBytes(c.hex);
      const isPreface = startsH2PrefaceAt(chunks, i);
      const isH1AfterH2 = inH2 && bytes !== null && startsHttp1RequestLine(bytes);
      if (current.length > 0 && ((isPreface && (seenWrite || hadHole)) || isH1AfterH2)) {
        epochs.push(current);
        current = [];
        seenWrite = false;
        inH2 = false;
        hadHole = false;
      }
      if (!seenWrite) inH2 = isPreface;
      seenWrite = true;
      if (!bytes || (c.inl > 0 && bytes.length < c.inl)) hadHole = true;
    } else if (c.func === 'SSL_read') {
      const bytes = hexBytes(c.hex);
      if (!bytes || (c.inl > 0 && bytes.length < c.inl)) hadHole = true;
    }
    current.push(c);
  }
  if (current.length > 0) epochs.push(current);
  return epochs;
}

function hasConn(conn: string | undefined): conn is string {
  return !!conn && conn !== '0' && conn !== '0x0' && conn !== '0x';
}

function rawFromHttp2(msg: Http2Message): RawMsg {
  return {
    // HTTP/2 frames of many streams interleave in one buffer, so a message has no contiguous
    // byte range: only `at` (its HEADERS frame) is meaningful. `end` stays empty on purpose and
    // must not be handed to idsFor/span math.
    at: msg.at, end: msg.at,
    startLine: msg.startLine,
    headerText: msg.headerText,
    headers: msg.headers,
    body: msg.body,
    complete: msg.complete,
    ...(msg.note ? { note: msg.note } : {}),
    ...(msg.method ? { method: msg.method } : {}),
    ...(msg.status != null ? { status: msg.status } : {}),
  };
}

/**
 * Pair messages that share an SSL*. HTTP/1.1 pairs in order. HTTP/2 pairs by stream id.
 * Order inside one direction is timestamp, then id.
 */
export function assembleHttpExchanges(records: TlsChunk[]): HttpAssembly {
  let noConn = 0;
  let http2 = 0;
  let http2Idle = 0;
  const consumedIds: number[] = [];
  const groups = new Map<string, TlsChunk[]>();
  for (const rec of records) {
    if (rec.func !== 'SSL_read' && rec.func !== 'SSL_write') continue;
    if (!hasConn(rec.conn)) { noConn++; continue; }
    const key = `${rec.sessionId}\n${rec.conn.toLowerCase()}`;
    const list = groups.get(key);
    if (list) list.push(rec);
    else groups.set(key, [rec]);
  }

  const exchanges: HttpExchange[] = [];
  for (const [key, allChunks] of groups) {
    allChunks.sort((a, b) => (a.tsNs - b.tsNs) || (a.id - b.id));
    const [sessionId, conn] = key.split('\n');
    const epochs = splitConnEpochs(allChunks);
    for (let epochIdx = 0; epochIdx < epochs.length; epochIdx++) {
      const chunks = epochs[epochIdx];
      const epochTag = epochIdx > 0 ? `:e${epochIdx}` : '';
      const write = buildSide(chunks, 'SSL_write');
      const read = buildSide(chunks, 'SSL_read');
      if (isH2(write.buf)) {
        http2++;
        const allConnIds = [...write.ids, ...read.ids];
        const reqP = parseHttp2(write.buf, 'client');
        const resP = parseHttp2(read.buf, 'server');
        const byStream = new Map<number, { req?: Http2Message; res?: Http2Message; order: number }>();
        let order = 0;
        for (const msg of reqP.messages) {
          const row = byStream.get(msg.streamId) ?? { order: order++ };
          row.req = msg;
          byStream.set(msg.streamId, row);
        }
        for (const msg of resP.messages) {
          const row = byStream.get(msg.streamId) ?? { order: order++ };
          row.res = msg;
          byStream.set(msg.streamId, row);
        }
        const rows = [...byStream.values()].sort((a, b) => a.order - b.order);
        if (!rows.length) {
          http2Idle++;
          consumedIds.push(...allConnIds);
          continue;
        }
        const hole = [write.hole, read.hole, reqP.note, resP.note].filter(Boolean).join('；');
        const claimed = new Set<number>();
        rows.forEach((row, i) => {
          const req = row.req ? rawFromHttp2(row.req) : undefined;
          const res = row.res ? rawFromHttp2(row.res) : undefined;
          const notes = [i === rows.length - 1 ? hole : ''].filter(Boolean);
          const sid = row.req?.streamId ?? row.res?.streamId ?? i;
          const anchor = (row.req ? spanAt(write.spans, row.req.at) : null)
            ?? (row.res ? spanAt(read.spans, row.res.at) : null)
            ?? write.spans[0] ?? read.spans[0] ?? null;
          const reqIds = row.req?.frameSpans?.length
            ? idsForSpans(write.spans, row.req.frameSpans)
            : (row.req ? (spanAt(write.spans, row.req.at) ? [spanAt(write.spans, row.req.at)!.id] : []) : []);
          const resIds = row.res?.frameSpans?.length
            ? idsForSpans(read.spans, row.res.frameSpans)
            : (row.res ? (spanAt(read.spans, row.res.at) ? [spanAt(read.spans, row.res.at)!.id] : []) : []);
          const ownIds = [...new Set([...reqIds, ...resIds])];
          const captureIds = ownIds.length ? ownIds : (anchor ? [anchor.id] : []);
          for (const id of captureIds) claimed.add(id);
          exchanges.push({
            id: `${sessionId}:${conn}${epochTag}:s${String(sid).padStart(8, '0')}`,
            seq: anchor?.id ?? 0,
            sessionId,
            conn,
            label: req ? requestLabel(req.startLine, req.headerText) : (res?.startLine ?? 'HTTP/2'),
            status: res?.status != null ? String(res.status) : '',
            // HTTP/2 frames interleave on one buffer, so the exchange is anchored to the record
            // that carried its HEADERS rather than to the connection's first write.
            ts: (anchor && anchor.ts) || write.ts || read.ts,
            tsNs: (anchor && anchor.tsNs) || write.tsNs || read.tsNs,
            captureIds,
            request: req ? toPart(req) : null,
            response: res ? toPart(res) : null,
            ...(notes.length ? { note: [...new Set(notes)].join('；') } : {}),
          });
        });
        for (const id of allConnIds) if (!claimed.has(id)) consumedIds.push(id);
        continue;
      }
      const requests = parseSide(write.buf, 'request', []);
      const responses = parseSide(read.buf, 'response', requests.messages.map((m) => m.method));
      if (!requests.messages.length && !responses.messages.length) {
        consumedIds.push(...write.ids, ...read.ids);
        continue;
      }
      const hole = [write.hole, read.hole].filter(Boolean).join('；');
      const n = Math.max(requests.messages.length, responses.messages.length);
      // Records this connection used but no row owns (a half-written message, a tail chunk that
      // precedes the first request) still belong to a parsed HTTP connection. They go to
      // consumedIds so a client can separate "folded into this connection, just not into a row"
      // from "not HTTP at all". The panel no longer renders that count; the API still exposes it.
      const claimed = new Set<number>();
      for (let i = 0; i < n; i++) {
        const req = requests.messages[i];
        const res = responses.messages[i];
        const notes = [
          !req && res ? '未捕获到配对请求（挂钩晚于请求发送或写侧截断）' : '',
          req && !res ? '未捕获到配对响应（连接尚未返回或读侧截断）' : '',
          i === n - 1 ? hole : '',
          i === n - 1 ? requests.note : '',
          i === n - 1 ? responses.note : '',
        ].filter(Boolean);
        // Anchor each exchange to the record that carried its own request line. Previously every
        // exchange on one connection inherited the first write's stamp, so the list could neither
        // order nor number them.
        const anchor = (req ? spanAt(write.spans, req.at) : null)
          ?? (res ? spanAt(read.spans, res.at) : null)
          ?? write.spans[0] ?? read.spans[0] ?? null;
        const ownIds = [...new Set([...idsFor(write.spans, req), ...idsFor(read.spans, res)])];
        const captureIds = ownIds.length ? ownIds : [...write.ids, ...read.ids];
        for (const id of captureIds) claimed.add(id);
        exchanges.push({
          // Padded: the id is a sort tie-break, and an unpadded index orders :10 before :2.
          id: `${sessionId}:${conn}${epochTag}:${String(i).padStart(6, '0')}`,
          seq: anchor?.id ?? 0,
          sessionId,
          conn,
          label: req ? requestLabel(req.startLine, req.headerText) : (res ? `(unmatched response) ${res.startLine}` : 'HTTP'),
          status: res?.status != null ? String(res.status) : '',
          ts: (anchor && anchor.ts) || write.ts || read.ts,
          tsNs: (anchor && anchor.tsNs) || write.tsNs || read.tsNs,
          captureIds,
          request: req ? toPart(req) : null,
          response: res ? toPart(res) : null,
          ...(notes.length ? { note: notes.join('；') } : {}),
        });
      }
      for (const id of [...write.ids, ...read.ids]) if (!claimed.has(id)) consumedIds.push(id);
    }
  }
  // ts is the host wall clock (comparable across sessions, devices and reboots); tsNs is the
  // device's monotonic clock and is only a precision tie-break inside one drain batch.
  exchanges.sort((a, b) => (a.ts - b.ts) || (a.tsNs - b.tsNs) || (a.seq - b.seq) || a.id.localeCompare(b.id));
  return { exchanges, noConn, http2, http2Idle, consumedIds, caveat: HTTP_EXCHANGE_CAVEAT };
}

export interface HttpExchangesViewOptions {
  summary?: boolean;
  includeBodies?: boolean;
  includeHeaders?: boolean;
  limit?: number;
  offset?: number;
  seq?: number;
  host?: string;
  url?: string;
  method?: string;
  status?: string;
  maxBodyChars?: number;
}

export interface HttpPartSummary {
  startLine: string;
  bodyBytes: number;
  binary: boolean;
  complete: boolean;
  textTruncated: boolean;
  contentType?: string;
  contentEncoding?: string;
  decoded: boolean;
  headerText?: string;
  bodyPreview?: string;
  note?: string;
}

function extractHeaderValue(headerText: string, name: string): string | undefined {
  if (!headerText) return undefined;
  const target = name.toLowerCase() + ':';
  for (const line of headerText.split(/\r?\n/)) {
    if (line.toLowerCase().startsWith(target)) return line.slice(target.length).trim();
  }
  return undefined;
}

function parseRequestMeta(part: HttpPart | null): { method?: string; host?: string; url?: string } {
  if (!part) return {};
  const m = part.startLine.match(REQUEST_LINE);
  if (!m) return {};
  const method = m[1].toUpperCase();
  const target = m[2];
  const headerHost = extractHeaderValue(part.headerText, 'host') ?? extractHeaderValue(part.headerText, ':authority');
  if (/^https?:\/\//i.test(target)) {
    let host = headerHost;
    if (!host) {
      try { host = new URL(target).host; } catch { /* ignore malformed URL */ }
    }
    return { method, ...(host ? { host } : {}), url: target };
  }
  const scheme = /:scheme:\s*http$/im.test(part.headerText) ? 'http' : 'https';
  const url = headerHost && target.startsWith('/') ? `${scheme}://${headerHost}${target}` : target;
  return { method, ...(headerHost ? { host: headerHost } : {}), url };
}

function summarizePart(part: HttpPart | null, includeHeaders: boolean): HttpPartSummary | null {
  if (!part) return null;
  const contentType = extractHeaderValue(part.headerText, 'content-type');
  const preview = !part.binary && part.bodyText ? part.bodyText.slice(0, 160) : undefined;
  return {
    startLine: part.startLine,
    bodyBytes: part.bodyBytes,
    binary: part.binary,
    complete: part.complete,
    textTruncated: part.textTruncated,
    ...(contentType ? { contentType } : {}),
    ...(part.contentEncoding ? { contentEncoding: part.contentEncoding } : {}),
    decoded: part.decoded,
    ...(includeHeaders ? { headerText: part.headerText } : {}),
    ...(preview ? { bodyPreview: preview } : {}),
    ...(part.note ? { note: part.note } : {}),
  };
}

function trimPartBody(part: HttpPart | null, maxBodyChars?: number): HttpPart | null {
  if (!part || !maxBodyChars || maxBodyChars <= 0) return part;
  if (part.bodyText.length <= maxBodyChars && (!part.bodyHex || part.bodyHex.length <= maxBodyChars * 2)) return part;
  return {
    ...part,
    bodyText: part.bodyText.length > maxBodyChars ? part.bodyText.slice(0, maxBodyChars) : part.bodyText,
    ...(part.bodyHex && part.bodyHex.length > maxBodyChars * 2 ? { bodyHex: part.bodyHex.slice(0, maxBodyChars * 2) } : {}),
    textTruncated: true,
  };
}

/** Agent-friendly filtered, paginated, and summary-by-default projection over assembled HTTP exchanges. */
export function formatHttpExchangesView(assembly: HttpAssembly, opts: HttpExchangesViewOptions = {}) {
  const total = assembly.exchanges.length;
  const seqFilter = opts.seq !== undefined && Number.isFinite(Number(opts.seq)) ? Number(opts.seq) : null;
  const hostNeedle = opts.host ? String(opts.host).trim().toLowerCase() : '';
  const urlNeedle = opts.url ? String(opts.url).trim().toLowerCase() : '';
  const methodNeedle = opts.method ? String(opts.method).trim().toUpperCase() : '';
  const statusNeedle = opts.status ? String(opts.status).trim() : '';

  const matched = assembly.exchanges.filter((ex) => {
    if (seqFilter !== null && ex.seq !== seqFilter) return false;
    if (methodNeedle) {
      const m = (ex.request?.startLine ?? '').split(/\s+/)[0]?.toUpperCase() ?? '';
      if (m !== methodNeedle) return false;
    }
    if (statusNeedle && !ex.status.startsWith(statusNeedle)) return false;
    if (hostNeedle) {
      const host = (extractHeaderValue(ex.request?.headerText ?? '', 'host') ?? extractHeaderValue(ex.request?.headerText ?? '', ':authority') ?? '').toLowerCase();
      if (!host.includes(hostNeedle) && !ex.label.toLowerCase().includes(hostNeedle)) return false;
    }
    if (urlNeedle) {
      const start = (ex.request?.startLine ?? '').toLowerCase();
      if (!ex.label.toLowerCase().includes(urlNeedle) && !start.includes(urlNeedle)) return false;
    }
    return true;
  });

  const offset = Math.max(0, Math.floor(Number(opts.offset ?? 0) || 0));
  const rawLimit = opts.limit === undefined ? 20 : Math.floor(Number(opts.limit) || 0);
  const limit = Math.max(1, Math.min(100, rawLimit));
  const page = matched.slice(offset, offset + limit);
  const truncated = offset + page.length < matched.length;
  // Default to compact summary unless caller explicitly asks for bodies, summary:false, or drills into a single seq.
  const fullMode = opts.includeBodies === true || opts.summary === false || (seqFilter !== null && opts.summary !== true);
  const includeHeaders = opts.includeHeaders === true;
  const maxBodyChars = opts.maxBodyChars && Number(opts.maxBodyChars) > 0 ? Math.floor(Number(opts.maxBodyChars)) : undefined;

  const exchanges = fullMode
    ? page.map((ex) => ({
        ...ex,
        ...parseRequestMeta(ex.request),
        request: trimPartBody(ex.request, maxBodyChars),
        response: trimPartBody(ex.response, maxBodyChars),
      }))
    : page.map((ex) => ({
        id: ex.id,
        seq: ex.seq,
        sessionId: ex.sessionId,
        conn: ex.conn,
        ...parseRequestMeta(ex.request),
        label: ex.label,
        status: ex.status,
        ts: ex.ts,
        tsNs: ex.tsNs,
        captureIds: ex.captureIds,
        request: summarizePart(ex.request, includeHeaders),
        response: summarizePart(ex.response, includeHeaders),
        ...(ex.note ? { note: ex.note } : {}),
      }));

  const hints: string[] = [];
  if (!fullMode && exchanges.length > 0) hints.push('Summary mode omits full bodies/headers; pass seq:<N> or includeBodies:true to inspect full payloads.');
  if (truncated) hints.push(`Showing ${page.length}/${matched.length} matched exchanges; pass offset:${offset + page.length} or filter by host/url/method/status.`);

  return {
    mode: fullMode ? 'full' : 'summary',
    total,
    matched: matched.length,
    returned: exchanges.length,
    offset,
    ...(truncated ? { nextOffset: offset + page.length } : {}),
    truncated,
    exchanges,
    noConn: assembly.noConn,
    http2: assembly.http2,
    http2Idle: assembly.http2Idle,
    consumedIdsCount: assembly.consumedIds.length,
    ...(fullMode ? { consumedIds: assembly.consumedIds } : {}),
    caveat: assembly.caveat,
    ...(hints.length ? { hint: hints.join(' ') } : {}),
  };
}
