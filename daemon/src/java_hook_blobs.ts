// Reassembly, persistence, and bounded reading for large byte[] payloads captured by java_hook.
import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { persistArtifact } from './artifact_service.ts';
import { dumps } from './artifact_store.ts';
import { log } from './host_environment.ts';

export interface JavaHookBlobChunkMeta {
  blobId: string;
  chunkIdx: number;
  totalChunks: number;
  totalBytes: number;
  capturedBytes: number;
  hookId: number;
}

export interface JavaHookBlobSummary {
  blobId: string;
  hookId: number;
  sessionId: string;
  package: string;
  totalBytes: number;
  capturedBytes: number;
  size: number;
  totalChunks: number;
  receivedChunks: number;
  complete: boolean;
  truncated: boolean;
  sha256?: string;
  artifactPath?: string;
  kind?: string;
  missingChunks?: number[];
  persistError?: string;
}

interface BlobRecord {
  blobId: string;
  hookId: number;
  sessionId: string;
  package: string;
  totalBytes: number;
  capturedBytes: number;
  totalChunks: number;
  chunks: Map<number, Buffer>;
  assembled?: Buffer;
  sha256?: string;
  artifactPath?: string;
  kind?: string;
  persistPromise?: Promise<void>;
  persistError?: string;
  updatedAt: number;
}

const MAX_RETAINED_BLOBS = 512;
const MAX_RETAINED_BYTES = 16 * 1024 * 1024;
const MAX_CHUNKS_PER_BLOB = 64;
const DEFAULT_SLICE_LIMIT = 65536;
export const MAX_SLICE_LIMIT = 262144;

const blobs = new Map<string, BlobRecord>();
const latestBlobKeyById = new Map<string, string>();
let retainedBytes = 0;

function blobStoreKey(sessionId: string, blobId: string): string {
  return sessionId ? `${sessionId}:${blobId}` : blobId;
}

function lookupBlobRecord(blobId: string, sessionId?: string): BlobRecord | undefined {
  if (sessionId) {
    const exact = blobs.get(blobStoreKey(sessionId, blobId));
    if (exact) return exact;
  }
  const latestKey = latestBlobKeyById.get(blobId);
  if (latestKey) {
    const latest = blobs.get(latestKey);
    if (latest) return latest;
  }
  return blobs.get(blobId);
}

function recordBytes(r: BlobRecord): number {
  if (r.assembled) return r.assembled.length;
  let total = 0;
  for (const b of r.chunks.values()) total += b.length;
  return total;
}

function evictIfNeeded(protectKey?: string): void {
  if (blobs.size <= MAX_RETAINED_BLOBS && retainedBytes <= MAX_RETAINED_BYTES) return;
  for (const [key, rec] of blobs) {
    if (blobs.size <= MAX_RETAINED_BLOBS && retainedBytes <= MAX_RETAINED_BYTES) break;
    if (key === protectKey) continue;
    retainedBytes = Math.max(0, retainedBytes - recordBytes(rec));
    blobs.delete(key);
    if (latestBlobKeyById.get(rec.blobId) === key) latestBlobKeyById.delete(rec.blobId);
  }
}

export function parseJavaHookBlobMeta(path: string): JavaHookBlobChunkMeta | null {
  if (!path) return null;
  const parts = path.split('|');
  if (parts.length < 6) return null;
  const [blobId, idxStr, totalChunksStr, totalBytesStr, capturedBytesStr, hookIdStr] = parts;
  if (!/^jb_[a-zA-Z0-9_]{1,60}$/.test(blobId)) return null;
  const chunkIdx = Number(idxStr);
  const totalChunks = Number(totalChunksStr);
  const totalBytes = Number(totalBytesStr);
  const capturedBytes = Number(capturedBytesStr);
  const hookId = Number(hookIdStr);
  if (
    !Number.isInteger(chunkIdx) || !Number.isInteger(totalChunks) ||
    !Number.isInteger(totalBytes) || !Number.isInteger(capturedBytes) ||
    !Number.isInteger(hookId) ||
    totalChunks < 1 || totalChunks > MAX_CHUNKS_PER_BLOB ||
    chunkIdx < 0 || chunkIdx >= totalChunks ||
    totalBytes < 0 || capturedBytes < 0 || capturedBytes > totalBytes
  ) {
    return null;
  }
  return { blobId, chunkIdx, totalChunks, totalBytes, capturedBytes, hookId };
}

export function extractBlobIds(text: string): string[] {
  if (!text || !text.includes('blob=')) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  const re = /\bblob=(jb_[a-zA-Z0-9_]{1,60})\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (!seen.has(m[1])) {
      seen.add(m[1]);
      out.push(m[1]);
    }
  }
  return out;
}

export function ingestJavaHookBlobChunk(
  sessionId: string,
  pkg: string,
  path: string,
  hex: string,
): JavaHookBlobSummary | null {
  const meta = parseJavaHookBlobMeta(path);
  if (!meta) return null;
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) return null;
  const buf = Buffer.from(hex, 'hex');

  const storeKey = blobStoreKey(sessionId, meta.blobId);
  let rec = blobs.get(storeKey);
  if (rec && (rec.sessionId !== sessionId || rec.package !== pkg)) {
    retainedBytes = Math.max(0, retainedBytes - recordBytes(rec));
    blobs.delete(storeKey);
    rec = undefined;
  }
  if (!rec) {
    rec = {
      blobId: meta.blobId,
      hookId: meta.hookId,
      sessionId,
      package: pkg,
      totalBytes: meta.totalBytes,
      capturedBytes: meta.capturedBytes,
      totalChunks: meta.totalChunks,
      chunks: new Map(),
      updatedAt: Date.now(),
    };
    blobs.set(storeKey, rec);
  } else {
    // Refresh LRU position.
    blobs.delete(storeKey);
    blobs.set(storeKey, rec);
    rec.updatedAt = Date.now();
  }
  latestBlobKeyById.set(meta.blobId, storeKey);

  if (!rec.assembled && !rec.chunks.has(meta.chunkIdx)) {
    rec.chunks.set(meta.chunkIdx, buf);
    retainedBytes += buf.length;
  }

  if (!rec.assembled && rec.chunks.size === rec.totalChunks) {
    const ordered: Buffer[] = [];
    for (let i = 0; i < rec.totalChunks; i++) {
      const part = rec.chunks.get(i);
      if (part) ordered.push(part);
    }
    const assembled = Buffer.concat(ordered);
    rec.chunks.clear();
    rec.assembled = assembled;
    rec.sha256 = createHash('sha256').update(assembled).digest('hex');
    const complete = assembled.length === rec.totalBytes;
    const note = complete
      ? `java_hook byte[] blob ${rec.blobId} (${rec.totalBytes}B)`
      : `java_hook byte[] blob ${rec.blobId} truncated at ${assembled.length}/${rec.totalBytes}B`;
    rec.persistPromise = persistArtifact(
      assembled,
      { source: 'java-hook-blob', addr: '', tag: rec.blobId, sessionId: rec.sessionId, package: rec.package },
      { requestedSize: rec.totalBytes, complete, note },
    ).then(({ meta: dumpMeta }) => {
      rec!.artifactPath = dumpMeta.path;
      rec!.kind = dumpMeta.kind;
    }).catch((err: unknown) => {
      rec!.persistError = (err as Error)?.message ?? String(err);
      log('[java-hook-blob] persist failed:', rec!.blobId, rec!.persistError);
    });
  }

  evictIfNeeded(storeKey);
  return summarizeRecord(rec);
}

function summarizeRecord(rec: BlobRecord): JavaHookBlobSummary {
  const receivedChunks = rec.assembled ? rec.totalChunks : rec.chunks.size;
  const size = rec.assembled ? rec.assembled.length : recordBytes(rec);
  const allChunksArrived = receivedChunks === rec.totalChunks;
  const complete = allChunksArrived && size === rec.totalBytes;
  const truncated = rec.capturedBytes < rec.totalBytes;
  const missingChunks: number[] = [];
  if (!allChunksArrived) {
    for (let i = 0; i < rec.totalChunks; i++) {
      if (!rec.chunks.has(i)) missingChunks.push(i);
    }
  }
  return {
    blobId: rec.blobId,
    hookId: rec.hookId,
    sessionId: rec.sessionId,
    package: rec.package,
    totalBytes: rec.totalBytes,
    capturedBytes: rec.capturedBytes,
    size,
    totalChunks: rec.totalChunks,
    receivedChunks,
    complete,
    truncated,
    ...(rec.sha256 ? { sha256: rec.sha256 } : {}),
    ...(rec.artifactPath ? { artifactPath: rec.artifactPath } : {}),
    ...(rec.kind ? { kind: rec.kind } : {}),
    ...(missingChunks.length ? { missingChunks } : {}),
    ...(rec.persistError ? { persistError: rec.persistError } : {}),
  };
}

export async function resolveJavaHookBlob(blobId: string, sessionId?: string): Promise<JavaHookBlobSummary | null> {
  const rec = lookupBlobRecord(blobId, sessionId);
  if (rec) {
    if (rec.persistPromise) await rec.persistPromise;
    return summarizeRecord(rec);
  }
  // Fallback: look up persisted artifact by tag (survives memory eviction or daemon restart).
  // Prefer an exact sessionId match, otherwise pick the newest captured artifact for this blobId.
  let best: (typeof dumps extends Map<any, infer V> ? V : never) | undefined;
  for (const meta of dumps.values()) {
    if (meta.source !== 'java-hook-blob' || meta.tag !== blobId) continue;
    if (sessionId && meta.sessionId === sessionId) {
      if (!best || best.sessionId !== sessionId || (meta.capturedAt ?? 0) >= (best.capturedAt ?? 0)) best = meta;
    } else if (!best || (best.sessionId !== sessionId && (meta.capturedAt ?? 0) >= (best.capturedAt ?? 0))) {
      best = meta;
    }
  }
  if (best) {
    const totalBytes = best.requestedSize ?? best.size;
    return {
      blobId,
      hookId: Number(/^jb_(\d+)_/.exec(blobId)?.[1] ?? 0),
      sessionId: best.sessionId,
      package: best.package,
      totalBytes,
      capturedBytes: best.size,
      size: best.size,
      totalChunks: 1,
      receivedChunks: 1,
      complete: best.complete ?? best.size === totalBytes,
      truncated: best.size < totalBytes,
      sha256: best.sha256,
      artifactPath: best.path,
      kind: best.kind,
    };
  }
  return null;
}

export async function readArtifactOrBlobSlice(
  ref: { blobId?: string; sha?: string; sessionId?: string },
  opts: { offset?: number; limit?: number; length?: number; format?: 'hex' | 'base64' | 'utf8' } = {},
): Promise<{
  ok: true;
  blobId?: string;
  sha256?: string;
  size: number;
  totalBytes: number;
  complete: boolean;
  truncated: boolean;
  offset: number;
  length: number;
  nextOffset: number;
  more: boolean;
  format: 'hex' | 'base64' | 'utf8';
  data: string;
  artifactPath?: string;
  missingChunks?: number[];
}> {
  const format: 'hex' | 'base64' | 'utf8' =
    opts.format === 'base64' || opts.format === 'utf8' ? opts.format : 'hex';
  const offset = Math.max(0, Math.floor(Number(opts.offset ?? 0) || 0));
  const rawLimitSource = opts.limit !== undefined ? opts.limit : opts.length;
  const numericLimit = rawLimitSource === undefined ? DEFAULT_SLICE_LIMIT : Number(rawLimitSource);
  const rawLimit = Number.isFinite(numericLimit) ? Math.floor(numericLimit) : DEFAULT_SLICE_LIMIT;
  const limit = Math.max(1, Math.min(MAX_SLICE_LIMIT, rawLimit));

  let buf: Buffer | null = null;
  let fileSlice: { start: number; end: number; size: number; data: Buffer } | null = null;
  let blobId = ref.blobId;
  let sha256 = ref.sha;
  let totalBytes = 0;
  let complete = true;
  let truncated = false;
  let artifactPath: string | undefined;
  let missingChunks: number[] | undefined;

  if (blobId) {
    const rec = lookupBlobRecord(blobId, ref.sessionId);
    if (rec) {
      if (rec.persistPromise) await rec.persistPromise;
      const summary = summarizeRecord(rec);
      sha256 = summary.sha256;
      totalBytes = summary.totalBytes;
      complete = summary.complete;
      truncated = summary.truncated;
      artifactPath = summary.artifactPath;
      missingChunks = summary.missingChunks;
      if (rec.assembled) {
        buf = rec.assembled;
      } else if (rec.chunks.size > 0) {
        const ordered: Buffer[] = [];
        for (let i = 0; i < rec.totalChunks; i++) {
          const part = rec.chunks.get(i);
          if (!part) break;
          ordered.push(part);
        }
        buf = Buffer.concat(ordered);
      }
    } else {
      const resolved = await resolveJavaHookBlob(blobId, ref.sessionId);
      if (resolved?.sha256) sha256 = resolved.sha256;
    }
  }

  if (!buf && sha256) {
    const meta = dumps.get(sha256);
    if (!meta) {
      const err: any = new Error(`artifact not found: ${sha256}`);
      err.code = 'NOT_FOUND';
      throw err;
    }
    // Read only the requested byte range from disk: artifacts can be hundreds of MB and a slice
    // request must not load the whole file into memory.
    const handle = await open(meta.path, 'r');
    try {
      const st = await handle.stat();
      const fileSize = st.size;
      totalBytes = meta.requestedSize ?? fileSize;
      complete = meta.complete ?? fileSize === totalBytes;
      truncated = fileSize < totalBytes;
      artifactPath = meta.path;
      if (!blobId && meta.source === 'java-hook-blob' && meta.tag) blobId = meta.tag;
      const start = Math.min(offset, fileSize);
      const end = Math.min(fileSize, start + limit);
      const want = end - start;
      const data = Buffer.alloc(want);
      let got = 0;
      while (got < want) {
        const { bytesRead } = await handle.read(data, got, want - got, start + got);
        if (bytesRead <= 0) break;
        got += bytesRead;
      }
      fileSlice = { start, end: start + got, size: fileSize, data: got === want ? data : data.subarray(0, got) };
    } finally {
      await handle.close();
    }
  }

  if (!buf && !fileSlice) {
    const err: any = new Error(`blob or artifact not found: ${ref.blobId ?? ref.sha ?? '(empty)'}`);
    err.code = 'NOT_FOUND';
    throw err;
  }

  let start: number, end: number, slice: Buffer, size: number;
  if (fileSlice) {
    start = fileSlice.start;
    end = fileSlice.end;
    slice = fileSlice.data;
    size = fileSlice.size;
  } else {
    start = Math.min(offset, buf!.length);
    end = Math.min(buf!.length, start + limit);
    slice = buf!.subarray(start, end);
    size = buf!.length;
  }
  const data =
    format === 'base64' ? slice.toString('base64')
      : format === 'utf8' ? slice.toString('utf8')
        : slice.toString('hex');

  return {
    ok: true,
    ...(blobId ? { blobId } : {}),
    ...(sha256 ? { sha256 } : {}),
    size,
    totalBytes: totalBytes || size,
    complete,
    truncated,
    offset: start,
    length: slice.length,
    nextOffset: end,
    // Still incomplete upstream assembly also counts as "more data may follow" so callers polling
    // an out-of-order blob do not stop paging just because the contiguous prefix is exhausted.
    more: end < size || (missingChunks !== undefined && missingChunks.length > 0),
    format,
    data,
    ...(artifactPath ? { artifactPath } : {}),
    ...(missingChunks?.length ? { missingChunks } : {}),
  };
}

export function clearJavaHookBlobs(): void {
  blobs.clear();
  latestBlobKeyById.clear();
  retainedBytes = 0;
}
