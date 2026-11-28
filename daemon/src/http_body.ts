// Bounded, single-read HTTP request decoding.
import {type IncomingMessage} from "node:http";
// Requests are small: MCP JSON, a package name, a path. The old implementation concatenated an
// unbounded string (and decoded each chunk on its own, so a multi-byte character split across a
// chunk boundary became U+FFFD). With the server on 0.0.0.0 and no auth, any peer that can reach
// the port could grow the heap until the daemon died. Cap it; the top-level error net in
// index.ts maps `status` to the response code, so this answers 413 instead of hanging.
export const MAX_BODY_BYTES = 8 * 1024 * 1024;

const requestBodies = new WeakMap<IncomingMessage,Promise<string>>();

export function readBody(req: IncomingMessage, cap = MAX_BODY_BYTES): Promise<string> {
  let result=requestBodies.get(req);
  if(!result) {result=readBodyOnce(req,cap);requestBodies.set(req,result);}
  return result;
}

function readBodyOnce(req: IncomingMessage, cap = MAX_BODY_BYTES): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const parts: Buffer[] = [];
    const fail = (e: Error & { status?: number }) => {
      if (settled) return;
      settled = true;
      parts.length = 0;
      // Do NOT destroy the socket here: that turns the answer into a bare TCP reset, so a caller
      // sending an oversized body sees "connection closed" instead of 413. Stop consuming, let the
      // top-level error net drain without retaining for a bounded interval and write 413
      // before closing. Immediate destruction can hide that response behind a TCP reset.
      try { req.pause(); } catch { /* already ended */ }
      reject(e);
    };
    req.on('data', (c: Buffer) => {
      if (settled) return;
      size += c.length;
      if (size > cap) {
        const e: Error & { status?: number } = new Error(`request body too large (> ${cap} bytes)`);
        e.status = 413;
        return fail(e);
      }
      parts.push(c);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(parts).toString('utf8'));
    });
    req.on('error', fail);
  });
}
