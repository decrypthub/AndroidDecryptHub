// Bounded durable Host event history and sequence ownership.
import {join} from "node:path";
import {DATA_DIR, log} from "./host_environment.ts";
import {type Ev} from "./host_types.ts";
import {mkdirSync, appendFileSync} from "node:fs";
export const EVENTS_FILE = join(DATA_DIR, 'events.jsonl');

export const events: Ev[] = [];

export let evSeq = 0;

export function recordEvent(type: string, data: any) {
  const e: Ev = { seq: ++evSeq, ts: Date.now(), type, data };
  events.push(e); if (events.length > 5000) events.shift();
  try { mkdirSync(DATA_DIR, { recursive: true }); appendFileSync(EVENTS_FILE, JSON.stringify(e) + '\n'); }
  catch (err) { log(`[events] 持久化失败 (${EVENTS_FILE}):`, (err as Error).message); }
}
export function observeEventSequence(seq:number){if(seq>evSeq)evSeq=seq;}
