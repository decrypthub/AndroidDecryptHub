// Host storage paths and logging; no business state or target execution.
import {storagePaths} from "./storage.ts";
export const CAPTURES = storagePaths.capturesDir;


// ---- event store (session record/replay) ---------------------------------
export const DATA_DIR = storagePaths.dataDir;

export function log(...a: unknown[]) {
  console.log(`[adhd ${new Date().toISOString()}]`, ...a);
}
