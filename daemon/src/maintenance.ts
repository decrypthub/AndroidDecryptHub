import { checkpoint, localEffect } from './execution_context.ts';
// Destructive retention is reachable only through an explicit operation, never import/boot/save.
import { retainCaptureFiles } from './capture_persist.ts';
import {applyCaptureRetainCap} from "./capture_store.ts";
import {DATA_DIR} from "./host_environment.ts";
import {previewArtifactRetention} from "./artifact_store.ts";
import {settings} from "./host_settings.ts";
import {pruneArtifactsAndIndex} from "./artifact_service.ts";

export function maintainData(options: { dryRun?: boolean; confirm?: boolean } = {}) {
  const dryRun = options.dryRun !== false;
  if (!dryRun && options.confirm !== true) return { ok: false, dryRun, error: 'retention requires confirm:true; preview first' };
  if(!dryRun)checkpoint();
  const plan = previewArtifactRetention();
  const captures = dryRun ? retainCaptureFiles(DATA_DIR, settings.capture, true) : localEffect(() => retainCaptureFiles(DATA_DIR, settings.capture, false),{kind:'host',action:'maintenance.captures'});
  if (dryRun) return {
    ok: captures.errors.length === 0, dryRun, policy: structuredClone({ capture: settings.capture, artifacts: settings.artifacts }),
    artifacts: { count: plan.evict.length, bytes: plan.evict.reduce((n, a) => n + a.size, 0), remainingBytes: plan.remainingBytes }, captures,
  };
  const artifacts = localEffect(() => pruneArtifactsAndIndex(),{kind:'host',action:'maintenance.artifacts'});
  applyCaptureRetainCap();
  return { ok: !!artifacts && artifacts.failed === 0 && captures.errors.length === 0, dryRun, artifacts, captures };
}
