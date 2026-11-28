// Host settings and package capture configuration; no target execution.
import {join} from "node:path";
import {DATA_DIR} from "./host_environment.ts";
import {isValidPackage} from "./mcp_onboarding.ts";
import {atomicWriteJson} from "./storage.ts";
// ---- user settings (persisted; tunable from the web 设置 panel; ADH-style) --------
// Only touches the ADH Daemon / web layer — the agent .so is never reconfigured from here.
export const SETTINGS_FILE = join(DATA_DIR, 'settings.json');

export const CRYPTO_FAMILY_KEYS = ['digest', 'hmac', 'symmetric', 'asymmetric', 'tls', 'aead'] as const;

export type CryptoFamily = (typeof CRYPTO_FAMILY_KEYS)[number];

export type CryptoFamilies = Record<CryptoFamily, boolean>;

export interface Settings {
  // retain = per-package cap for both the in-memory list and packages/<pkg>/captures.jsonl.
  // enabled and families are the legacy defaults for packages without a saved selection.
  capture: {
    enabled: boolean; autoDumpDex: boolean; retain: number; maxAgeDays: number;
    families: CryptoFamilies; familiesByPackage: Record<string, CryptoFamilies>;
    cryptoModule: string; fileModule: string; sysModule: string;
  };
  ui: { displayCap: number };
  // On-disk artifact retention (captures/ dump files). Capture event logs live under adhd-data/packages/.
  // maxAgeDays = 0 disables the age rule; the size budget still applies.
  artifacts: { maxBytes: number; maxAgeDays: number };
}

export const DEFAULT_SETTINGS: Settings = {
  // cryptoModule: which module's GOT holds the EVP/SSL calls the agent hooks. The agent bakes
  // in NO module name. P5 keeps this field as a legacy template; fresh installs use ''.
  // A named Conscrypt module can narrow an explicit invocation away from
  // framework internals. Set '' to scan ALL file-backed modules (advanced: catches cronet's
  // bundled BoringSSL / renamed libs, but also hooks framework crypto on the main thread during
  // init and can destabilize startup — opt in per target, don't use as the default).
  // fileModule/sysModule: which loaded module's GOT the persistent file(open/read/…) and
  // system(ptrace/access/getprop) hooks patch. Default '' = install NEITHER category: both are
  // per-target choices (file_probe reports which module actually imports the symbols), and the
  // MCP contract already says empty = don't hook. A module name that is not loaded in the target
  // installs nothing without failing, so a wrong default reads as "6 hooks silently missing" —
  // which is exactly what the sandbox-only defaults below used to do on every real app. The
  // sandbox self-test passes its own module explicitly (verify_v20_file.sh, verify_v05_detect.sh).
  capture: { enabled: false, autoDumpDex: false, retain: 5000, maxAgeDays: 14, families: { digest: true, hmac: true, symmetric: true, asymmetric: true, tls: true, aead: true }, familiesByPackage: {}, cryptoModule: '', fileModule: '', sysModule: '' },
  ui: { displayCap: 300 },
  artifacts: { maxBytes: 8 * 1024 ** 3, maxAgeDays: 14 },
};

export let settings: Settings = JSON.parse(JSON.stringify(DEFAULT_SETTINGS));


export function hostSettingsSnapshot() {
  const { familiesByPackage, ...capture } = settings.capture;
  return structuredClone({ ...settings, capture });
}


export function packageFamilies(pkg: string): CryptoFamilies | undefined {
  const stored = settings.capture.familiesByPackage;
  return Object.hasOwn(stored, pkg) ? stored[pkg] : undefined;
}


export function captureSettingsForPackage(pkg = '') {
  const families = packageFamilies(pkg);
  return families
    ? { enabled: CRYPTO_FAMILY_KEYS.some(key => families[key]), families }
    : { enabled: settings.capture.enabled, families: settings.capture.families };
}


export function restorePackageFamilies(saved: unknown): Record<string, CryptoFamilies> {
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return {};
  return Object.fromEntries(Object.entries(saved).filter(([pkg, families]) =>
    isValidPackage(pkg) && families && typeof families === 'object' && !Array.isArray(families)
    && CRYPTO_FAMILY_KEYS.every(key => Object.hasOwn(families, key) && typeof families[key] === 'boolean')));
}


// section-merge (like IDH /api/settings/import): only the segments present in `patch` apply.
export function mergeSettings(patch: any, target: Settings = settings): string[] {
  const applied: string[] = [];
  if (!patch || typeof patch !== 'object') return applied;
  if (patch.capture && typeof patch.capture === 'object') {
    const c = patch.capture;
    if (typeof c.enabled === 'boolean') target.capture.enabled = c.enabled;
    if (typeof c.autoDumpDex === 'boolean') target.capture.autoDumpDex = c.autoDumpDex;
    if (Number.isFinite(c.retain)) target.capture.retain = Math.max(50, Math.min(100000, Math.floor(c.retain)));
    if (Number.isFinite(c.maxAgeDays)) target.capture.maxAgeDays = Math.max(0, Math.min(365, Math.floor(c.maxAgeDays)));
    if (typeof c.cryptoModule === 'string') target.capture.cryptoModule = c.cryptoModule.trim();
    if (typeof c.fileModule === 'string') target.capture.fileModule = c.fileModule.trim();
    if (typeof c.sysModule === 'string') target.capture.sysModule = c.sysModule.trim();
    if (c.families && typeof c.families === 'object')
      for (const k of CRYPTO_FAMILY_KEYS)
        if (typeof c.families[k] === 'boolean') target.capture.families[k] = c.families[k];
    applied.push('capture');
  }
  if (patch.ui && typeof patch.ui === 'object') {
    if (Number.isFinite(patch.ui.displayCap)) target.ui.displayCap = Math.max(50, Math.min(5000, Math.floor(patch.ui.displayCap)));
    applied.push('ui');
  }
  if (patch.artifacts && typeof patch.artifacts === 'object') {
    const a = patch.artifacts;
    if (Number.isFinite(a.maxBytes)) target.artifacts.maxBytes = Math.max(256 * 1024 ** 2, Math.min(512 * 1024 ** 3, Math.floor(a.maxBytes)));
    if (Number.isFinite(a.maxAgeDays)) target.artifacts.maxAgeDays = Math.max(0, Math.min(365, Math.floor(a.maxAgeDays)));
    applied.push('artifacts');
  }
  return applied;
}

// Persist. Throws on failure — callers MUST surface it so the UI never claims "已保存" on a failed write.
export function saveSettings(next: Settings = settings) { atomicWriteJson(SETTINGS_FILE, next); }
