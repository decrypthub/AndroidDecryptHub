// Non-blocking, read-only update check for Host ADH Daemon against the published update manifest.
// Never throws, never blocks startup or requests, and stays silent in CI/tests or when ADH_NO_UPDATE_CHECK=1.
import { HOST_VERSION } from './version.ts';

export const UPDATE_MANIFEST_URL =
  'https://raw.githubusercontent.com/decrypthub/AndroidDecryptHub/main/injector/zygisk/update.json';
export const UPDATE_MANIFEST_MIRRORS = [
  'https://cdn.jsdelivr.net/gh/decrypthub/AndroidDecryptHub@main/injector/zygisk/update.json',
  'https://fastly.jsdelivr.net/gh/decrypthub/AndroidDecryptHub@main/injector/zygisk/update.json',
  'https://gcore.jsdelivr.net/gh/decrypthub/AndroidDecryptHub@main/injector/zygisk/update.json',
] as const;
export const UPDATE_MANIFEST_URLS = [UPDATE_MANIFEST_URL, ...UPDATE_MANIFEST_MIRRORS] as const;
const RELEASE_DOWNLOAD_RE = /^https:\/\/github\.com\/([^/]+\/[^/]+)\/releases\/download\/([^/]+)\/.+$/;

export type UpdateManifest = {
  version: string;
  versionCode: number;
  zipUrl: string;
  changelog: string;
  releaseUrl: string | null;
};

export type HostUpdateStatus = {
  available: boolean;
  current: string;
  latest: string;
  releaseUrl: string | null;
  checkedAt: string;
};

export function parseSemver(raw: string): [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(raw ?? '').trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a), pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

export function deriveReleaseUrl(zipUrl: string, changelog: string): string | null {
  const m = RELEASE_DOWNLOAD_RE.exec(zipUrl.trim());
  if (m) return `https://github.com/${m[1]}/releases/tag/${m[2]}`;
  const clean = changelog.trim();
  return /^https?:\/\//.test(clean) ? clean : null;
}

export function parseUpdateManifest(raw: string): UpdateManifest | null {
  try {
    const obj = JSON.parse(raw);
    if (!obj || typeof obj !== 'object') return null;
    const version = String((obj as any).version ?? '').trim().replace(/^v/, '');
    const versionCode = Number((obj as any).versionCode);
    if (!parseSemver(version) || !Number.isInteger(versionCode) || versionCode < 0) return null;
    const zipUrl = typeof (obj as any).zipUrl === 'string' ? (obj as any).zipUrl.trim() : '';
    const changelog = typeof (obj as any).changelog === 'string' ? (obj as any).changelog.trim() : '';
    return {
      version,
      versionCode,
      zipUrl,
      changelog,
      releaseUrl: deriveReleaseUrl(zipUrl, changelog),
    };
  } catch {
    return null;
  }
}

export function evaluateHostUpdate(
  currentVersion: string,
  manifest: UpdateManifest,
  now = new Date(),
): HostUpdateStatus {
  return {
    available: compareSemver(manifest.version, currentVersion) > 0,
    current: currentVersion.replace(/^v/, ''),
    latest: manifest.version,
    releaseUrl: manifest.releaseUrl,
    checkedAt: now.toISOString(),
  };
}

let cached: HostUpdateStatus | null = null;
export function cachedHostUpdate(): HostUpdateStatus | null {
  return cached;
}
export function setCachedHostUpdateForTest(value: HostUpdateStatus | null): void {
  cached = value;
}

export function updateCheckDisabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const flag = String(env.ADH_NO_UPDATE_CHECK ?? '').trim().toLowerCase();
  if (flag === '1' || flag === 'true' || flag === 'yes') return true;
  if (env.CI === 'true' || env.CI === '1') return true;
  if (env.NODE_TEST_CONTEXT) return true;
  return false;
}

export async function checkHostUpdate(options: {
  url?: string;
  urls?: readonly string[];
  currentVersion?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
} = {}): Promise<HostUpdateStatus | null> {
  const explicitUrl = options.url ?? process.env.ADH_UPDATE_URL;
  const candidates = options.urls
    ? options.urls.filter(Boolean)
    : explicitUrl
      ? [explicitUrl]
      : [...UPDATE_MANIFEST_URLS];
  const currentVersion = options.currentVersion ?? HOST_VERSION;
  const timeoutMs = options.timeoutMs ?? 4000;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== 'function' || candidates.length === 0) return null;
  for (const url of candidates) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    timer.unref?.();
    try {
      const res = await fetchFn(url, {
        method: 'GET',
        headers: { accept: 'application/json', 'user-agent': `adhd/${currentVersion}` },
        signal: ac.signal,
      });
      if (!res.ok) continue;
      const manifest = parseUpdateManifest(await res.text());
      if (!manifest) continue;
      return evaluateHostUpdate(currentVersion, manifest);
    } catch {
      continue;
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

export function scheduleHostUpdateCheck(logFn: (...args: unknown[]) => void): void {
  if (updateCheckDisabled()) return;
  void checkHostUpdate().then((status) => {
    if (!status) return;
    cached = status;
    if (status.available) {
      logFn(
        `[update] ADH ${status.latest} available (running ${status.current}). ` +
          `Download matching Host & module bundle: ${status.releaseUrl ?? 'https://github.com/decrypthub/AndroidDecryptHub/releases/latest'}`,
      );
    }
  });
}
