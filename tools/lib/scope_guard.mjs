// Safe snapshot/restore helpers for /data/adb/adh/scope.json used by scope-mutating verify scripts.
// Pure functions over a synchronous `root(cmd) => string` runner so host tests can exercise them
// without adb or a device.

export const EMPTY_SCOPE_B64 = Buffer.from('{"version":1,"mode":"allowlist","packages":[]}').toString('base64');
const SCOPE_PATH = '/data/adb/adh/scope.json';

export function captureScope(root) {
  const raw = String(root(
    `if [ ! -e ${SCOPE_PATH} ]; then echo __ADH_SCOPE_MISSING__; ` +
    `elif [ ! -f ${SCOPE_PATH} ]; then echo __ADH_SCOPE_NOT_FILE__; ` +
    `else echo __ADH_SCOPE_PRESENT__; ` +
    `if base64 ${SCOPE_PATH} 2>/dev/null; then echo __ADH_SCOPE_OK__; else echo __ADH_SCOPE_READ_FAILED__; fi; fi`
  ) ?? '').replace(/\r/g, '');
  const lines = raw.split('\n').map((line) => line.trim()).filter(Boolean);
  if (lines.includes('__ADH_SCOPE_MISSING__')) return {state: 'missing', b64: ''};
  if (lines.includes('__ADH_SCOPE_NOT_FILE__')) {
    return {state: 'unreadable', b64: '', detail: 'scope.json exists but is not a regular file'};
  }
  if (!lines.includes('__ADH_SCOPE_PRESENT__')) {
    return {state: 'unreadable', b64: '', detail: `scope probe produced no marker (${raw.slice(0, 120)})`};
  }
  if (!lines.includes('__ADH_SCOPE_OK__')) {
    return {state: 'unreadable', b64: '', detail: 'scope.json exists but the base64 read failed'};
  }
  const b64 = lines.filter((line) => !line.startsWith('__ADH_SCOPE_')).join('').replace(/\s+/g, '');
  if (!b64) return {state: 'unreadable', b64: '', detail: 'scope.json exists but is empty'};
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return {state: 'unreadable', b64: '', detail: 'scope.json read returned unexpected base64 output'};
  }
  const decoded = Buffer.from(b64, 'base64').toString('utf8');
  if (!decoded.trim()) return {state: 'unreadable', b64: '', detail: 'scope.json exists but decodes to empty content'};
  return {state: 'present', b64};
}

export function writeScope(root, b64) {
  return root(`echo ${b64} | base64 -d > ${SCOPE_PATH} && chmod 644 ${SCOPE_PATH}`);
}

export function restoreScope(root, prior, {attempts = 2} = {}) {
  if (!prior || (prior.state !== 'missing' && !prior.b64)) {
    return {ok: false, detail: 'refusing to restore a missing/empty scope snapshot'};
  }
  const target = prior.state === 'missing' ? EMPTY_SCOPE_B64 : prior.b64;
  let last = '';
  for (let attempt = 0; attempt < attempts; attempt++) {
    try { writeScope(root, target); } catch { /* readback below decides */ }
    const now = captureScope(root);
    last = `state=${now.state}${now.detail ? ` (${now.detail})` : ''}`;
    if (now.state === 'present' && now.b64 === target) return {ok: true, target};
  }
  return {ok: false, target, detail: `restore readback mismatch (${last})`};
}
