#!/usr/bin/env bash
# v3.5 session hygiene: bounded offline session list.
#
# Checks: pruner unit behaviour + scoped capture history, then the live bound when a Host is reachable.
# Run: bash tools/verify_v35_sessions.sh   (exit 0 = PASS)
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/verify_common.sh"
verify_resolve_env_host

set +e
OUT="$(node - "$ROOT" "$BASE" <<'EOF'
import {spawnSync} from 'node:child_process';

const [root, base] = process.argv.slice(2);
const checks = [];
const chk = (label, ok, detail = '') => { checks.push([label, !!ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? ' — ' + detail : ''}`); };

// --- pruner unit behaviour (no daemon needed) ---------------------------------------------
const modUrl=new URL(`file:///${root.replace(/\\/g, '/')}/daemon/src/state.ts`).href;
const mod=await import(modUrl);
const {sessions}=await import(new URL('session_store.ts',modUrl).href);
const now = Date.now();
const mkSession = (id, { online = false, ageMs = 0 } = {}) => ({
  sessionId: id, package: 'com.unit.test', pid: 1, uid: 1, process: 'p', abi: 'arm64',
  android: '15', sdk: 35, entry: 'start', agentVer: '0',
  connectedAt: now - ageMs, lastSeen: now - ageMs, online, mapsCount: 0, regionsSample: [],
});
sessions.clear();
for (let i = 0; i < 5; i++) sessions.set(`off${i}`, mkSession(`off${i}`, { ageMs: (5 - i) * 1000 }));
sessions.set('on1', mkSession('on1', { online: true }));
const dropped = mod.pruneSessions(now);
const keptOffline = [...sessions.values()].filter((s) => !s.online).length;
const keptOnline = [...sessions.values()].filter((s) => s.online).length;
chk('pruner drops the oldest offline sessions', dropped.length === 3, `dropped=${dropped.length}`);
chk('pruner keeps OFFLINE_KEEP_PER_PACKAGE offline sessions', keptOffline === mod.OFFLINE_KEEP_PER_PACKAGE, `kept=${keptOffline}`);
chk('pruner never touches online sessions', keptOnline === 1, `online=${keptOnline}`);

// A single offline session older than the retention window must go too.
sessions.clear();
sessions.set('stale', mkSession('stale', { ageMs: mod.OFFLINE_RETENTION_MS + 60_000 }));
const droppedAged = mod.pruneSessions(now);
chk('pruner drops offline sessions past retention', droppedAged.includes('stale'));
sessions.clear();

// Capture history is package+device-scoped and outlives pruned sessions, including uninstalled apps.
const history=spawnSync(process.execPath,[root+'/daemon/test/run.mjs','--test-reporter=tap',root+'/daemon/test/offline_history.test.ts'],{encoding:'utf8'});
chk('actual scoped disk stats and HTTP history/list/detail survive session pruning',history.status===0&&Number(/# pass (\d+)/.exec(history.stdout??'')?.[1]??0)>=3&&Number(/# fail (\d+)/.exec(history.stdout??'')?.[1]??-1)===0);if(history.status!==0)console.log(history.stdout,history.stderr);
// --- live bound (only when a daemon is up) ------------------------------------------------
let live = null;
try {
  const agents = await (await fetch(`${base}/api/agents`)).json();
  live = agents;
} catch { live = null; }
if (live) {
  const perPkg = new Map();
  for (const a of live) if (!a.online) perPkg.set(a.package, (perPkg.get(a.package) ?? 0) + 1);
  const worst = [...perPkg.entries()].sort((a, b) => b[1] - a[1])[0];
  chk('live session map respects the offline cap', !worst || worst[1] <= mod.OFFLINE_KEEP_PER_PACKAGE, worst ? `${worst[0]}=${worst[1]}` : 'no offline sessions');
  console.log(`   live sessions: total=${live.length} online=${live.filter((a) => a.online).length} offline=${live.filter((a) => !a.online).length}`);
} else {
  console.log('SKIP  live session map — daemon not reachable');
}

console.log(checks.every(([, ok]) => ok) ? 'RESULT:PASS' : 'RESULT:FAIL');
EOF
)"
set +e
echo "$OUT"
if grep -q 'RESULT:PASS' <<<"$OUT"; then SENTINEL="RESULT:PASS"; else SENTINEL="RESULT:FAIL"; fi
OUT="$OUT
$SENTINEL"
verify_gate "v3.5 session hygiene (bounded offline sessions)" 0 && exit 0 || exit 1