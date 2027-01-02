// ADH Daemon — Android DecryptHub host daemon.
// Current authenticated Device boot lives here. REST route domains live under src/http/.
import http from 'node:http';
import {getDevices} from './device_host.ts';
import {releaseRuntimeControllers} from './runtime_gateway.ts';
import {withDeviceScope,httpDeviceScope} from './agent_scope.ts';
import { HTTP_PORT, webUrls } from './config.ts';
import { handleHttp } from './http/router.ts';
import { sendHttpError } from './http/response_error.ts';
import { adbTrackDevices } from './adb_wire.ts';
import {stopRuntimeDataReceivers} from "./capture_service.ts";
import { initializeHost } from './host_lifecycle.ts';
import { initializeOperations } from './operation_host.ts';
import {broadcastLive, wss, sendBoundedLive} from "./live_events.ts";
import {captureTimers} from "./capture_store.ts";
import {log} from "./host_environment.ts";
import {pruneSessions} from "./state.ts";
import {sessions} from "./session_store.ts";
import {scheduleHostUpdateCheck} from "./update_check.ts";

// Top-level error net: no request may crash the daemon. An uncaught JSON.parse throws SyntaxError
// -> 400; typed errors carry their own status (e.g. readBody's 413, dumpBuf's 404/400); anything
// else -> 500.
const httpServer = http.createServer((req, res) => {
  if(shuttingDown){res.writeHead(503,{'content-type':'application/json'});res.end(JSON.stringify({ok:false,code:'HOST_CLOSED',error:'Host is shutting down'}));return;}
  try { withDeviceScope(httpDeviceScope(req.headers),()=>handleHttp(req,res)).catch(error=>sendHttpError(req,res,error)); }
  catch(error){void sendHttpError(req,res,error); }
});
// Keep server request timeout comfortably above the 300s heavy-tool tier (dump_all_dex / unpack_package).
httpServer.requestTimeout = 360_000;

httpServer.on('upgrade', (req, socket, head) => {
  const { pathname } = new URL(req.url ?? '/', 'http://localhost');
  if (!shuttingDown && pathname === '/ws') {
    wss.handleUpgrade(req, socket, head, (ws) => {
      sendBoundedLive(ws,JSON.stringify({ event: 'snapshot', data: [...sessions.values()], ts: Date.now() }));
    });
  } else socket.destroy();
});

// ---- boot -----------------------------------------------------------------

initializeHost();
initializeOperations();
const bindAddress='0.0.0.0';
httpServer.listen(HTTP_PORT, bindAddress, () => {
  const w = webUrls();
  log(`ADH Daemon HTTP API + WS + MCP listening on 0.0.0.0:${HTTP_PORT}`);
  log('┌─ ADH Daemon API / MCP ────────────────────────────────────');
  log(`│  local : ${w.local}   (this PC)`);
  if (w.lan.length) {
    for (const u of w.lan) log(`│  LAN   : ${u}   (API/MCP client on the same network)`);
  } else {
    // fail-loud, like the iOS ref: don't pretend LAN access works when it can't
    log('│  LAN   : (no LAN IPv4 found — API reachable locally only;');
    log('│          browser console removed; use the adh CLI or an MCP client');
  }
  log('│  phone : select an Device connection (USB or explicitly enabled LAN); runtime commands and independent bulk use Device RPC');
  log('└─────────────────────────────────────────────────────────────');
  scheduleHostUpdateCheck(log);
});

let shuttingDown=false;
async function shutdown(){if(shuttingDown)return;shuttingDown=true;log('shutting down');
  httpServer.close();for(const ws of wss.clients)ws.terminate();
  for(const timer of captureTimers.values())clearInterval(timer);captureTimers.clear();stopRuntimeDataReceivers();
  const timer=setTimeout(()=>process.exit(1),30000);timer.unref();
  const released=await releaseRuntimeControllers();
  for(const row of released)if(!row.released)log(`Runtime owned cleanup left for explicit inspection: ${row.session} ${row.code}`);
  const cleanup=await getDevices().closeAll();
  if(cleanup.some(row=>!row.confirmed))log('Device forward cleanup unconfirmed; foreign/replaced mappings were left untouched');
  clearTimeout(timer);process.exit(cleanup.some(row=>!row.confirmed)?1:0);
}
process.on('SIGINT',()=>void shutdown());process.on('SIGTERM',()=>void shutdown());

// Periodic session sweep: closes can be missed (kill -9, lost sockets), so bound the map anyway.
// Data retention is an explicit maintenance operation, never part of startup/session sweeps.
setInterval(() => {
  const dropped = pruneSessions();
  if (dropped.length) log(`session prune: dropped ${dropped.length} stale offline session(s)`);
}, 60_000).unref();

// host:track-devices 常驻推送：设备插拔即时广播给面板，不必等 4s 轮询。
{
  let devTimer: ReturnType<typeof setTimeout> | undefined;
  let roster='';
  adbTrackDevices(raw => {
    roster=raw;clearTimeout(devTimer);
    devTimer = setTimeout(() => {
      broadcastLive('devices.changed',{});
    }, 300);
  });
}
