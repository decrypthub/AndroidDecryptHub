// Bounded WebSocket event publication; persistence belongs to event_store.
import {WebSocketServer, WebSocket} from "ws";
import {stampPackage} from "./session_store.ts";
import {recordEvent} from "./event_store.ts";
// ---- infra ---------------------------------------------------------------
export const wss = new WebSocketServer({ noServer: true });

export function broadcast(event: string, data: unknown) {
  const stamped = stampPackage(data);
  const msg = JSON.stringify({ event, data: stamped, ts: Date.now() });
  for (const c of wss.clients) if (c.readyState === WebSocket.OPEN) sendBoundedLive(c,msg);
  if (event !== 'snapshot') recordEvent(event, stamped);   // persist for record/replay
}

// Live-only channel for high-frequency progress. Same socket and envelope as broadcast, but it is
// never written to EVENTS_FILE: a trace that reports every 200 instructions would otherwise append
// thousands of lines per second and turn a diagnostic into disk pressure. Progress is only useful
// while a command is in flight, so losing it on reconnect costs nothing.
export function broadcastLive(event: string, data: unknown) {
  if (wss.clients.size === 0) return;                       // nobody listening: skip the work entirely
  const msg = JSON.stringify({ event, data, ts: Date.now() });
  for (const c of wss.clients) if (c.readyState === WebSocket.OPEN) sendBoundedLive(c,msg);
}

export const LIVE_CLIENT_BUFFER_MAX=1024*1024;

export function sendBoundedLive(client:WebSocket,message:string){
  if(client.bufferedAmount+Buffer.byteLength(message)>LIVE_CLIENT_BUFFER_MAX){client.terminate();return;}
  client.send(message);
}
