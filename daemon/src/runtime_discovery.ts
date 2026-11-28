// Read-only Runtime discovery and receiver attachment; never arms hooks.
import {type AgentSession} from "./host_types.ts";
import {refreshRuntimeSessions} from "./runtime_gateway.ts";
import {startRuntimeCaptureLoop} from "./capture_service.ts";
/** Discovery is read-only; it never installs hooks or claims a controller. */
export async function refreshRuntimeTarget(pkg?:string):Promise<AgentSession[]>{
  const rows=await refreshRuntimeSessions(pkg);
  for(const row of rows)startRuntimeCaptureLoop(row.sessionId);
  return rows;
}
