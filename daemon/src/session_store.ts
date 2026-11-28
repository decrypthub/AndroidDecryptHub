// Session registry, command IDs and session attribution; no capture store or transport dependency.
import {type AgentSession} from "./host_types.ts";
// ---- registry ------------------------------------------------------------
export const sessions = new Map<string, AgentSession>();

export let cmdSeq = 0;

export const nextCmdId = () => `c${(++cmdSeq).toString(36)}`;

/** Package carried by an event payload, either stamped or still resolvable from a live session. */
export function eventPackage(data: unknown): string {
  if (!data || typeof data !== 'object') return '';
  const d = data as { package?: unknown; sessionId?: unknown };
  if (typeof d.package === 'string' && d.package && d.package !== '?') return d.package;
  if (typeof d.sessionId === 'string') {
    const pkg = sessions.get(d.sessionId)?.package;
    if (pkg && pkg !== '?') return pkg;
  }
  return '';
}

export function stampPackage(data: unknown):unknown {
  if(!data||typeof data!=='object'||Array.isArray(data))return data;
  const d=data as Record<string,unknown>,pkg=eventPackage(d);
  const target=typeof d.sessionId==='string'?sessions.get(d.sessionId):undefined;
  return {...d,...(pkg?{package:pkg}:{}),...(target?.deviceBinding?{deviceBinding:target.deviceBinding}:{})};
}
