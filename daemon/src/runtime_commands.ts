// Authenticated Runtime command dispatch and target selection. No TCP or ADB fallback.
import {checkpoint} from "./execution_context.ts";
import {sessions, nextCmdId} from "./session_store.ts";
import {verifyAgentBinding, deviceRequestScope, assertSessionScope, selectAgentSession} from "./agent_scope.ts";
import {broadcastLive} from "./live_events.ts";
import {sendRuntimeCommand} from "./runtime_gateway.ts";
import {DATA_DIR} from "./host_environment.ts";
// ---- agent command transport ---------------------------------------------
// Issue a command to an agent and await its cmdResult (10s default timeout).
//
// A command that outlives a few seconds is the normal case for the analysis primitives (a QBDI trace
// runs to its budget, root_watch waits out its window, a dump walks a large mapping). Over plain
// request/response the caller sees NOTHING until it either returns or times out, which is
// indistinguishable from a wedged target - measured: a 6 s trace and a dead agent looked identical.
// So every in-flight command reports a heartbeat on the live WebSocket channel (`cmd.progress`) and a
// terminal `cmd.done`. The heartbeat carries elapsed time and the caller's own deadline, never a
// fabricated percentage: the daemon cannot know how far into a trace the agent is, and inventing
// progress is worse than reporting none.
export async function sendCmd(sessionId: string, op: string, args: Record<string, unknown> = {}, timeoutMs = 10_000): Promise<any> {
  checkpoint(sessionId);
  const target=sessions.get(sessionId);
  if(target)await verifyAgentBinding(target);
  else if(deviceRequestScope()?.serial)throw Object.assign(new Error('设备会话不存在'),{code:'TARGET_OFFLINE'});
  checkpoint(sessionId);
  if(target?.route?.kind==='device-runtime'){
    const cmdId=nextCmdId(),startedAt=Date.now();broadcastLive('cmd.start',{cmdId,op,sessionId,timeoutMs});
    const beat=setInterval(()=>broadcastLive('cmd.progress',{cmdId,op,sessionId,elapsedMs:Date.now()-startedAt,remainingMs:Math.max(0,timeoutMs-(Date.now()-startedAt))}),1000);beat.unref();
    try{const result=await sendRuntimeCommand(target,op,args,timeoutMs);broadcastLive('cmd.done',{cmdId,op,sessionId,ok:result.ok!==false,state:'responded',targetStopped:false,elapsedMs:Date.now()-startedAt});return result;}
    catch(error){broadcastLive('cmd.done',{cmdId,op,sessionId,ok:false,state:(error as {uncertain?:boolean}).uncertain?'unknown':'failed',targetStopped:false,elapsedMs:Date.now()-startedAt});throw error;}
    finally{clearInterval(beat);}
  }
  throw Object.assign(new Error('需要已认证的 Device Runtime 会话；未尝试旧 Agent TCP'),{code:'DEVICE_CAPABILITY_REQUIRED'});
}


export const pickSid=(sid?:string)=>{
  sid??=deviceRequestScope()?.session;
  if(sid){const target=sessions.get(sid);if(target)assertSessionScope(target);else if(deviceRequestScope()?.serial)throw new Error('设备会话不存在');return sid;}
  return selectAgentSession([...sessions.values()])?.sessionId;
};

export const sessionForPackage=(pkg:string)=>selectAgentSession([...sessions.values()],{package:pkg})?.sessionId;

export async function recordRuntimeTrace(sid:string,options:Record<string,unknown>){
  const {recordTrace}=await import('./trace_store.ts');
  return recordTrace(DATA_DIR,sid,{...options,confirm:true},(op,args,budget)=>sendCmd(sid,op,args,budget));
}

export async function agentCmd(sid: string | undefined, op: string, args: Record<string, unknown> = {}, timeout = 15_000) {
  const s = pickSid(sid); if (!s) throw new Error('no online agent session');
  return sendCmd(s, op, args, timeout);
}
