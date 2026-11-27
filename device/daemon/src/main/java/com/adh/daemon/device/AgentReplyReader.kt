package com.adh.daemon.device

import com.adh.core.AgentFrame
import com.adh.core.AgentFrameFault
import org.json.JSONObject
import java.io.InputStream

/** Shared by Android hello/reply reads. The connection owner closes its stream on failure. */
internal fun readAgentReply(input: InputStream, maxBytes: Int = AgentFrame.MAX_RESPONSE_BYTES): JSONObject =
    try { AgentFrame.read(input, maxBytes) }
    catch (error: AgentFrameFault) {
        throw DeviceFault("AGENT_INVALID_REPLY", "Agent frame violates JSON/UTF-8 protocol; no repair or replay").also { it.initCause(error) }
    }
