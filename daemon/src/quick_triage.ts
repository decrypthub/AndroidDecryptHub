// quick_triage.ts — Read-only single-call entry point for AI agents.
// Summarizes Host state, connected devices, live Runtime sessions, retained capture counts,
// recent artifacts, and concrete next tool-call templates with zero target mutations.
import { HOST_VERSION } from './version.ts';
import { cachedHostUpdate, compareSemver } from './update_check.ts';
import { getDevices } from './device_host.ts';
import { sessions } from './session_store.ts';
import { captures, capturePackage, capStats, storeLossNote } from './capture_store.ts';
import { dumps } from './artifact_store.ts';
import { getOperations } from './operation_host.ts';
import { inspectSessionControlHealth } from './runtime_gateway.ts';

export interface QuickTriageArgs {
  package?: string;
  session?: string;
  deviceId?: string;
  connectionId?: string;
}

export interface NextStep {
  goal: string;
  tool: string;
  arguments: Record<string, unknown>;
}

export function buildQuickTriage(args: QuickTriageArgs = {}, mcpToolsCount = 0) {
  const pkgFilter = typeof args.package === 'string' && args.package.trim() ? args.package.trim() : undefined;
  const sidFilter = typeof args.session === 'string' && args.session.trim() ? args.session.trim() : undefined;

  const deviceList = getDevices().list();
  const connectedDevices = deviceList.devices.flatMap((d) =>
    d.connections.map((c: any) => ({
      deviceId: d.deviceId,
      connectionId: c.connectionId ?? c.id ?? null,
      transport: c.transport ?? null,
      serial: c.serial ?? null,
      address: c.address ?? d.lanEndpoint?.address ?? null,
      port: c.port ?? d.lanEndpoint?.port ?? null,
      online: d.online && c.online !== false,
      bootId: c.bootId ?? d.lastKnown?.bootId ?? null,
    })),
  );

  const onlineDevices = connectedDevices.filter((d) => d.online);

  const allSessions = [...sessions.values()];
  const matchedSessions = allSessions.filter((s) => {
    if (sidFilter && s.sessionId !== sidFilter) return false;
    if (pkgFilter && s.package !== pkgFilter) return false;
    if (args.deviceId && s.route?.target?.deviceId !== args.deviceId) return false;
    if (args.connectionId && s.route?.connectionId !== args.connectionId) return false;
    return true;
  });

  const sessionRows = matchedSessions.map((s) => ({
    sessionId: s.sessionId,
    package: s.package,
    process: s.process,
    pid: s.pid,
    online: s.online,
    agentVer: s.agentVer ?? null,
    entry: s.entry ?? null,
    deviceId: s.route?.target?.deviceId ?? null,
    connectionId: s.route?.connectionId ?? null,
  }));
  const onlineSessions = sessionRows.filter((s) => s.online);
  const versionMismatches = onlineSessions
    .filter((s) => s.agentVer && s.agentVer !== HOST_VERSION)
    .map((s) => {
      const cmp = compareSemver(s.agentVer!, HOST_VERSION);
      const direction = cmp > 0 ? 'host_behind_agent' : cmp < 0 ? 'agent_behind_host' : 'mismatch';
      const hint =
        direction === 'host_behind_agent'
          ? `Agent ${s.agentVer} != Host ${HOST_VERSION} (phone is newer); run \`adh host update\` (and \`adh update\`) on your PC to match the phone.`
          : direction === 'agent_behind_host'
            ? `Agent ${s.agentVer} != Host ${HOST_VERSION} (phone is older); update the ADH Zygisk module to v${HOST_VERSION} and reboot the device.`
            : `Agent ${s.agentVer} != Host ${HOST_VERSION}; align the PC Host (\`adh host update\`) and phone Zygisk module versions.`;
      return {
        sessionId: s.sessionId,
        package: s.package,
        pid: s.pid,
        agentVer: s.agentVer,
        hostVer: HOST_VERSION,
        direction,
        hint,
      };
    });

  const selectedSession = sidFilter
    ? onlineSessions.find((s) => s.sessionId === sidFilter) ?? sessionRows[0]
    : onlineSessions.length === 1
      ? onlineSessions[0]
      : undefined;
  const effectivePkg = pkgFilter ?? selectedSession?.package;
  const snapFn = (res: string) => getOperations().snapshot(res);
  const controlHealthBySid = new Map(
    onlineSessions.map((s) => [s.sessionId, inspectSessionControlHealth(s.sessionId, snapFn)]),
  );
  const selectedControlHealth = selectedSession ? controlHealthBySid.get(selectedSession.sessionId) ?? null : null;
  const blockedControls = onlineSessions
    .map((s) => ({ sessionId: s.sessionId, package: s.package, pid: s.pid, ...(controlHealthBySid.get(s.sessionId)!) }))
    .filter((h) => !h.writableByAi);

  const relevantCaptures = captures.filter((c) => {
    if (selectedSession && c.sessionId === selectedSession.sessionId) return true;
    if (effectivePkg && capturePackage(c) === effectivePkg) return true;
    return !selectedSession && !effectivePkg;
  });
  const byCat: Record<string, number> = {};
  for (const c of relevantCaptures) {
    const k = String((c as any).cat ?? (c as any).kind ?? 'other');
    byCat[k] = (byCat[k] ?? 0) + 1;
  }

  const relevantDumps = [...dumps.values()]
    .filter((d) => !effectivePkg || d.package === effectivePkg)
    .sort((a, b) => (b.capturedAt ?? 0) - (a.capturedAt ?? 0));

  const recommendedNextSteps: NextStep[] = [];
  if (onlineDevices.length === 0 && onlineSessions.length === 0) {
    recommendedNextSteps.push(
      {
        goal: 'Discover attached USB/ADB phones',
        tool: 'devices',
        arguments: { action: 'discover' },
      },
      {
        goal: 'Connect via USB ADB (use transport="adb", never "usb")',
        tool: 'devices',
        arguments: { action: 'connect', transport: 'adb', serial: '<SERIAL_FROM_DISCOVER>' },
      },
      {
        goal: 'Or connect via phone opt-in LAN debugging (IP + port from ADH Manager)',
        tool: 'devices',
        arguments: { action: 'connect', transport: 'lan', address: '<PHONE_IP>', port: 8762 },
      },
    );
  } else if (onlineSessions.length === 0) {
    const dev = onlineDevices[0];
    recommendedNextSteps.push({
      goal: 'Check phone injection allowlist (only checked packages are injected)',
      tool: 'scope_list',
      arguments: {},
    });
    if (dev) {
      recommendedNextSteps.push({
        goal: 'Refresh live Runtime processes for a package on the connected phone',
        tool: 'process_list',
        arguments: {
          deviceId: dev.deviceId,
          connectionId: dev.connectionId,
          package: effectivePkg ?? '<TARGET_PACKAGE>',
        },
      });
    }
  } else if (selectedSession) {
    recommendedNextSteps.push(
      {
        goal: 'Inspect loaded libraries and memory regions',
        tool: 'maps_query',
        arguments: { session: selectedSession.sessionId, limit: 20 },
      },
      {
        goal: 'Read current capture/hook state without acquiring write control',
        tool: 'capture_controls',
        arguments: { action: 'observe', package: selectedSession.package, session: selectedSession.sessionId },
      },
      {
        goal: 'Inspect retained crypto/TLS/system captures for this target',
        tool: 'live_captures',
        arguments: { session: selectedSession.sessionId, limit: 20 },
      },
      {
        goal: 'Get evidence-based reversing assessment and next call proposal',
        tool: 'analysis_guide',
        arguments: { action: 'assess', topic: 'start', session: selectedSession.sessionId },
      },
    );
  } else {
    recommendedNextSteps.push({
      goal: 'Multiple online sessions exist — re-call quick_triage with an explicit session or package',
      tool: 'quick_triage',
      arguments: { session: onlineSessions[0].sessionId },
    });
  }

  const update = cachedHostUpdate();
  if (selectedControlHealth && !selectedControlHealth.writableByAi && selectedControlHealth.recoveryStep) {
    recommendedNextSteps.unshift(selectedControlHealth.recoveryStep);
  }
  const warnings = [...new Set([
    ...versionMismatches.map((m) => m.hint),
    ...blockedControls.map((b) => b.hint).filter((h): h is string => Boolean(h)),
  ])];
  const hostBehind = versionMismatches.some((m) => m.direction === 'host_behind_agent');
  const agentBehind = versionMismatches.some((m) => m.direction === 'agent_behind_host');
  const versionSkew: 'host_behind_agent' | 'agent_behind_host' | undefined = hostBehind
    ? 'host_behind_agent'
    : agentBehind
      ? 'agent_behind_host'
      : undefined;
  const updateNotice: {
    updateAvailable: boolean;
    hostVersion: string;
    hostUpdate?: ReturnType<typeof cachedHostUpdate> extends infer T ? Exclude<T, null> : never;
    versionSkew?: 'host_behind_agent' | 'agent_behind_host';
    summary: string;
    recommendedCommands: string[];
  } | null = (update?.available || versionMismatches.length > 0)
    ? {
        updateAvailable: Boolean(update?.available || hostBehind),
        hostVersion: HOST_VERSION,
        ...(update ? { hostUpdate: update } : {}),
        ...(versionSkew ? { versionSkew } : {}),
        summary: [
          ...(update?.available ? [`PC Host update available (${update.current} -> ${update.latest}).`] : []),
          ...versionMismatches.map((m) => m.hint),
        ].join(' '),
        recommendedCommands: [
          ...((update?.available || hostBehind) ? ['adh host update', 'adh update'] : []),
        ],
      }
    : null;
  return {
    ok: true,
    readOnly: true,
    ...(updateNotice ? { updateNotice } : {}),
    host: {
      version: HOST_VERSION,
      mcpTools: mcpToolsCount,
      adbEnabled: deviceList.adbEnabled,
      ...(update?.available ? { update } : {}),
      ...(warnings.length ? { warnings } : {}),
    },
    devices: {
      connectedCount: onlineDevices.length,
      totalConnections: connectedDevices.length,
      connections: connectedDevices,
    },
    sessions: {
      total: sessionRows.length,
      online: onlineSessions.length,
      selected: selectedSession ? { ...selectedSession, ...(selectedControlHealth ? { controlHealth: selectedControlHealth } : {}) } : null,
      rows: sessionRows,
      ...(selectedControlHealth ? { controlHealth: selectedControlHealth } : {}),
      ...(blockedControls.length ? { blockedControls } : {}),
      ...(versionMismatches.length ? { versionMismatches } : {}),
    },
    captures: {
      scope: effectivePkg ?? (selectedSession ? selectedSession.sessionId : 'all'),
      retainedCount: relevantCaptures.length,
      byCategory: byCat,
      stats: capStats,
      lossNote: selectedSession ? storeLossNote(selectedSession.sessionId) : null,
    },
    artifacts: {
      total: relevantDumps.length,
      recent: relevantDumps.slice(0, 5).map((d) => ({
        sha256: d.sha256,
        package: d.package,
        kind: d.kind,
        tag: d.tag,
        source: d.source,
        size: d.size,
        capturedAt: d.capturedAt,
      })),
    },
    recommendedNextSteps,
  };
}
