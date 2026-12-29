// Fail-closed guided recovery plans for UNKNOWN_EXECUTION / controller-unknown / device unresolved states.
// Pure leaf module (no daemon imports). NEVER executes, resolves, releases or replays anything itself:
// it only returns descriptions/templates naming which calls require operator credential and explicit acknowledgement.

export interface RecoveryStep {
  step: number;
  id: string;
  title: string;
  tool: string;
  arguments?: Record<string, unknown>;
  requiresOperator: boolean;
  readOnly: boolean;
  cli?: string;
  sourceOfParams?: string;
  note?: string;
}

export interface UnknownNextStepsOptions {
  operationId?: string;
  resource?: string;
  session?: string;
  deviceId?: string;
  deviceUnresolved?: boolean;
  includeDeviceSteps?: boolean;
  disposition?: 'retain' | 'cleanup';
}

export function sessionFromTargetResource(resource?: string): string | undefined {
  if (typeof resource !== 'string') return undefined;
  const m = /^target:([^:]+):/.exec(resource);
  return m ? m[1] : undefined;
}

function jsonInline(v: unknown): string {
  return JSON.stringify(v);
}

export function buildUnknownExecutionPlan(opts: UnknownNextStepsOptions = {}): { safety: string; nextSteps: RecoveryStep[] } {
  const resource = opts.resource?.trim() || undefined;
  const session = opts.session ?? sessionFromTargetResource(resource);
  const disposition = opts.disposition ?? 'retain';
  const scope: Record<string, unknown> = resource ? { resource } : session ? { session } : { resource: '<resource from operations(action="snapshot")>' };
  const scopeCli = resource ? `--resource ${resource}` : session ? `--session ${session}` : '--resource <resource>';
  const steps: RecoveryStep[] = [];

  const push = (s: Omit<RecoveryStep, 'step'>) => steps.push({ step: steps.length + 1, ...s });

  push({
    id: 'inspect_original_operation',
    title: 'Inspect the original uncertain operation and its evidence (never replay it blindly)',
    tool: 'operations',
    readOnly: true,
    requiresOperator: false,
    ...(opts.operationId
      ? { arguments: { action: 'get', id: opts.operationId, includeResult: true } }
      : { arguments: { action: 'list', limit: 50 } }),
    ...(opts.operationId
      ? { cli: `adh tasks get ${opts.operationId} --include-result --json` }
      : { cli: `adh call operations --arguments ${jsonInline({ action: 'list', limit: 50 })} --unwrap --json` }),
    sourceOfParams: 'operationId is the `_operation.id` returned by the failed/timed-out write, or from operations snapshot `uncertainOperations` / `uncertainResources`.',
    note: `mayHaveExecuted can be true (unknown side effects). Resolving acknowledges inspection; it never re-runs the original effect.${resource ? ` Bound resource: ${resource}.` : ''}`,
  });

  if (opts.deviceId || opts.deviceUnresolved || opts.includeDeviceSteps) {
    const deviceId = opts.deviceId ?? '<deviceId from operations effects or devices(action="list")>';
    push({
      id: 'device_info_live_revision',
      title: 'If device writes are also blocked (or the unknown was a device mutation): read LIVE device info and unresolvedOperations',
      tool: 'devices',
      readOnly: true,
      requiresOperator: false,
      arguments: { action: 'info', deviceId },
      cli: `adh call devices --arguments ${jsonInline({ action: 'info', deviceId })} --unwrap --json`,
      sourceOfParams: 'Read LIVE `stateRevision` (from device.info result, possibly nested under result.result), `bootId` (top-level bootId of devices reply or result), `daemonInstanceId` (in result) and `unresolvedOperations` from THIS reply.',
      note: 'Do NOT use devices(action="list") cached `lastStateRevision` — it is a keepalive observation and causes STALE_DEVICE_STATE. Inspect each unresolved entry first via devices(action="call", method="operations.get", params={operationId: "<deviceOperationId>"}). Skip device resolve steps below if device.info unresolvedCount is 0.',
    });
    push({
      id: 'device_resolve_unresolved',
      title: 'Resolve each device-ledger unknown operation explicitly (requires operator; refresh device.info before EVERY resolve)',
      tool: 'devices',
      readOnly: false,
      requiresOperator: true,
      arguments: {
        action: 'call',
        method: 'operations.resolve',
        deviceId,
        bootId: '<bootId from fresh devices(action="info")>',
        daemonInstanceId: '<daemonInstanceId from fresh devices(action="info")>',
        expectedDeviceRevision: '<live stateRevision from fresh devices(action="info")>',
        params: { operationId: '<deviceOperationId from unresolvedOperations>', acknowledge: true },
      },
      sourceOfParams: 'stateRevision / bootId / daemonInstanceId must come from a fresh devices(action="info") taken AFTER any previous resolve (each device write advances stateRevision; reusing an old value yields STALE_DEVICE_STATE).',
      note: 'Operator credential required (ADH_OPERATOR_TOKEN via --operator or operator MCP principal). Using CLI `adh call devices --arguments ... --auto-control --operator` (or MCP stdio) fills the Host `_operation` CAS automatically; raw HTTP tools/call must also pass fresh Host `_operation:{expectedRevision,controlEpoch,hostEpoch}` from operations(action="snapshot") for device:' + (opts.deviceId ?? '<deviceId>') + '. Note: executing this write as operator takes operator control on device:' + (opts.deviceId ?? '<deviceId>') + ', so release device:' + (opts.deviceId ?? '<deviceId>') + ' back to AI afterward.',
    });
    const deviceResource = `device:${deviceId}`;
    if (resource !== deviceResource) {
      push({
        id: 'device_release_operator_hold',
        title: `Release operator hold on ${deviceResource} taken during device operations.resolve (otherwise AI writes on this device fail with CONTROL_HELD)`,
        tool: 'operations',
        readOnly: false,
        requiresOperator: true,
        arguments: {
          action: 'release',
          resource: deviceResource,
          _operation: {
            expectedRevision: `<revision from fresh operations(snapshot, resource="${deviceResource}") AFTER device resolve>`,
            controlEpoch: `<epoch from fresh operations(snapshot, resource="${deviceResource}") AFTER device resolve>`,
            hostEpoch: `<hostEpoch from fresh operations(snapshot, resource="${deviceResource}") AFTER device resolve>`,
          },
        },
        cli: `adh control release --resource ${deviceResource} --operator --json`,
        sourceOfParams: `Fresh operations(action="snapshot", resource="${deviceResource}") taken AFTER the last device operations.resolve. Skip if no device operations.resolve was run.`,
        note: 'Running device-level operations.resolve as operator automatically takes operator control on device:<deviceId>; releasing only target:<sid> leaves device:<deviceId> held.',
      });
    }
  }

  push({
    id: 'host_snapshot_before_resolve',
    title: 'Take a fresh Host control snapshot to obtain mandatory _operation CAS fields',
    tool: 'operations',
    readOnly: true,
    requiresOperator: false,
    arguments: { action: 'snapshot', ...scope },
    cli: `adh control snapshot ${scopeCli} --json`,
    sourceOfParams: 'From snapshot reply: revision -> _operation.expectedRevision; epoch -> _operation.controlEpoch; hostEpoch -> _operation.hostEpoch; full `resource` string also returned.',
    note: 'operations(action="resolve") FAILS with CONTROL_REQUIRED if _operation is omitted. Snapshot values are mandatory.',
  });

  push({
    id: 'host_resolve_unknown',
    title: 'Resolve Host unknown with explicit operator acknowledgement (also clears cached runtime controller unknown)',
    tool: 'operations',
    readOnly: false,
    requiresOperator: true,
    arguments: {
      action: 'resolve',
      ...scope,
      acknowledge: true,
      _operation: {
        expectedRevision: '<revision from step operations(snapshot)>',
        controlEpoch: '<epoch from step operations(snapshot)>',
        hostEpoch: '<hostEpoch from step operations(snapshot)>',
      },
    },
    cli: `adh control resolve ${scopeCli} --acknowledge --operator --json`,
    sourceOfParams: '_operation fields come from the immediately preceding fresh operations(action="snapshot") (replace the <...> placeholders with numbers; CLI `adh control resolve` fetches a fresh snapshot automatically when versions are omitted).',
    note: 'Requires operator credential (ADH_OPERATOR_TOKEN). Host also calls clearResolvedRuntimeController(resource) so the in-memory controller unknown quarantine is cleared. Never replays effects. After resolve, control.owner stays "operator", so next step releases it back to AI.',
  });

  push({
    id: 'host_release_operator_hold',
    title: 'Release operator hold back to AI (resolve/takeover leave owner="operator", otherwise AI writes fail with CONTROL_HELD)',
    tool: 'operations',
    readOnly: false,
    requiresOperator: true,
    arguments: {
      action: 'release',
      ...scope,
      _operation: {
        expectedRevision: '<revision from a NEW operations(snapshot) AFTER resolve>',
        controlEpoch: '<epoch from a NEW operations(snapshot) AFTER resolve>',
        hostEpoch: '<hostEpoch from a NEW operations(snapshot) AFTER resolve>',
      },
    },
    cli: `adh control release ${scopeCli} --operator --json`,
    sourceOfParams: 'MUST take a NEW operations(action="snapshot") AFTER resolve and BEFORE release (resolve bumped revision and epoch). CLI `adh control release` auto-snapshots at call time.',
    note: 'Skip only if operator intentionally keeps control (AI writes stay paused while owner="operator" or paused=true).',
  });

  push({
    id: 'recover_runtime_controller',
    title: 'Recover a fresh runtime controller lease via capture_controls(action="recover") AS AI, AFTER operator release',
    tool: 'capture_controls',
    readOnly: false,
    requiresOperator: false,
    arguments: {
      action: 'recover',
      session: session ?? '<sessionId>',
      disposition,
      _operation: {
        expectedRevision: '<revision from fresh operations(snapshot) AFTER release>',
        controlEpoch: '<epoch from fresh operations(snapshot) AFTER release>',
        hostEpoch: '<hostEpoch from fresh operations(snapshot) AFTER release>',
      },
    },
    cli: `adh call capture_controls --arguments ${jsonInline({ action: 'recover', session: session ?? '<sessionId>', disposition })} --auto-control --json`,
    sourceOfParams: 'Fresh snapshot AFTER release (release bumped epoch/controlEpoch). Run as AI (no --operator) so the new runtime lease binds to the AI controlEpoch; --auto-control fetches fresh _operation automatically.',
    note: 'disposition="retain" preserves existing hooks; "cleanup" removes prior-epoch hook resources first. If the target process crashed and session is offline, restart the app and rediscover via process_list / analyze_app instead of recovering an offline session.',
  });

  return {
    safety: 'Fail-closed guide only: nothing is executed automatically, unknown effects are never replayed, and resolve/release require explicit operator acknowledgement.',
    nextSteps: steps,
  };
}

/** Array form attached directly to `nextSteps` fields on error/operation replies. */
export function unknownExecutionNextSteps(opts: UnknownNextStepsOptions = {}): RecoveryStep[] {
  return buildUnknownExecutionPlan(opts).nextSteps;
}

export function unknownExecutionHint(message = ''): string {
  const isDevice = /device has unresolved|unresolved side effects/i.test(message);
  const plan = buildUnknownExecutionPlan({ includeDeviceSteps: isDevice });
  const chosen = plan.nextSteps.filter((s) =>
    isDevice ? true : !s.id.startsWith('device_'));
  const cliSeq = chosen
    .filter((s) => s.cli && s.id !== 'host_resolve_unknown' && s.id !== 'host_release_operator_hold')
    .map((s) => s.cli)
    .join(' ; ');
  const stepsText =
    '(1) inspect original op via operations(action="get", id=<opId>, includeResult=true) (never replay); ' +
    (isDevice ? '(1b) device unresolved: read LIVE devices(action="info", deviceId=...) stateRevision/bootId/daemonInstanceId (NOT devices list lastStateRevision) and for each unresolvedOperations entry run devices(action="call", method="operations.resolve", ..., params={operationId, acknowledge:true}) with operator credential, refreshing info before each, then release operator hold on device:<deviceId> (`adh control release --resource device:<deviceId> --operator`); ' : '') +
    '(2) operations(action="snapshot", resource=...) -> operator operations(action="resolve", resource=..., acknowledge=true, _operation={expectedRevision:revision, controlEpoch:epoch, hostEpoch:hostEpoch from that snapshot}) (clears controller unknown too; requires operator credential); ' +
    '(3) NEW snapshot AFTER resolve -> operator operations(action="release", ...) so AI is not left CONTROL_HELD (resolve keeps owner="operator"); ' +
    '(4) as AI run capture_controls(action="recover", session=..., disposition="retain"|"cleanup") (or adh call capture_controls --auto-control) to bind a fresh runtime lease.';
  return `Fail-closed recovery (never auto-resolve or replay): ${stepsText} Copy-pasteable CLI sequence (CLI auto-snapshots where needed): ${cliSeq}`;
}

export function staleDeviceStateHint(message = ''): string {
  const unsafeRetry = /unknown|timed out|timeout|mayHaveExecuted/i.test(message);
  return (
    (unsafeRetry ? 'Do not retry blindly if the earlier attempt timed out or returned UNKNOWN_EXECUTION — inspect via operations(action="get") or devices(action="reconcile") first. ' : '') +
    'STALE_DEVICE_STATE rejected the write before dispatch because expectedDeviceRevision is stale. Call devices(action="info", deviceId=...) for LIVE stateRevision, bootId and daemonInstanceId — do NOT use devices(action="list") cached lastStateRevision (keepalive snapshot). Then submit the exact same intended write once via `adh call devices --arguments ... --auto-control` (or MCP with fresh Host _operation from operations(action="snapshot")) passing fresh expectedDeviceRevision, bootId and daemonInstanceId.'
  );
}

export function postResolveNextSteps(resource: string, owner: string | undefined, session?: string): RecoveryStep[] {
  if (owner === 'operator') {
    const steps: RecoveryStep[] = [
      {
        step: 1,
        id: 'release_operator_after_resolve',
        title: 'Control is still held by operator after resolve (owner="operator"); take a fresh snapshot and release to AI so subsequent AI writes do not fail with CONTROL_HELD',
        tool: 'operations',
        readOnly: false,
        requiresOperator: true,
        arguments: {
          action: 'release',
          resource,
          _operation: {
            expectedRevision: '<revision from fresh operations(snapshot) AFTER resolve>',
            controlEpoch: '<epoch from fresh operations(snapshot) AFTER resolve>',
            hostEpoch: '<hostEpoch from fresh operations(snapshot) AFTER resolve>',
          },
        },
        cli: `adh control release --resource ${resource} --operator --json`,
        note: 'Host does not auto-release operator control (fail-closed). CLI auto-snapshots post-resolve state.',
      },
    ];
    if (session) {
      steps.push({
        step: 2,
        id: 'recover_runtime_after_release',
        title: 'As AI (after release), call capture_controls(action="recover", disposition="retain") to establish a fresh runtime lease on the new controlEpoch',
        tool: 'capture_controls',
        readOnly: false,
        requiresOperator: false,
        arguments: {
          action: 'recover',
          session,
          disposition: 'retain',
          _operation: {
            expectedRevision: '<revision from fresh snapshot AFTER release>',
            controlEpoch: '<epoch from fresh snapshot AFTER release>',
            hostEpoch: '<hostEpoch from fresh snapshot AFTER release>',
          },
        },
        cli: `adh call capture_controls --arguments ${jsonInline({ action: 'recover', session, disposition: 'retain' })} --auto-control --json`,
      });
    }
    return steps;
  }
  return [{
    step: 1,
    id: 'recover_runtime_if_needed',
    title: session
      ? 'Host unknown is resolved; if subsequent writes hit STALE_CONTROL or CONTROLLER_EXPIRED, call capture_controls(action="recover", disposition="retain")'
      : 'Host unknown is resolved; use a fresh operations snapshot for subsequent writes',
    tool: session ? 'capture_controls' : 'operations',
    readOnly: false,
    requiresOperator: false,
    arguments: session
      ? { action: 'recover', session, disposition: 'retain' }
      : { action: 'snapshot', resource },
    ...(session ? { cli: `adh call capture_controls --arguments ${jsonInline({ action: 'recover', session, disposition: 'retain' })} --auto-control --json` } : {}),
  }];
}
