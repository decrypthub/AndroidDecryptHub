# P0: Scope, Settings, and Non-Destructive Initialization

2026-11-16. This document describes implemented Host source behavior; it is not deployed to the currently running service. Corresponds to audit findings F01, F02, F04. Subsequent P1 has added tasks/control: writes require version metadata, and explicit startup separately initializes a private operations ledger; see [P1_OPERATIONS.md](P1_OPERATIONS.md). Device identity/multi-device control and USB/LAN unification are still implemented in later phases.

## Scope Updates

`writeScopePackages` re-reads the complete scope.json before writing and replaces only packages. Existing policy (including false switches and old entries not currently in scope) and unknown top-level/nested fields remain unchanged; version/mode follow the latest document. Updates are rejected when input is missing, unreadable, or corrupt.

The default ADB writer uses a separate upload/staging file, sets owner/mode/SELinux label in the root directory, then renames to replace, no longer cp-overwriting the configuration being read. Read-back verifies the complete JSON, not just the package list. The ScopeIO injection point is for tests; product calls continue to use the existing ADB path.

This round did not change the phone protocol, Kotlin/C++ constants, or the Manager's write method; one cannot claim based on atomic rename that concurrent overwrite across phone/Host is solved. Shared revision/CAS belongs to later control-layer work.

## Unified Settings Entry Point

MCP `settings(action=patch)`, HTTP `POST /api/config`, and `POST /api/settings/import` all call `settings_service.patchSettings`:

1. Normalize the patch in a separate candidate configuration; commits within the same process are queued and executed serially.
2. Atomic save via temp file write, fsync, rename; if save fails, do not publish in-memory state and do not touch the target.
3. Publish configuration; when enabled/target modules are involved, wait for actual capture install/stop results for all relevant targets.
4. Return persisted, runtimeApplied, per-target runtime.targets, errors, and deferred-effect fields. If save succeeds but target fails: ok=false, persisted=true; HTTP returns 502, MCP marks isError. Save failure is HTTP 500, invalid config is 400.

Output filtering takes effect immediately for subsequent ingestion; ui/retention changes do not reinstall hooks. startup takes effect for future hello; autoDumpDex takes effect for future automatic capture starts, and the response's deferred states this. The current global capture.enabled scope keeps its original semantics; per-target authorization and takeover converge in later phases.

Retention policy only saves configuration and returns maintenanceRequired; it does not delete historical records in the settings request. All MCP tool results with ok=false also carry isError=true, avoiding wrapping business failure as tool success.

## Initialization and Storage

- Importing state, service, and MCP/HTTP modules creates no directories, does not replay history, does not open SQLite, does not clean data, and does not access the device or listen on ports.
- The normal executable entry point index.ts calls `initializeHost()` before listening; it restores settings, events, artifacts, and bounded in-memory capture views. Recovery is idempotent, does not trim disk by age/count, and does not alter source sidecars; when package source is missing, only the in-memory view is supplemented.
- DEX SQLite is opened lazily during actual index operations. Existing corrupt caches are not rebuilt just because the tool registry is imported.
- New dump/capture writes preserve disk history; memory views remain bounded and record evictions. Startup and session periodic sweep do not reclaim artifacts. Capture IDs continue restored history when a new drain loop starts.
- When environment variables are unset, the old layout is kept: repo captures/ and adhd-data/. After setting ADH_DATA_DIR, dumps default to captures/ under that root, and no longer fall through to repo captures/. ADH_CAPTURES_DIR can explicitly specify an independent artifact root.
- **Users upgrading from an old external DATA_DIR**: dumps from old versions may still be in repo captures/. The new version will not move or delete them; to keep reading the old directory, explicitly set ADH_CAPTURES_DIR to that old directory at the upgrade entry, then separately arrange data migration. Do not point to the operator's old directory just for testing.

New test entry points remove inherited ADH_DATA_DIR/ADH_CAPTURES_DIR, then assign each test process a temporary default root. Manual import only gets the registry and no longer auto-loads history; standalone Host clients needing full history should explicitly call initializeHost.

## Explicit Maintenance

The following interfaces assume the updated Host and were not executed on the current live scene this round:

```text
MCP settings {"action":"maintenance"}                         # Preview
MCP settings {"action":"maintenance","dryRun":false,"confirm":true}  # Execute
GET  /api/maintenance                                       # Preview
POST /api/maintenance {"dryRun":false,"confirm":true}        # Execute
```

Default dryRun=true. Explicit dryRun=false without confirm=true is refused. Preview returns artifact count/bytes under the then-current policy, per-package capture counts and errors, without capture contents; execution recomputes under the current policy and reports actual deleted counts and failures. It is not a cross-request transaction or task pin system; persistent tasks and evidence reference protection are added after P1.

This round removes automatic disk trimming from the startup, periodic sweep, new dump, settings save, and capture append paths. Disk retention policy must be explicitly executed through the above maintenance entry; in-memory ring/view capacity remains bounded. The existing REST data/clear is another explicit deletion entry and its original semantics are unchanged.

## Verification and Boundaries

Added scope fake IO, MCP/panel/import real HTTP handler + fake agent, and temp file subprocess tests. Device subprocesses are replaced/refused before service modules are imported; HTTP only listens on a system-assigned loopback test port. Old captures, old artifacts, and corrupt SQLite are all generated synthetic data.

Covers policy/unknown field preservation, corrupt input write refusal, full read-back, three-entry start/stop/failure/retention consistency, atomic save failure not changing runtime state, concurrent settings commits, pure import and idempotent recovery preserving file bytes/mtime, explicit maintenance confirmation, new artifacts not clearing history, and new capture IDs not duplicating. Host regression and typecheck results see PROGRESS.md; no on-device injection/upgrade acceptance was run.

Final signal this round: new isolated regression 25/25, full Host regression 489/489 (0 fail / 0 skip), typecheck rc=0, v71 tools=91/problems=0, commit diff whitespace check passed.
