# ADH v3.2.0 — Full official-website visual redesign for Manager & six Agent field-stability upgrades

> Release date: 2026-12-19 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.0** (`versionCode 42`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.0**

## Key updates in this release

### 1. ADH Manager four-page visual redesign (aligned with DecryptHub official design language)
- **Official brand icon and restrained typography**: uses the official raven SVG vector paths (`281×251`, 8 independent paths), removes outer frames and duplicated stacking of home-screen information, and consolidates status and core metrics into minimalist graphical cards.
- **Appearance switching**: supports system-follow / light / dark three-state theme switching with persistence.
- **Apps page redesign**: adds **Enabled / Personal / System** three-tab filtering, moves the switch into the right-side three-dot menu, and shows enablement directly through card status visuals.
- **Jitter-free page switching and fallback fix**: eliminates `Scaffold` nesting and progress-bar layout jitter during page switches; fixes `ScopeScreen` where `runCatching` swallowed `CancellationException` on `ON_RESUME` re-entry and caused a brief error prompt.

### 2. Six Agent field-usability fixes
1. **Control lease hardening and kill-free process recovery**:
   - Runtime leases are negotiated up to the Agent-declared limit (up to `120s`), with an expanded renewal window and retries on transient busy/offline/version-conflict conditions, so leases no longer drop easily.
   - Added an explicit recovery path: `capture_controls(action="recover", disposition="retain"|"cleanup")` and `adh control recover --session <sid>`, supporting direct recovery of control while retaining on-site evidence when a lease expires, residual resources exist, or orphaned leases exist, without killing the target process.
2. **Eliminate false success in `capture_start` / `recipe http_capture`**:
   - When 0 hooks are installed, return `ok: false, on: false, code: "NO_HOOKS_INSTALLED"` plus an actionable `hint`; `http_capture` explicitly exposes `captureArmed` and `captureError`.
3. **Complete artifact capture of large `byte[]` in `java_hook`**:
   - `byte[]` arguments/return values over `1024 B` are automatically snapshotted (single blob limit `256 KiB`, written to `JAVA_HOOK_BLOB` in `12 KiB` chunks); the original text keeps a short hex preview with a `blob=jb_<hookId>_<seq>` reference; the Host reassembles them, persists them, and deduplicates them in the artifact store.
   - `capture_detail` automatically attaches `blobs[]` metadata and supports `includeBlobs/blobOffset/blobLimit/blobFormat`; the new read-only tool `artifact_read` (total MCP tools 97) supports paged reading of full bytes by `blobId` or `sha`.
4. **Address embedded `.so` files inside split-APKs by module name**:
   - Agent `mem.c` / `got.c` use `dl_iterate_phdr` to recognize `split_config.*.apk!/lib/.../*.so` mapped regions and annotate the real `.so` path, so `memory_maps` / `maps_query` / `native_symbols` / `native_hook` can address by module name directly.
5. **Agent-friendly paging and summary output**:
   - `memory_maps` / `maps_query` default to `limit: 100`, support `offset`/`nextOffset` paging and `summary: true` aggregation by module (pass `raw: true` when full raw data is needed).
   - `http_exchanges` defaults to `summary` mode (`limit: 20`, outputs only request line, status, length, and a 160-character preview), supports `host`/`url`/`method`/`status`/`offset` filters, and drills down to the full body on demand via `seq:<N>` or `includeBodies: true`.
6. **Unwrap nested errors**:
   - `checkedResponse()` unwraps embedded business errors layer by layer and preserves the real inner error code (`CONTROLLER_BUSY` / `NO_HOOKS_INSTALLED` / `CONTROLLER_EXPIRED`, etc.), so the root cause is no longer masked by the outer `DEVICE_OPERATION_FAILED`.

## Verification summary

- **Offline gate**: `check_release_versions` (`3.2.0 / code 42`), `check_docs_index`, `test_docs_index` (19/19), `test_module_scripts`, `test_host_release`, `generate_mcp_docs --check`, `daemon` TypeScript and full unit tests (1,032 passed), Android Gradle `:core:test :daemon:testReleaseUnitTest :manager:testReleaseUnitTest`, and `adh-cli` pytest (61 passed) all passed.
- **Physical-device testing (PGP110 / Android 15 / SukiSU Ultra)**:
  - On a physical device, the new Manager UI verified jitter-free four-page switching, three-tab filtering, and working appearance switching.
  - Confirmed on `com.spotify.music`: `memory_maps(summary=true)` compressed 3,706 regions into 1,897 B; `native_symbols(module="liborbit-jni-spotify.so")` successfully resolved 2,242 real symbols from `split_config.arm64_v8a.apk`; `capture_start` honestly returned `NO_HOOKS_INSTALLED` for an invalid module; `capture_controls(action="recover", disposition="retain")` successfully recovered a 120s lease on `CONTROLLER_BUSY` without restarting the target process.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.0.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.0-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.0`), or run `pip install -U android-decrypt-hub` to upgrade to **0.5.0**.
