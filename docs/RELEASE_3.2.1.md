# ADH v3.2.1 — JAVA_HOOK long String artifacts, hookId filtering, partial error unwrapping, and batch mounting

> Release date: 2026-12-19 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.1** (`versionCode 43`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.0**

## Fixes in this release (against a real protocol reverse-engineering checklist)

1. **Complete artifact capture of long `String` / `CharSequence` / `org.json.*` in `JAVA_HOOK`**:
   - Text arguments and return values over 512 characters are automatically snapshotted in UTF-8 to the `JAVA_HOOK_BLOB` channel (single blob limit 256 KiB); the original text keeps a 512-character preview and notes the original character count, byte count, and a `blob=jb_<hookId>_<seq>` reference.
   - The Host automatically reassembles, persists, and deduplicates them; the full long JSON/protocol frame can be retrieved byte for byte through `capture_detail(id, includeBlobs=true, blobFormat="utf8")` or `artifact_read(blobId=..., format="utf8")`.
2. **Fix `live_captures` `hookId` filtering not working for `JAVA_HOOK`**:
   - `capture_model.ts` / `capture_store.ts` now extract `hookId` into storage for `JAVA_HOOK` and fall back to parsing it for historical entries, so `live_captures(hookId=N)` supports both Java and Native Hooks.
   - The response adds `legacyTimerOn`, `runtimeOnline`, and `hookStateNote`, eliminating `on: false` misjudgment.
3. **Fix `runtimeState=partial` swallowing errors and output candidate signatures / ClassLoader**:
   - `checkedResponse()` in `runtime_gateway.ts` fully unwraps `operation.response.error` when `operation.state="partial"` / `"failed-before-dispatch"`, automatically classifying `CLASS_NOT_FOUND` / `METHOD_NOT_FOUND` / `AMBIGUOUS_METHOD`.
   - When a `java_hook` method signature does not match, it directly attaches up to 12 real candidate overload signatures; when `java_enum` / `java_hook` class loading fails, it includes the actual `ClassLoader` and full exception details.
4. **`java_hook` batch mounting and safe object `toString()`**:
   - Added `java_hook(action="batch", targets=[...])` (1..16 targets), mounting multiple heterogeneous targets in one `_operation` with per-item receipts.
   - For business objects that override `Object.toString()` (such as Kotlin data/sealed classes), safely outputs `<ClassName>: <toString>` under re-entry guards and exception isolation (text over 512 characters is likewise automatically persisted as a blob).
5. **`capture_controls` incremental `patch` and `capture_start` guidance**:
   - `save`/`apply` in `capture_controls` adds `patch` incremental merging; passing `session` automatically fills in the package name and device ID; the `capture_start` description explicitly notes that `device-runtime` should prefer `capture_controls`.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.1.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.1-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.0`), or update the source and run `pip install -U android-decrypt-hub`.
