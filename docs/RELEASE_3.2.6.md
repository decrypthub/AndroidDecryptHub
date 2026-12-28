# ADH v3.2.6 — ART ClassLinker dynamic ClassLoader traversal, Chunked+Gzip Chinese-text streaming reassembly, TLS provider self-slot exclusion, and capture diagnostics enhancements

> Release date: 2026-12-22 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.6** (`versionCode 48`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.4**

## Fixes and enhancements in this release

### I. Agent runtime and dynamic ClassLoader

1. **Replace the broken `VMDebug` lookup with the real ART `ClassLinker::VisitClassLoaders`**:
   - Added `agent/src/runtime/art_classloaders.cpp`: locates `art::ClassLinker*` in `Runtime::instance_` with zero hardcoded offsets via the `_ZTVN3art11ClassLinkerE` exported by `libart.so`, traverses `ClassLinker::VisitClassLoaders` under `ScopedGCCriticalSection` + `ScopedSuspendAll` protection, and converts GC-safe local references via `JNIEnvExt::NewLocalRef`, truly covering dynamic `DexClassLoader` / `InMemoryDexClassLoader` instances not attached to a thread or `ActivityThread` (plugins, dynamic DEX, risk-control SDKs).
   - `collect_secondary_loaders` moves ART `ClassLinker` traversal to the front as the preferred hot path; on a hit it skips the expensive `Thread.getAllStackTraces()`, and completes the fallback chain with `android.app.ApplicationLoaders.mLoaders`.
2. **TLS automatic provider resolution excludes its own GOT slots and supports multi-mapped libraries**:
   - Added `adh_capture_got_replace_excluding` and `adh_resolve_sym_all`: when `modules.crypto` points to an exporter library (such as `libssl.so`), automatically traverse all executable mappings in the process and mount only the GOT slots of external caller modules, excluding the provider's own internal slots, avoiding the false success of "0 caller hits yet reporting installed".

### II. Host HTTP reassembly, Java Trace, and capture control

3. **`http_exchanges` improved `chunked + gzip` Chinese-text streaming reassembly and fault tolerance**:
   - For truncated `Transfer-Encoding: chunked` responses, strip chunk frames first before streaming prefix decompression (`Z_SYNC_FLUSH` / `BROTLI_OPERATION_FLUSH`), fixing the guaranteed streaming decompression failure caused by chunk frame headers.
   - On truncation or reaching the text limit, safely trim 1–3 trailing bytes of an incomplete multibyte UTF-8 sequence, preventing Chinese JSON from being misclassified as `binary: true` and yielding `bodyText: ""`.
   - 0-byte `Content-Encoding: gzip` responses no longer falsely report decompression failure; when the chunk tail is corrupted, the parsed status line, response headers, and preceding complete chunks are retained.
4. **`JAVA_HOOK` instance `this` exposed to `java_trace` and display projection**:
   - `JavaTraceMethod.lastThis` / `timeline[].this` in `java_trace` and `captureDisplayFields` now render the `this` field, so argument-free instance methods (such as `URL.openConnection()`) show the calling object in both lists and traces.
5. **`capture_controls` per-step timing diagnostics and stale credential echo**:
   - `capture_controls(action="apply")` adds per-step `timingsMs` (`preflight` / `drain` / `stop` / `select` / `policy` / `start` / `readback` / `total`) to help locate timing bottlenecks.
   - On `STALE_CAPTURE_CONFIG` failure it directly exposes `currentRevision`; on `STALE_CAPTURE_RUNTIME` failure it exposes both `currentRevision` and `currentRuntimeToken`, reducing re-query round trips.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.6.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.6-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.4`), or run `pip install -U android-decrypt-hub`.
