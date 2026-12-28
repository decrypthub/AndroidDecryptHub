# ADH v3.2.5 — Multi-ClassLoader Java Hook, receiver (`this`) and hit-time filtering, automatic TLS provider resolution, HTTP streaming decompression, and update-mirror fallback

> Release date: 2026-12-21 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.5** (`versionCode 47`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.3**

## Additions and fixes in this release

### I. Agent core capabilities and preventing false success

1. **Full-process multi-ClassLoader lookup for `java_hook` / `java_enum` / `java_call` (#1)**:
   - Added shared resolver `adh_jni_find_class`: prefers the main app `PathClassLoader` (fast path, zero overhead); on miss, iterates in order over the `WebViewFactory` provider, packages loaded by `ActivityThread`, `contextClassLoader` of all threads, and active `BaseDexClassLoader` / `ClassLoader` instances on the ART heap (covering dynamic dex, plugins, risk-control SDKs, and WebView `CookieManagerAdapter`).
   - Paired with a 2-second `jweak` weak-reference cache, avoiding repeated heap traversal when batch-querying non-existent classes; on lookup failure the error explicitly states the number of ClassLoaders searched.
2. **Java Hook events add receiver (`this`) rendering (#2)**:
   - `AdhJavaHookBridge` safely renders `this` for non-static instance methods (for example `URL.openConnection()` directly outputs the full URL), returned via the `this` field of `JAVA_HOOK` events and `lastThis` in `java_hook(action="status")`.
3. **`java_hook` hit-time filtering and flow control (#3)**:
   - `java_hook` (including `hook` / `hookAll` / `batch`) adds `filter` (matches `this`/`arg`/`ret`/`error` substrings), `maxEvents`, and `throttleMs`, reducing noise directly inside the target-process callback without changing the original method execution; `status` adds `emittedEvents` / `filteredEvents` / `limitedEvents` / `throttledEvents` counters.
4. **Reject silent installation of abstract / interface methods (#4)**:
   - Installation checks `Modifier.isAbstract`, rejects abstract/interface methods, and returns structured error code `ABSTRACT_METHOD` with guidance to the concrete implementation class; `hookAll` automatically skips abstract methods.
5. **Automatic resolution when TLS `modules.crypto = "libssl.so"` selects the provider by mistake (#9)**:
   - When `cryptoModule` points to the symbol exporter (such as `libssl.so`) rather than the caller, the Agent identifies this via `dladdr` and instead mounts the actual importer's GOT slots (such as `libjavacrypto.so`), no longer silently producing a 0-hit false success, and returns `tlsResolvedFromProvider: true` and `tlsNote` in `capture_start` / `capture_controls apply`.

### II. Host protocol reconstruction, encoding, performance, and CLI / Manager experience

6. **`http_exchanges` streaming decompression of unfinished gzip and unmatched-response fix (#7)**:
   - For truncated `gzip` / `deflate` / `br` responses, switch to best-effort streaming prefix decompression (`Z_SYNC_FLUSH` / `BROTLI_OPERATION_FLUSH`), avoiding truncation directly causing `bodyText: ""` and misclassifying `binary: true`.
   - Orphaned `SSL_read` responses not paired with `SSL_write` are explicitly marked `(unmatched response) <statusLine>` with a diagnostic explanation, no longer disguised as a request line.
7. **HTTP JSON responses uniformly add `; charset=utf-8` (#8)**:
   - Host HTTP routes and error responses default to `application/json; charset=utf-8`, eliminating the garbled-Chinese-`op`-field chain when non-UTF-8 Windows clients read them.
8. **`java_hook batch` negative cache and `capture_controls apply` streamlined readback (#5 / #6)**:
   - `java_hook(action="batch")` caches missing classes within the batch on `CLASS_NOT_FOUND` to avoid repeated round trips.
   - `capture_controls apply` skips redundant RPCs for unchanged policies and when Java capture is not started, and adds `armedSummary` to the response (active methods, total slots, TLS/Java effective state).
9. **Fallback for update checks without a proxy in China and CLI history-directory reuse**:
   - Phone Manager (`UpdateJson.kt`) and desktop Host (`update_check.ts`) prefer `raw.githubusercontent.com`, with 3 built-in jsDelivr CDN mirrors as fallbacks in order and remembering the last working source; the Manager home screen "check failed" row supports direct tap-to-retry.
   - `adh host start` (`0.5.3`) persists and automatically reuses the historical `hostDir` in `~/.config/adh/host.json`, so the Host can be started directly from any working directory.
   - `analysis_guide(topic="stuck")` adds the template "hook a boot class `JSONObject.put` + `stack:true` to pierce dynamic ClassLoaders".

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.5.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.5-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.3`), or run `pip install -U android-decrypt-hub`.
