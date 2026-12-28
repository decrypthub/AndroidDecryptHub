# PROGRESS Historical Archive — v0.2 to v1.0

> This file is a read-only historical record preserving old version status, plans at the time, and session logs; the content may be outdated.
> For current status and the only valid to-dos, see [PROGRESS.md](../PROGRESS.md) only; do not restore old "next steps" from this archive.

## Historical Phase — ✅ v0.2 – v1.0 fully implemented and verified item by item (archived)

**v0.2 – v1.0 fully implemented and verified item by item: `tools/verify_all.sh` = 26/26 PASS (physical Pixel 6 Pro / host). No Blocked. Loop stopped (cron deleted).**

Full forensics pipeline (modules A–V + idhd analysis + MCP + Web), all verified on physical device / host:
simulated injection → maps/memory dump (so reconstruction, dex repair) → **ART structural real dex capture** →
**plaintext-boundary AES capture + TLS plaintext capture + network↔crypto correlation** → anti-analysis observation (+neutralization) + tamper-resistance diagnostics →
live object introspection → dex search/xref/method body recovery → native disassembly/analysis/constant scanning/svc scanning →
**function-level trace + QBDI instruction-level dynamic trace** → 25 MCP tools (AI-programmable control) + Web console (with Events) +
session recording/replay + diagnostics export + docs (architecture/threat-model/mcp-tools).

**QBDI is unblocked and complete**: the GitHub API was blocked but release direct links were downloadable; `tools/fetch_qbdi.sh` pulls v0.12.1
arm64 prebuilt; the agent dlopens libQBDI.so at runtime, and instruction-level trace of idh_trace_target gives retval=30 + 64 instructions.

### Deliverables (Reproducible)

- `libidh_agent.so` (C/NDK, dual entry, pure capture), `idhd` (Node/TS, REST+WS+MCP+analysis),
  Web console, `sandbox-app` (simulated injection + mock targets), 26 acceptance scripts, `fetch_qbdi.sh`.
- QBDI dependency is not in git (third_party/qbdi + libQBDI.so are gitignored); `bash tools/fetch_qbdi.sh` re-pulls it.
- Reproduce on a new machine: fetch_qbdi → build_agent → build_detect → dev_up → verify_all.

## Tech Stack (Decided)

- idhd = **Node.js + TypeScript** (node 24 runs .ts directly, no build step); deps: `ws`
- agent = **C + NDK 28.2 + SDK cmake 3.22.1 + ninja**, ABI arm64-v8a
- sandbox = **AGP 8.7.3 / Gradle 8.9 / Kotlin 2.0.21 / compileSdk 36**, Java 21(jbr)
- Communication v0: NDJSON over TCP, agent connects to host idhd via `adb reverse tcp:8761`
- Ports: idhd HTTP/WS `8760`, agent TCP `8761`

## Completed

- [x] Requirements finalized (modules A–W) folded into REQUIREMENTS/DEVELOPMENT_PLAN; one plan
- [x] git, `.gitignore`, `CLAUDE.md`, `PROGRESS.md`; device ready
- [x] **v0.1 end-to-end verification** (3 commits): idhd (HTTP/WS/TCP registry+dashboard),
      agent .so dual entry (JNI_OnLoad+idh_agent_start), sandbox simulated injection,
      agent registration + maps sampling all verbatim-identical to kernel `/proc/<pid>/maps`
- [x] Reproducible acceptance script `tools/build_agent.sh` + `tools/verify_v01.sh` (exit 0 = PASS)

## Scope Directive (Highest Priority, Read Every Loop Iteration)

- **Goal: first implement and self-test all of `libidh_agent.so`'s functionality** (agent-side capabilities of modules A–V).
- **Verification always goes through simulated injection** (sandbox `dlopen` loading the agent)—it executes the exact same agent code path, so all `.so` functionality can be self-tested here without real injection.
- **The Zygisk + device multi-module base (Module W) has landed**: `injector/zygisk` + `device/` (`:core`/`:daemon`/`:manager` Compose). Gadget/repackaging is still deferred. Functional verification remains primarily sandbox simulated injection; `verify_v27_zygisk` SKIPs when the module is not flashed.
- Therefore, the sandbox simulated-injection loop established in v0.1 = the verification bench for all subsequent versions. Add whichever test Activity is missing to sandbox-app.

## Auto-Resume Loop (Enabled)

- Durable cron `4b2458ac` is enabled (wakes every ~10 minutes when idle), instruction: read this file → `bash tools/dev_up.sh` → do the next verifiable increment → build → verify → commit only when verification passes → update this file.
- Run `tools/dev_up.sh` first in every iteration (idempotently brings up idhd + adb reverse + detects the device).
- When the device is offline do only host-side work (idhd/web/dex parsing/protocol/sandbox code), mark device verification PENDING, and do not fake verification.
- To stop: delete this cron (CronDelete 4b2458ac) or state in this file that v0.2–v1.0 are all complete.

## In Progress

- [ ] v1.0 — **MCP Server + Web console complete and verified**; only QBDI instruction-level trace remains (high risk, done last)
- [x] v0.9 — complete and verified: native constant scanning + direct syscall + **Method Body Recovery(L.7)**
- [ ] v0.8 Dex index + Native Browser — **complete and verified** (search+xref+disasm+analyze)
- [ ] v0.3 ART structural capture — **core complete and verified**; restore-state markers/multi-resolver remain for later

### v0.9 Completion Addendum: direct syscall

- [x] **Direct syscall scanning** (E.9 L1): parse ELF program headers, scan PF_X segments for `svc #0`(0xd4000001) hotspots. `POST /api/native/syscall_scan`. sandbox-native adds inline svc direct gettid

### v1.0 Progress

- [x] **MCP Server** (Streamable HTTP / JSON-RPC): `POST /mcp` — initialize/tools/list/tools/call, **19 tools** wrapping the Service layer (full set of process/memory/ART/crypto/net/detect/object/dex/native). AI clients can control programmatically. Verified on host

### v1.0 Completed and Verified (verify_all.sh 22/22 PASS)

- [x] **MCP Server** (19 tools, JSON-RPC, AI-programmable control)
- [x] **Web console** (daemon/public/index.html): Dashboard/Capture/Dumps/Dex/Native/MCP multiple panels,
      WS realtime agent + session selector, one-click run of each capture/analysis, calls existing REST/MCP APIs
- [x] Method Body Recovery(L.7 passive): `POST /api/dex/method_code` extracts a method's runtime code_item

### v1.0 Trace Layer Completed and Verified

- [x] **Function-level trace (I.2) first-class**: `GET /api/trace/run` — generic 4-arg wrapper hooks any native symbol,
      records args+tid+ts, **and resolves pointer arguments into string previews** (e.g. access("/system/xbin/su")). Covered by suite
- [x] Static disassembly (llvm-objdump) + binary analysis (v0.8) as the static instruction view

## Blocked

- (None) — QBDI is unblocked and complete (see "Current Phase").

### v0.8 Completion Addendum: invoke-xref

- [x] **Dex invoke-xref** (K.2): Dalvik instruction width table + payload handling + consistency check (walk must land exactly on insns_size).
      21820 real methods, 0.00% desync. `POST /api/dex/xref`—find "who called some crypto API" (Cipher.doFinal ← JavaCrypto.run)

### v0.9 Progress

- [x] **native crypto constant scanning** (H.4): AES S-box/inv, Base64 tables, SHA-256 init+K, MD5/SHA-1 init, TEA delta byte signature.
      `POST /api/native/crypto_const`. For statically linked + stripped native crypto (locate by constants when EVP symbol hooks miss)

### v0.9 To Do

- [ ] Method Body Recovery (L.7): passive recovery (compare code_item before/after execution) + controlled triggering; needs an ART unpacking-shell mock
- [ ] Direct syscall coverage (E.9): scan executable segments for svc instruction hotspots + DBI observation

### v0.7 Complete and Fully Verified (Network Monitoring + Correlation)

- [x] TLS plaintext capture (SSL_write/SSL_read GOT hook, bypasses TLS/pinning)
- [x] **network↔crypto correlation (forensics closed loop)**: capture adds tid+ts_ns; flow_watch hooks both EVP+SSL_write,
      triggering an "encrypt→send" flow; idhd correlates by same thread + time window and outputs "plaintext IDH_CORRELATE_v1 → request carrying its ciphertext".
      `GET /api/flow/watch`, hit with Δ~33ms

### v0.8 Completed and Verified (verify_all.sh 16/16 PASS)

- [x] **Dex search index** (K.2/K.3): searchDex() searches string/class/method; `POST /api/dex/search`
- [x] **Native disassembly**: llvm-objdump -d (bundled with NDK, no extra dependencies) disassembles ELF .so by symbol/address range → structured {addr,bytes,mnemonic,text}; `POST /api/native/disasm`
- [x] **Native binary analysis**: llvm-readelf dyn-syms(exports/imports)+NEEDED + string extraction; `POST /api/native/analyze {q?}`
- Note: llvm-mc is not shipped with the NDK; raw-binary disassembly of section-less memory images is left as an enhancement (objdump -d needs section/symbol, and works perfectly for pulled file-type .so)

### v0.8 To Do

- [ ] invoke-xref: parse code_item bytecode (needs Dalvik instruction width table + payload handling), method→callers
- [ ] Web Native Browser / Dex Browser UI (folded into v1.0 Web wrap-up)

### v0.7 Completed and Verified (verify_all.sh 12/12 PASS)

- [x] **Network TLS plaintext capture**: GOT-hook Conscrypt(libjavacrypto) SSL_write/SSL_read,
      read plaintext at the TLS boundary—requests (with X-Idh-Marker) in SSL_write, responses (IDH_NET_RESPONSE_v1) in SSL_read.
      **Bypasses TLS and pinning**. `GET /api/net/hook_test`
- [x] Self-contained test stack: `daemon/tls_test_server.mjs` (local HTTPS self-signed, via adb reverse, no internet needed) + sandbox Network.kt (trust-all client)
- [x] **Fixed a serious build hazard**: build_agent.sh used to swallow compile errors with >/dev/null → several runs this round were running an **old .so**.
      Now forward-declares load_app_class and build_agent exits with an error on compile failure

### v0.7 To Do — network↔crypto correlation (second half of the forensics closed loop)

- [ ] Add thread id + timestamp to capture events, correlating network plaintext with crypto plaintext by thread/time window (correlate_request)
- [ ] The current capture buffer is pull-style; correlation needs a unified event stream (can first aggregate net+crypto captures in order on the idhd side)

### v0.6 Complete and Fully Verified (verify_all.sh 11/11 PASS)

- [x] **T live object field reading**: reflection reaches an object via a static field and enumerates its declared fields (name + String.valueOf).
      `POST /api/object/inspect {className,field}` — verified reading HeapProbe.sConfig's token/count/note
- [x] **T low-risk method invocation**: reflection calls on no-arg getter/toString. `POST /api/object/invoke {className,field,method}`
      — getToken() → IDH_TOKEN_abc123
- [x] sandbox adds HeapProbe (a Config object with known field values)

### v0.6 Follow-up Enhancements (Deferred, Non-Blocking)

- [ ] **Full heap instance enumeration (Java.choose)**: needs JVMTI (jvmti.h is not in NDK; requires vendor headers or declared structs) or ART heap traversal (art::gc::Heap::VisitObjects, offset-dependent). Currently objects are reached via static fields/hook references.
- [ ] hex/digest display for byte[]/array/collection fields; in-heap String/byte[] search; link with hook events to expand argument objects

### v0.5 Complete and Fully Verified (verify_all.sh 10/10 PASS)

- [x] **V anti-analysis behavior observation**: GOT-hook the target's native detection calls (libidhdetect: ptrace/access/__system_property_get),
      observing "which detections the target uses"—debug(ptrace TRACEME) + root(su path) + prop(ro.debuggable),
      and **neutralizing PTRACE_TRACEME** (observation V + anti-debug S as a bonus). `GET /api/detect/watch`
- [x] **S tamper-resistance diagnostics**: `compat_probe` self-assessment—TracerPid, seccomp, backend availability (gotHook/jniReflect/artDexCapture/memRead),
      maps/module counts, dlopen-restricted flags. `GET /api/compat/probe`
- [x] sandbox adds libidhdetect.so (native detection mock) + Detection.kt; tools/build_detect.sh

### v0.5 Follow-up Enhancements (Deferred)

- [ ] More detection categories: signature detection (PackageManager, needs Java hook), emulator detection, frida/xposed trace scanning
- [ ] Behavior-fork annotation (whether the target switches branches after a detection hit); Anti-Analysis Radar Web page

### v0.4 Complete and Fully Verified (verify_all.sh 9/9 PASS)

- [x] Static channel: DEX parser + crypto static scanning
- [x] **GOT/PLT hook engine** (E.8.1): intercept + trampoline, single-slot RELRO location
- [x] **Dynamic channel = #1 selling point**: native EVP GOT hook captures AES plaintext `IDH_CRYPTO_PLAINTEXT_v1` at the **plaintext boundary** (before encryption), trampoline does not crash
  - `resolve_sym()`: resolves dynsym in memory of loaded modules (bypasses dlopen namespace restrictions)
  - `crypto_probe`: locates which module's GOT holds the EVP pointer (measured libjavacrypto.so=Conscrypt JCE path)
  - `crypto_hook_test`: install hook → JNI reflection triggers JavaCrypto.run() → return captured plaintext
  - **Lesson**: Conscrypt calls system libcrypto EVP via GOT (hookable); system libcrypto cannot be dlopened (namespace) → in-memory dynsym resolution; the "libcrypto.so" substring mis-matches the cronet version → exact basename

### v0.4 Follow-up Enhancements (Deferred, Non-Blocking)

- [ ] HMAC/Digest capture (EVP_DigestUpdate/HMAC_Update, GOT confirmed hookable); key/iv capture (hook EVP_CipherInit)
- [ ] Asynchronous streaming of plaintext events to idhd (currently a pull-style capture buffer) → Algorithm Session view (H.1)
- [ ] Pure Java self-implemented crypto (not going through BoringSSL) needs Java-layer hooks (LSPlant, left until the engine is stable)

### v0.4 Completed and Verified (verify_all.sh 7/7 PASS)

- [x] **DEX parser** `daemon/src/dex.ts` (header/string_ids/type_ids/method_ids/class_defs, uleb128, MUTF-8)—also the foundation for v0.5
- [x] **crypto static scan (H.2)** `POST /api/dex/parse` + `/api/dex/crypto_scan`: find javax/crypto method references + algorithm strings
- [x] sandbox JavaCrypto (AES/CBC + HmacSHA256, known key/iv/plaintext)—static reference + future dynamic hook target
- [x] verify_v04_dexparse (host-only, multi-dex aggregation): probe dex parses correctly; app hits Cipher.doFinal/Mac/AES-CBC/HmacSHA256

### v0.4 Dynamic Channel Progress

- [x] **GOT/PLT hook engine (E.8.1) complete and verified** (verify_v04_gothook, suite 8/8): `got_replace()` scans non-exec segments of a module (including RELRO) for resolved function pointers → mprotect → swap wrapper → trampoline calls original function. Self-test hooks the agent's own close(), hits, and does not crash.
  - **Key lessons (hardcoded in code comments)**: ① Must scan up to the RELRO(r--) segment—the real .got.plt slot is there; scanning only writable hits the .data copy so the wrapper never triggers. ② Can only hook the **first (real) slot**; changing duplicate copies too breaks the original function's own call path → deadlock in the trampoline.
- [ ] **Next v0.4(dyn-2): use the GOT engine to hook BoringSSL EVP and capture plaintext**
  - Target: `libcrypto.so`'s `EVP_EncryptUpdate/EVP_DecryptUpdate/EVP_CipherUpdate` (Android JCE defaults to Conscrypt→BoringSSL).
  - Locate caller module: Conscrypt native (libjavacrypto.so or boot image)—first measure which module `got_replace` can hit the EVP pointer in; or try all loaded modules.
  - wrapper signature `int EVP_CipherUpdate(ctx, out, *outl, in, inl)`: record in/inl (plaintext/ciphertext) → send event to idhd → call original function.
  - Verification: sandbox JavaCrypto.run() runs AES, assert captured plaintext contains "IDH_CRYPTO_PLAINTEXT_v1".
  - Fallback: if Conscrypt calls EVP without GOT (static inline), switch to an inline hook at the exported symbol address, or Java-layer LSPlant.

**(Historical decision) Why not do LSPlant first**: Java method hook needs an inline hook backend + backup method reconstruction (version-dependent, crash-prone); we went with the safer native EVP GOT hook instead, and the engine was already ready.

**Safer plan (next increment)—PLT/GOT hook for native BoringSSL EVP (E.8.1)**:
- Android JCE defaults to Conscrypt → BoringSSL `libcrypto.so`'s `EVP_CipherUpdate/EVP_EncryptUpdate/EVP_DecryptUpdate` etc.
- GOT hook = only changes function pointers (safe, trampoline can call the original function), no inline/instruction relocation/backup method needed.
- agent: enumerate loaded modules, parse each .dynamic→DT_JMPREL/DT_SYMTAB/DT_STRTAB, match GOT slots of EVP_* symbols, mprotect writable→swap pointer→our wrapper records in/inlen (plaintext) then calls the original function.
- First verify the GOT hook mechanism on a **controlled target** (hook the agent's own call to some libc function, assert the wrapper hits), then go to EVP.
- Verification: sandbox JavaCrypto.run() runs AES, plaintext captured by the hook == "IDH_CRYPTO_PLAINTEXT_v1".
- Fallback/supplement: Java-layer hook (LSPlant) is left until the engine is stable, for pure Java self-implemented crypto (not through BoringSSL).

### v0.3 Completed and Verified (verify_all.sh 6/6 PASS)

- [x] agent JNI reflection foundation (cache JavaVM + attach native thread + read Build.VERSION) `GET /api/jni/probe`
- [x] **ART structural dex enumeration** `GET /api/art/dexfiles`: ClassLoader→pathList→dexElements→dexFile→mCookie(long[])→art::DexFile*→scavenge begin_ (member pointing to dex/cdex magic)→self-describing header reads size. **No magic scanning, no hardcoded ART offsets**. Key: Android tagged pointers (top-byte TBI) must be untagged before pread.
- [x] **structural dump** `POST /api/art/dump`: for a known 728B dex from InMemoryDexClassLoader, sha256 is **byte-identical** to the d8 original output; correct ClassLoader type attribution
- [x] sandbox adds DynamicDex (InMemoryDexClassLoader loads a known dex + set as context loader)

### v0.3 Remaining (Deferred, Non-Blocking)

- [ ] Restore-state markers (restored/still empty), multi Android API level resolver fallback, cross-check with magic scan, structural probe report on failure
- [ ] Unpacking-shell scenario (method body decrypted at runtime)—belongs to v0.9 Method Body Recovery

### v0.2 Dump Engine — Complete and Fully Verified (tools/verify_all.sh 5/5 PASS)

- [x] idhd↔agent command channel (`cmd`/`cmdResult`, pending-promise + timeout; per-session socket)
- [x] On-demand full maps `GET /api/process/maps` (first 40 match kernel verbatim)
- [x] `memory.read` `POST /api/memory/read` (/proc/self/mem pread + base64; reads real ELF header)
- [x] dex/ELF magic scan `GET /api/memory/scan_magic` (hits all of dex/cdex/elf/zip/oat/vdex)
- [x] `memory.search` `POST /api/memory/search` (hex/text)
- [x] region dump + sha256 dedup `POST /api/memory/dump` + `/api/dumps[/download]` (mock dex byte-level sha256 check)
- [x] **so reconstruction** `GET /api/modules` + `POST /api/module/dump` (SoFixer-lite: PT_LOAD rearranged by vaddr, PT_DYNAMIC preserved; reconstructed libidh_agent.so is valid and analyzable)
- [x] **dex header repair** `POST /api/dex/repair` (file_size/checksum/signature; byte-level restore of a real 5MB dex)
- [x] Main regression script `tools/verify_all.sh` (device scripts SKIP, not FAIL, when the device is absent)

### v0.2 Not Done (Deferred, Non-Blocking)

- [ ] Web: Memory Explorer / Dump Center pages (folded into v1.0 Web wrap-up, or interleaved after v0.3)

## v1.0 Polish Complete (This Round)

- [x] **MCP tools brought up to 25** (+memory_dump/flow_correlate/object_invoke/trace_function/dex_method_code/dex_repair)—every capability is callable by AI
- [x] **diagnostics export** `GET /api/export/report` (metadata only, no key/plaintext) + `GET /api/mcp/doc`
- [x] **docs**: docs/architecture.md (as-built), docs/threat-model.md, docs/mcp-tools.md (auto-generated)

## Next Steps

**None. The project is complete per the roadmap (v0.2–v1.0 all green, 26/26). The auto-resume loop is stopped (durable cron deleted).**
If extending later: module U non-standard runtime identification (Flutter/Unity/RN), real Zygisk/gadget injector (Module W, user-tested manually),
more sandbox adversarial scenarios. All are enhancements, not required by the roadmap.

## Next Steps (v0.2 Dump Engine)

1. Protocol extension: idhd→agent command channel (cmd/cmdResult), large payloads via base64/future shm
2. agent: return **complete maps** on demand, `memory.read(start,size)`, region dump, dex magic scan
3. idhd: `/api/process/maps`, `/api/memory/read`, `/api/memory/dump`, `/api/memory/scan_magic`; dump persistence + sha256 dedup (DexIdentity)
4. Web: minimal Memory Explorer page
5. Verification: AntiDumpMock/DynamicDex (sandbox needs these Activities added) dump hash comparison; `tools/verify_v02.sh`

## Verification Signals (Every Version Must Be Pass/Fail)

- v0.1: agent connects to idhd; maps entry count matches `adb shell cat /proc/<pid>/maps`; Dashboard shows online
- For later version acceptance criteria see `DEVELOPMENT_PLAN.md` §11 test strategy

## Open Items / To-Do Reminders

- Build toolchain selection (NDK/CMake for agent; idhd language: C++/Rust/Go undecided) to be backfilled into `CLAUDE.md` build commands after v0.1 is finalized
- ART structural resolver needs to cover SDK 36 (device version) first

## Session Log (Reverse Chronological, Brief)

- 2026-07-27 (product direction decision + v2.1 re-scoping: LSPlant downgraded, native Signature/KDF/AEAD coverage extended):
  The user clarified the product direction—ADH is a **consumer-facing product**: "if it's not compatible, don't do it; it must work on most devices; don't build niche features".
  Accordingly, §6.9.4 P0 (national crypto + Signature + KDF, originally planned to be tied entirely to LSPlant) was re-examined: LSPlant is fundamentally blocked on test device 13f54a46
  (OnePlus PGP110/ColorOS/A15, a representative consumer ROM) because `libart.so` is missing
  30 of the 44 required ART symbols (68%); the ShadowHook inline backend on the same ROM also fails—a systematic ROM limitation, not an integration bug,
  exactly the textbook "if it's not compatible, don't do it" case. **Decision**: split the part of P0 that can be solved with native GOT hooks (RSA/ECDSA
  Signature, PBKDF2/HKDF/scrypt, GCM/ChaCha20-Poly1305 AEAD) from the LSPlant dependency and fill it in with the proven
  ROM-independent GOT hook engine (9 new symbols: EVP_PKEY_sign/verify/encrypt/decrypt,
  PKCS5_PBKDF2_HMAC/HKDF/EVP_PBE_scrypt, EVP_AEAD_CTX_seal/open); national crypto SM2/SM3/SM4 (no native
  BoringSSL equivalent; goes through BouncyCastle pure Java or vendor-proprietary native libraries—neither path gets beyond needing LSPlant)
  and the privacy analysis panel (pure Java-only API, likewise can only rely on LSPlant) are explicitly marked **PENDING**, without faking coverage or occupying
  the current verification gate. **Incidental finding**: Conscrypt's AES/GCM and ChaCha20-Poly1305 go through BoringSSL's separate
  `EVP_AEAD_CTX_seal/open` one-shot API, completely bypassing the existing `EVP_CipherUpdate` hook—meaning the existing symmetric hook
  previously **could not capture GCM/ChaCha20-Poly1305 plaintext/ciphertext at all**; this increment fixes that along the way. `EC_POINT_mul` is explicitly excluded
  (ECDSA calls it multiple times internally, not a one-shot API boundary; high-frequency noise with no forensic value). See
  `docs/DEVELOPMENT_PLAN.md` §6.9.1/§6.9.2/§6.9.4 and the execution plan for details.

- 2026-07-24 (WS-B crypto de-hardcoding + WS-C cap_reset accounting fix, agent has zero hardcoded target modules): continued from the previous 39/39
  green baseline with a real functional increment. **WS-B**: the agent's crypto/TLS persistent hooks previously hardcoded the module name to `"libjavacrypto.so"`
  (6 install sites + 6 restore sites)—this was the **last hardcoded target module** on the persistent capture path (file/sys already parameterized long ago). Changed to
  add a `cryptoModule` parameter to `capture_start`→`g_crypto_mod`, used by both install and restore; **the agent no longer bakes any module name**
  (Gate ① achieved for the crypto class). The default lives in idhd `settings.capture.cryptoModule` and is delivered via `captureModules()`.
  **Trap (physical-device diagnosis)**: first set the default to `''` = scan all file-type modules (hoping to cover cronet's bundled BoringSSL / renamed libs), and the result was
  **the app crashed as soon as it received capture_start** (HELLO→MAPS→CLOSE after 2s)—the `""` broad scan hooks
  **crypto calls running in framework/boot modules on the main thread during app startup**, breaking internal system paths. Reverted to the safe default `libjavacrypto.so` (Conscrypt,
  every app's JCE/TLS path, isolated from the framework); the `''` broad scan **is downgraded to an advanced opt-in** with a note that it drags down startup. The real generality gain is
  **operators can point the crypto hook at any single module per target** (`libcronet.so`/renamed libs, stable, one at a time), rather than welding it to Conscrypt.
  Supporting hardening of `got_replace`: during broad scans **skip non-file-backed mappings** (anonymous/`[stack]`/JIT regions whose paths do not start with `/`—no GOT/reloc
  slots there, avoiding `""` accidentally modifying coincidental data words); named calls are unaffected. **WS-C**: while diagnosing v22, an existing latent bug was found—`cap_reset()`
  when clearing the ring buffer **discarded undrained records in the ring without counting them in dropped**, causing a capture_stop/probe that hit a non-empty ring to
  have `emitted+backlog+dropped==seq` **permanently off by N** (reliably reproduced on device: off-by-1, all 30 samplings off by 1). Fix: cap_reset counts the discarded
  `g_ring_count` into `g_cap_dropped` (WS-C "not a single entry silently disappears"). Hard signal: v22 steady state `accountedFor==seq`
  (20030==20030), `accounted=true`; crypto plaintext as usual (v04 `replaced=1 ascii="IDH_CRYPTO_PLAINTEXT_v1"`);
  **`verify_all` = 39/39 PASS** (agent rebuilt + reinstalled on physical device 13f54a46 + host all green).
  **Not done (honest boundary)**: the `''` all-module broad scan is unstable on this ROM (framework crypto on the main thread) and was not verified as usable—kept for specifying a single module when needed;
  actual measurement for non-Conscrypt targets needs a real sample (sandbox only goes through Conscrypt).

- 2026-07-24 (test device switched to 13f54a46 + restored verify_all 39/39 all green + fixed 2 real bugs): the user designated the test device as
  **`13f54a46` (OnePlus PGP110, Android 15 / SDK 35, arm64-v8a, root)**, not the previously recorded Pixel 6 Pro.
  The project moved from `…/Desktop/ADH` to `…/桌面文件备份3/ADH` (a non-ASCII path), and the first baseline run on the new machine was **10/39 red**—
  root-caused one by one: **6 pure environment issues** (① `agent/build` CMakeCache pointed at the old Desktop path→`rm -rf` and reconfigure;
  ② sandbox APK had never been built on this machine, 7 host dex tests reported "APK missing"→`gradlew assembleDebug`; ③ AGP refused to build due to
  non-ASCII path→add `android.overridePathCheck=true` to `gradle.properties`; ④ `/tmp/base.dex` was created as a 0-byte empty file when the APK was absent,
  `[ -f ]` judged it present and skipped re-extraction→v12/v13 kept eating an empty dex); **2 real code fixes**:
  (a) **`/api/trace/run` was missing `withCaptureSuspended`**—persistent capture had already hooked `access`'s GOT slot, so the one-shot
  `trace_run` looking for the original `access` got `replaced=0`; the other 6 one-shot probes all wrapped suspend, only this one didn't→added, and v10_trace
  turned green (`replaced=1 calls=2`, two su paths on the same thread). (b) **`/api/native/analyze` export list cap=500 was too small**—
  LSPlant grew the agent .so to **756 exports**, and `idh_agent_start` (dynsym #702) was truncated after 500 and lost, making v08_analyze
  fail falsely; cap raised to 20000 + added a `truncated` flag (fail-loud). **Script robustness**: v12/v13 `[ -f ]`→`[ -s ]` (check non-empty
  before reusing cache); **v03 removed hardcoded `sdk_int===36`**, now aligned with the device's `getprop ro.build.version.sdk` (works on SDK 35/36).
  **CLAUDE.md/AGENTS.md**: filled in the previously TBD Commands section (full build/test/lint commands); test device section changed to 13f54a46 +
  **with multiple PGP110 of the same model online, must `export ANDROID_SERIAL=13f54a46`** + **this ColorOS ROM's libart.so is heavily stripped
  →LSPlant(WS-A) is fundamentally blocked on this machine, needs stock/Pixel verification**. Hard signal: **`tools/verify_all.sh` = 39/39 PASS
  fail=0 skip=0** (physical device 13f54a46 + host all green). Next step: remove `libjavacrypto.so` hardcoding from the crypto/TLS persistent hook
  (add a `cryptoModule` parameter, default to scanning all file-type modules, covering cronet/renamed BoringSSL).


- 2026-07-14 (v2.1 WS-A · LSPlant integration—**compiles + backend loads, stuck on ROM ART symbols**): laying the ART method-level hook foundation for national crypto/Signature/KDF
  + the privacy panel. After three reconnaissance subagents produced outputs (LSPlant recipe / crypto hook table / privacy hook table), **full integration** landed:
  `tools/fetch_lsplant.sh` (LSPlant **v6.4** + DexBuilder + parallel_hashmap; master uses C++23 modules
  and needs CMake 3.28, incompatible with our 3.22.1); inline hooker selection pitfalls recorded—prebuilt **ShadowHook** .so installed but
  `shadowhook_init` reported `INIT_LINKER`(errno12) and its engine is unusable on this ColorOS ROM; **Dobby master** source rotted and would not compile
  (`ProcessRuntime.cc` referenced deleted fields + missing .asm/headers); finally used the **Dobby prebuilt static library** `io.github.vvb2060.ndk:dobby:1.2`
  (exactly the backend LSPlant self-tests use; `libdobby.a` statically linked, self-contained, hooks by address, no .so/JNI_OnLoad/linker monitoring).
  CMake expanded to `C→C CXX`+C++20+`-DANDROID_STL=c++_static`; added `java_lsplant.cpp/.h` (C-ABI shell, `lsplant::Init/Hook/UnHook`);
  `resolve_sym` refactored into `resolve_sym_ex`+`idh_resolve_sym[_prefix]` C wrappers for ART symbol resolution; agent adds `java_hook_test` command,
  daemon `/api/java/hook_test`, sandbox `HookTarget.kt`+`com.idh.agent.MethodHook.java` (LSPlant callback), `verify_v23_javahook.sh`.
  **Agent compiles (13.4MB self-contained .so), Dobby backend loads without crashing, existing capabilities zero regression** (v04_crypto/v11/v20 all PASS).
  **Hard blocker (fail-loud, not faked as passing)**: `lsplant::Init` fails—LSPlant needs the ART symbol `GetMethodShorty`
  (internal linkage `_ZN3artL15GetMethodShorty...`), and on this machine `libart.so` has **0 of 2822 dynsym symbols containing Shorty** (stripped in ColorOS/
  Android 15). v6.4 has no fallback; newer LSPlant supporting A15/16 needs C++23. **Next step (pick one)**: ① cherry-pick the new
  LSPlant's symbol-less shorty resolution into v6.4; ② switch to a ROM/device that exports this symbol (such as the Pixel 6 Pro recorded in CLAUDE.md) for verification;
  ③ use JNI reflection (getParameterTypes/getReturnType) to compute shorty on the C++ side, replacing LSPlant's GetMethodShorty dependency.
  `verify_v23` **is not yet in verify_all** (known blocker, to avoid turning the suite red); include it once unblocked.
  **Continued (deeper dig same day, confirming this is a ROM problem not an integration defect)**: implemented "change it to not depend on that symbol"—`idh_compute_shorty` (JNI reflection
  computes shorty from a reflected Method: return type + parameter types → V/Z/B/C/S/I/J/F/D/L) replaces `GetMethodShorty`, patched into
  `art_method.hpp` (reproducible via fetch script); **GetMethodShorty is resolved** (log observed "computing shorty via JNI reflection").
  Also made `SetEntryPointsToInterpreter`+`art_quick_*` deoptimization entries non-fatal (only used by `Deoptimize()`, not by Hook),
  getting past ClassLinker::Init. **But kept hitting walls**: `JitCodeCache::GarbageCollectCache` etc. are also stripped. **Quantified conclusion**:
  on this machine's `libart.so` dynsym, **30 of the 44 mangled ART symbols LSPlant needs are stripped** (aggressive trimming in ColorOS/A15,
  68% missing); JIT code cache / real method-replacement trampoline have no solution without symbols. **Conclusion: the integration is correct (compile/load/shorty fallback all work),
  but this ROM is fundamentally incompatible with LSPlant v6.4**—LSPlant is developed and verified on Pixel/AOSP (full exported symbol set). **Next step: switch to the
  Pixel 6 Pro (SDK36) recorded in CLAUDE.md for verification** (stock exports these symbols), or continue symbol-less workarounds for the 30 symbols one by one (high cost, partially unsolvable).

- 2026-07-14 (second-round audit P1 · got_replace cross-validates relocation slots): memory-corruption hazard from the audit—`got_replace`'s old logic
  scanned non-exec segments of a module and changed any `*word==orig` (in large obfuscated .so files, coincidentally equal data words would be written as a wrapper → crash). Fix:
  added `module_base_of`/`reloc_slots` (parse the module's `.rela.plt`(DT_JMPREL/DT_PLTRELSZ) + `.rela.dyn`(DT_RELA/DT_RELASZ)
  `Elf64_Rela.r_offset` → set of absolute GOT slot addresses) + `slot_in_set`. `got_replace` now only changes matches that **really are relocation slots**
  (`*slot==orig` and address in the reloc set); when reloc parsing fails/is truncated, **falls back to old value matching and logs a warning** (preserves existing capabilities).
  Hard signal: v04_gothook(self-test close)/v04_crypto(EVP)/v07(SSL_rw)/v20_file(open/__read_chk/__write_chk) **all PASS**—
  proving cross-validation finds real slots (all hooks hit as usual) while being immune to coincidental data words.
  **Not done (next step)**: wrapper SIGSEGV isolation handler; national crypto/Signature/KDF and privacy panel need LSPlant (WS-A, v2.1).
- 2026-07-14 (second-round audit P0 · remove sandbox hardcoding from main frontend operations): the most newbie-trappy thing in the audit—the "one-click unpack" frontend hardcoded
  `triggerAllPrefix:'com.idh.sandbox.'` + `triggerClasses:['com.idh.sandbox.TriggerProbe']`, and clicking it on a real App
  **silently did nothing yet showed "session complete"**. Fix: ① the backend `runUnpackSession`'s `triggerAllPrefix`
  **now defaults to the connected target process package name** (`sessions.get(sid).package`, known from agent hello)—works automatically for sandbox/real targets; ② the frontend `unpackRun` drops the hardcoded
  sandbox prefix/class/method (changed to `triggerAllPrefix:val('unpack-pkg')||undefined`, level 3 without method = class-load only, safe for real targets),
  and adds a "target package name prefix" input (empty = automatic); ③ the four buttons TLS plaintext/correlation forensics/anti-analysis radar/one-shot plaintext capture are **explicitly labeled "(sandbox)"**
  with a note (they trigger sandbox test classes via agent reflection; real targets are passively captured by the persistent "crypto · live" hook). Hard signal:
  in the served HTML **`com.idh.sandbox` count is 0**; calling `/api/unpack/run` without a prefix automatically uses `com.idh.sandbox`
  to enumerate and trigger 28 classes, 4 dex; regression verify_v10_webui/v15_session/v17_deepunpack all PASS.
  **Not done (next big item)**: the agent-side `net_hook_test/flow_watch/detect_watch/crypto_hook_test` still hardcode sandbox classes
  (part of WS-B agent decoupling); national crypto/Signature/KDF and privacy panel need LSPlant (WS-A, v2.1).
- 2026-07-14 (second-round audit P0/P1 · capture hot path must not block target threads): folded the second-round audit (four dimensions + P0/P1/P2) into
  `DEVELOPMENT_PLAN §6.9.4` (three major debts: national crypto/asymmetric/KDF, privacy analysis 0→1, frontend de-sandboxing).
  This round landed two agent hot-path safety fixes (self-contained, verified on physical device):
  ① **`capture()` made non-blocking**—**removed the `usleep` backpressure in the target crypto/TLS thread** (old: when the ring was full, wait 3×150µs then drop,
  injecting measurable delay into the target = timing anti-debug surface + ANR); changed to `pthread_mutex_trylock`: if lock busy/ring full, atomically count a drop,
  **never block/sleep the target thread**; `g_cap_seq`/`g_cap_dropped` all use `__atomic_*`; `nReport` (Java rich capture, also on the target thread)
  likewise changed to trylock. ② **`trace_preview` caches the `/proc/self/mem` fd** (old: wrapper hot path did open/close each time, fd pressure),
  one-time CAS open, never closes. Hard signal: `verify_v22` invariant `emitted+backlog+dropped==seq` still holds, and
  **`seq=41289` (higher than the old 20017)—precisely because the target thread is no longer dragged by usleep and the burst runs faster**, dropped=21063 honestly reported;
  `verify_v10_trace` still resolves `access("/system/xbin/su")` after fd caching. Regression: v04_crypto/v07/v07_flow/v11/v20 all PASS
  (v20 occasionally flakes in batch, passes alone: open path + write/read marker + verification OK).
  **Not done (big items, next step)**: got_replace relocation-slot cross-validation, SIGSEGV isolation; national crypto/Signature/KDF and privacy panel need LSPlant (WS-A, v2.1);
  frontend "one-click unpack" de-sandboxing (P0, touches Web UI).
- 2026-07-14 (v2.0 WS-C · capture ring buffer + honest dropped accounting): changed native capture from fixed-size `g_caps[64]`
  (drops **silently** when full) to a **`CAP_RING=1024` ring buffer + bounded blocking backpressure** (producer waits at most
  `3×150µs` then drops) + **honest accounting**: `g_cap_seq` (every capture attempt), `g_cap_dropped` + first/last drop timestamps,
  Java rich path `g_jcaps[96]` adds `g_jcap_dropped`. The invariant **`emitted + backlog + dropped == seq`** always holds
  (not a single entry silently disappears). `capture_drain` changed to batch pop (growable buffer, also fixing the old fixed 64KB buffer's
  potential overflow on a full ring), returning seq/dropped/backlog/complete. daemon: `capStats`/`captureHealth` aggregation,
  drain tick loop empties the backlog, `/api/captures` and `configStats` carry `complete/dropped/seq/backlog/accountedFor`,
  first drop logged in red (fail-loud). **Verification `verify_v22_capture.sh` (physical device PASS)**: externally trigger
  `BurstProbe.run()` (20000 AES calls, **class name passed by idhd, agent has zero knowledge = WS-B clean**) → observed
  `seq=20017 emitted=14775 dropped=5242 jdropped=17126 complete=false`, **accountedFor==seq at every sampling point**—
  the old implementation would show only ~64 entries, dropped=0, while silently dropping ~19936. App did not crash. Regression: **verify_all all green** (except the known
  verify_v03 SDK35≠36 device assertion, unrelated to this change).
  **Honest boundary (not done, not sloppy)**: the WS-C plan's "drain thread continuously pushes via `FRAME_CAPTURE`(0x02) + idhd persists to disk"
  was **not done** this round—kept pull-drain (idhd polls `capture_drain`, drains repeatedly until empty when backlog is hit) to minimize regression risk to the existing
  35-script capture path; frame type `0x02` and `g_send_lock` are already in place. Continuous push + direct disk persistence is left as the next WS-C step.
- 2026-07-14 (v2.0 WS-D · length-framed protocol): changed the agent↔idhd wire protocol from NDJSON to
  **`[u32 len BE][u8 type][payload]`** (`FRAME_JSON=0x01`; `0x02` capture batch left for WS-C).
  agent: `send_frame`/`send_line` (added `g_send_lock` as a prerequisite for the WS-C drain thread) + `read_full` reads a whole frame by length,
  `command_loop` **drops the 8192 single-line buffer + memchr line splitting**, now mallocs by `len` to read the whole frame; frame length > `FRAME_MAX_IN`(16MiB)
  or unknown type → **close connection/skip and log (fail-loud, no resync of corrupted stream)**. daemon: `frameJson()` + `sock.on('data')`
  changed to Buffer frame parsing (`FRAME_MAX`=64MiB, destroy on excess), `sendCmd`/ack/pong all go through frames. `proto/PROTOCOL.md` rewritten as the frame spec.
  **Verification `verify_v21_frame.sh` (physical device PASS)**: A) 1MB `pad` command frame + `tail` sentinel placed after the 8192nd position,
  `recvBytes=1048669 tailOk notTruncated`—proving the command direction goes past the old 8192 limit intact; B) 16MB region dump
  byte-level sha256 identical (1MB chunk dump vs 256KB chunk re-read = `2ec725abde…` exactly the same)—proving the response direction handles multi-MB
  across different frame boundaries with zero truncation/zero corruption. Regression: **all old 35 scripts except verify_v03 PASS**, protocol change zero regression.
  **Note**: the only failing item in `verify_v03` is that it hardcodes `sdk_int===36`, while this round's device `13f54a46`=PGP110=**SDK 35**
  (not the Pixel 6 Pro/SDK36 recorded in CLAUDE.md); its ART structural dump itself is **byte-level PASS** (sha hit + probe found),
  purely a device-version assertion mismatch, unrelated to WS-D—**awaiting user decision to switch back to Pixel 6 Pro or relax that assertion**. Next step WS-C ring buffer.

- 2026-07-14 (v2.0+ hardening refactor project initiated · folded into one plan): per the user's "sharp critique of 14 points + refactor proposal", folded **WS-A…WS-K
  workflows + v2.0–v2.6 schedule + three overarching principles + no-random-fallback gate list** into `DEVELOPMENT_PLAN.md §6.9`
  (the current authoritative roadmap); the old v0.1–v1.0 roadmap is archived to §7 (marked complete 35/35, no longer updated). This file's "Current Phase" changes from
  "project complete" to "v2.0+ hardening refactor in progress". **Core shift**: from "every path can be demoed" → "cannot lie under adversarial/concurrent/no-sample/
  no-sandbox-coupling conditions". Three gates: ① agent zero sandbox coupling (`grep com.idh.sandbox agent/`=0,
  target module names not hardcoded, all via command parameters); ② fail-loud (install failure/overflow/unrecoverable explicitly reported + counted, forbidden
  `ok:true replaced:0`/inflated recovery rates); ③ red lines unchanged (heavy analysis in idhd, hook/capture in agent).
  Start with **v2.0** (WS-D length-framed protocol removing the 8192 limit + WS-C ring buffer/persistence/honest dropped reporting)—
  lowest risk, and the foundation for all later capture capabilities.

- 2026-07-14 (sandbox App Material Design refactor + real file I/O hooks): per the user's request "completely refactor to Material Design,
  add HTTPS request sending and file read/write, as a demo for testing all plugin features". Of two scope options, the user confirmed: **only modify sandbox-app, leave daemon Web UI untouched**;
  file I/O capability must be **real agent-side native hooks**, not decorative buttons.
  ① **sandbox-app full Material Components rewrite** (`MainActivity.kt`: Material3 Dark theme, `MaterialCardView`/`MaterialButton`,
  Chinese section cards: console/crypto tests/network file I/O/unpack trigger/test log), added `themes.xml`/`colors.xml`.
  ② **`Network.kt`/`CorrelatedFlow.kt` HTTPS sending + `FileIO.kt` real file read/write** (write `IDH_FILE_MARKER_v1` to
  the app private path, read back and verify), as trigger targets for agent hooks.
  ③ **agent file I/O GOT hook** (`cmd_file_probe` scans which module's GOT open/openat/read/write/close land in;
  `cmd_file_hook_test` installs hook→JNI reflection triggers `FileIO.run()`→restore→report captures).
  **Key trap (on-site physical-device diagnosis, not guessing)**: although libopenjdk.so statically imports open/read/write/close/syscall (confirmed by `readelf --dyn-syms`),
  the real `java.io.FileInputStream/FileOutputStream` goes through **libjavacore.so** (libcore Linux.cpp JNI layer), and that module imports for
  read/write the bionic FORTIFY_SOURCE variants `__read_chk(fd,buf,count,buflen)` and `__write_chk` respectively (different versioned symbols
  `LIBC_N` vs `LIBC`; only `readelf -sW` shows the full name, truncated output misdiagnoses it as `writev`/`syscall`)—hooking `open`/`close` (plain symbols)
  + `__read_chk`/`__write_chk` are the correct hook points; a `syscall()`-level hook (suspecting libcore used raw syscalls) and a
  `writev` hook were wrongly attempted first; both installed but captured nothing, and only after comparing static dynsym was the real symbol located and fixed.
  Hard signal: `open` captures the real path `/data/data/com.idh.sandbox/files/idh_file_test.txt`, `write`/`read` each capture
  55B `IDH_FILE_MARKER_v1 订单号=... 金额=...` plaintext, and the four captures in order open→write→open→read correspond exactly to the code logic.
  Added `verify_v20_file.sh` (physical-device assertions on open path + write/read marker bytes), now in `verify_all.sh`.
  Remaining minor issue (non-blocking): the `close` hook is installed but `closeHits` is always 0 (the IoBridge close path was not dug into further; does not affect the confirmed
  open/write/read core forensic signals). This round used `13f54a46`(PGP110/SDK35) on the device side, not the Pixel 6 Pro recorded in CLAUDE.md—awaiting user confirmation.
- 2026-07-11 (settings/MCP/config import-export, aligned with IDH interactions): **brought IDH's "header button → modal" pattern into ADH**.
  Studied `.ref/ios-decrypt-helper/web/index.html`'s set-shell/set-switch/config JSON editor/openMcp closely.
  Backend `daemon/src/index.ts`: added `settings` (persisted `idhd-data/settings.json`) + `mergeSettings` section merging;
  endpoints `GET/POST /api/config`, `GET /api/settings/export`, `POST /api/settings/import`, `POST /api/data/clear`;
  `/api/mcp/config` adds `cli` (equivalent of claude mcp add); captures use `pushCapture` (family filtering on idhd side + retain cap) replacing hardcoded 1000;
  autoDumpDex/capture_start controlled by settings. Frontend: header `MCP`/`Settings` buttons→two modals; settings three pages (capture toggles+family filter+capacity / data statistics+clear+export / config JSON reload·copy·download·load from file·save and apply); toast;
  main tab streamlined to crypto/one-click unpack (MCP moved into modal, p-mcp tab removed). **Deliberately not done**: IDH's disguise/bypass page (anti-detection, out of scope).
  Physical-device verification: captures flow in normally through the new path, **family filter works live** (after disabling digest, new captures have no digest), config read-back + persistence.
  Added `verify_v19_settings.sh` (15 checks) to verify_all, extended verify_v10_webui. **verify_all 35/35.**
- 2026-07-11 (UI simplification: convenience): **both the sandbox App screen + Web panel simplified, de-duplicated, manually triggerable tests.**
  App(`MainActivity`): removed the duplicated two URL blocks + long usage instructions, folded into 1 best address (LAN preferred · tap to copy)+connectivity dot;
  added a manual trigger area (all algorithms/AES/RSA/SHA-256/HMAC/load DEX/trigger unpack classes/HTTPS/correlated flow) + auto crypto stream toggle + on-screen test log;
  `JavaCrypto` extracts `MENU`/`oneAes/oneRsa/oneSha256/oneHmac/runAllOnce` + stoppable `startLiveDriver/stopLive/liveRunning`.
  Web(`index.html`): 8 tabs → 3 main tabs (🔓crypto · live / 📦one-click unpack / 🤖AI · MCP) aligned to the three axes, 5 expert tools tucked into "⋯ Advanced" collapsed by default;
  unpack page "🚀 One-click unpack" is the only primary action, manual Dump/snapshot recovery moved into `<details>`; MCP page adds "📋 Copy MCP config" (reads `/api/mcp/config`)+quickAsks.
  Physical-device verification: APK installs without crash, live flow works, health ok=true agents=7, captures=130 flow into the panel. **verify_all 34/34.**
  **Addendum: remove all emoji icons** (hard rule, see memory no-emoji-icons)—all App/Web titles/buttons/tabs/logs changed to plain text.
  **Addendum: Web visual redesigned in IDH style**—body text changed to system sans-serif fonts (monospace only for code/hex), GitHub dark palette
  (#0d1117/#161b22/#30363d, green monospace headings, orange active tab, blue accents), plaintext/ciphertext details use IDH's io-card
  (kv/in/out three-color cards). Reference `.ref/ios-decrypt-helper/web/index.html`. Old catppuccin palette cleared.
- 2026-07-11 (load arbitrary .so / frida-gadget): the agent is native code inside the target process → can `dlopen` arbitrary .so.
  `cmd_load_so(path, symbol?)` + `POST /api/agent/load_so` + MCP `load_library`. frida-gadget script mode runs js automatically after dlopen.
  `tools/load_frida_gadget.sh` (root pushes gadget+config+js to code_cache, chcon, triggers load_so).
  `verify_v18` (physical device dlopens libidhdetect.so by absolute path + symbol resolution). **verify_all 34/34.**
  Pitfall recorded: app processes can by default only execute .so from nativeLibraryDir; arbitrary paths are restricted by SELinux exec; device root can bypass via chcon/setenforce (acceptable for internal testing).
- 2026-07-11 (three-axis extension of reverse-engineering capabilities): decided by focus—only build reverse-engineering capabilities, not authentication/anti-detection (internal testing).
  **Axis 1 generality**: `crypto_identify` (`/api/crypto/identify` + MCP) aggregates captures into a plain-language report of "which algorithms/keys/IVs the App used",
  covering symmetric/**asymmetric RSA**/digest/HMAC; Java intercepting Provider + demo adds RSA-2048. `verify_v16` (physical device reports 11 algorithms, 7 with keys).
  **Axis 3 flexibility**: MCP **25→34 tools** (crypto_identify/live_captures/capture_detail/dex_coverage/unpack_run/dex_recover/trigger/qbdi_trace/net_correlate),
  `/api/mcp/config` one-click config (paste into Claude/Cursor and go) + quickAsks for colleagues who don't know reversing. unpack extracted into `runUnpackSession` shared by REST/MCP.
  **Axis 2 convenience**: `unpack_run` adds `triggerAllPrefix`—enumerates **all classes** from the dumped dex by package name and actively loads them (Level 1),
  maximizing recovery chances for backfill-type unpacking shells, **without flashing AOSP**. `verify_v17` (physical device enumerates/loads 23 classes + recovers/rebuilds).
  **verify_all 33/33.** Troubleshooting: device went offline multiple times; `adb reconnect` recovered it.
- 2026-07-10 (P3 session orchestration wrap-up): strung P0–P2 into a single operation. `POST /api/unpack/run`:
  **T0 snapshot (per DexFile)→coverage→active trigger→T1 snapshot→pair by begin, recover+rebuild**, outputs per-dex before/after recovery rate + downloadable rebuilt dex.
  Panel "one-click unpack session"; `verify_v15_session` (device): five phases connected, T0/T1 4 dex each, trigger of safeCompute takes effect, before/after coverage, rebuild parseable. **verify_all 31/31.**
  **Honest boundary (not done, not sloppy)**: ① cdex→standard dex, ② DEX 041 logical splitting—the device is dex-038, no real cdex/041 samples,
  the 041 container "take full range" is fixed (P0) but logical splitting needs samples; ③ separate-buffer/erase-type unpacking shells need backend C (shell recovery function hook)/D (ArtMethod, version-sensitive).
  These three either depend on real samples or on fragile ART internals, **not shipped unless verified**. The main unpacking line (level-1 whole + level-2 backfill + trigger + session) is closed-loop.
- 2026-07-10 (P2 active tiered triggering): invoke is only a trigger source that "creates trigger opportunities for the collector", not recovery itself (trigger→re-snapshot→recover).
  ① **agent `cmd_trigger`**: Level 1 class loading (shells may recover at class-load), Level 3 reflection call to **safe static no-arg** methods;
     safety policy blacklist (exit/exec/delete/pay/lifecycle…), exception isolation, one class one method (batching/progress orchestrated by idhd).
  ② `/api/unpack/trigger?session&class&method&level`.
  ③ sandbox `TriggerProbe`: safeCompute()(safe)/deleteAll()(blacklisted).
  ④ `verify_v14_trigger`: safeCompute is called (IDH_TRIGGER_OK) + deleteAll skipped per blacklist + class loadable. **verify_all 30/30.**
  ⚠️ Troubleshooting log: 30+ app restarts wedged the **adb reverse return path (host→device)** (hello works, commands do not; reproduced even on HEAD code)—
     recovered after `adb reboot` reset. Environmental issue, not code. Lesson: watch for adb reverse degradation when restarting the app frequently; restart adb/device if necessary.
- 2026-07-10 (P1 second-generation recovery closed loop): did "passive recovery" per review P1—**capture CodeItem from the recovered image; do not assume execution backfills the original DEX**.
  ① `codeItemOf/recoverFromSnapshots` (dex.ts): for BASE_EMPTY methods in base, extract code_item from the restored snapshot to generate captures, then `rebuildStandardDex`.
  ② `stripMethodCode`: same-length redundant uleb sets code_off to 0, simulating stripping (without shifting).
  ③ `/api/dex/recover {baseSha,restoredSha}` (+ `/api/dex/strip` test tool): real device flow = dump the same dex twice (T0 stripped state/T1 after running) and diff-recover, **no new agent code needed** (snapshots are art dumps).
  ④ Panel "unpack" adds a "snapshot recovery" entry (base/restored sha → recover/rebuild + download).
  ⑤ `verify_v13_recover` (host): strip one method from a real classes.dex→capture from restored image→rebuild→**bytecode byte-identical**. **verify_all 29/29.**
  Coverage stated honestly: handles "backfill-type" unpacking shells; separate-buffer/erase-after-execution types need backend C (shell recovery function hook)/D (ArtMethod), a later tier. P2 = active tiered triggering (class load/init/safe call).
- 2026-07-10 (unpacking architecture round · adopting the review design): built the **unpacking foundation** per the review's correct design (CodeItem collector + method index + rebuilder first, no invoke-all).
  Corrected two judgments: ① the second-generation core is "capture the complete CodeItem at the moment the shell restores the method body", not assuming execution backfills the original DEX; ② `begin+file_size` truncates DEX 041 container/cdex.
  ① **agent resolver upgrade** (fixes SDK36 truncation bug): recognizes 035–041 + cdex, DEX 041 takes the full physical container by `container_size` (begin=container_begin), strictly validates endian/header_size/bounds, returns rich view format/version/logical/dataBegin/dataSize/confidence.
  ② **method index + recovery-rate report** (`analyzeCoverage`, `/api/dex/coverage`): per-method state (native/abstract/BASE_PRESENT/BASE_EMPTY), recovery rate calculated only over concrete Java methods. Physical-device app dex: total=22586 concreteJava=21740 present=21740 recovery=100% (unprotected→100%, honest).
  ③ **structured standard DEX rebuilder** (`rebuildStandardDex`, `/api/dex/rebuild`): appends CodeItem by method_idx + rewrites class_data of affected classes + patches class_data_off (no in-place uleb rewriting) + fixes file_size/data_size/SHA-1/Adler32.
  ④ Panel "unpack" page adds coverage report (recovery-rate progress bar + missing method list).
  ⑤ `verify_v12_rebuild` (host): real classes.dex → coverage → inject one code_item and rebuild → **rebuilt dex parseable + that method's bytecode byte-identical (26B MATCH)**. **verify_all 28/28.**
  Next round (P1): runtime CodeItem capture backend (interpreter/natural-execution capture points) + unpacking-shell simulation scenario for hard signals; then P2 active tiered triggering.
- 2026-07-10 (Java-layer hook round · referencing the iOS data model): upgraded crypto from "category only" to iOS-level rich auditing.
  Referencing the iOS log_store record model (algorithm/operation/key/iv/input/output/callstack/category), built **Android's own scheme**:
  ① **Java-layer intercepting Provider `IdhSecurity`**: inserted as the highest-priority JCE Provider, wrapping Cipher/Mac/MessageDigest SPI,
     delegating computation to the real AndroidOpenSSL and capturing at the Java API boundary **full algorithm name + Key + IV + plaintext + ciphertext**, covering pure Java crypto.
  ② **agent JNI rich capture**: `Java_com_idh_sandbox_IdhReport_nReport` (JNI name binding, no RegisterNatives needed)→ g_jcaps rich buffer;
     capture_drain adds `jcaptures` (algo/op/key/iv/in/out). The native EVP layer is kept as a fallback for when an explicit provider bypasses it.
  ③ **idhd dedup**: Java rich records are authoritative, dropping native echoes by input plaintext (same plaintext, 2s window); `/api/captures` carries source+key/iv/out.
  ④ **panel master-detail**: source (Java/Native) + algorithm + operation + 🔑Key + IV + plaintext (UTF-8) + 🔒ciphertext.
  Hard signal: `DESede/CBC/PKCS5Padding encrypt key=24B iv=8B ct=48B 明文=IDH_LIVE_..订单金额=191.00元`; 10 exact algorithm names fully covered.
  **verify_v11 upgraded to rich-field assertions (algorithm+Key+IV+plaintext+ciphertext), verify_all 27/27.**
  (Next step: move IdhSecurity from the sandbox into the agent-injected dex to work on arbitrary targets; or bring in LSPlant for non-bypassable method-level hooks.)
- 2026-07-10 (crypto-surface expansion round): capturing only AES was too thin—cover the full crypto surface per IDH.
  ① **agent persistent hooks expanded to the full set**: EVP_CipherUpdate(symmetric) + EVP_DigestUpdate(digest) + HMAC_Update/EVP_DigestSignUpdate(HMAC) + SSL_read/write(TLS); capture_stop restores symmetrically.
  ② **demo runs all algorithms** (rotates every 2s): AES-CBC/CTR/GCM, DESede, MD5/SHA-1/SHA-256/SHA-512, HmacSHA256/HmacSHA1.
  ③ **panel categories**: four pill types symmetric/digest/HMAC/TLS; plaintext UTF-8 decoding (Chinese readable).
  ④ New acceptance `verify_v11_capture.sh` (symmetric+digest+HMAC all auto-captured + plaintext contains IDH_LIVE_ + DEX downloadable).
  Hard signal: `cats=对称加解密|摘要 Digest|HMAC`, plaintext `IDH_LIVE_0009_HmacSHA1_订单金额=163.00元`. **verify_all 27/27.**
- 2026-07-10 (panel productization round · referencing the iOS data flow): changed the Web from an "API debugger" into an **operable observation panel**.
  Referencing `.ref/ios-decrypt-helper` (persistent hook→log store→Web polls master-detail list; dump panel downloads directly).
  ① **agent persistent capture**: `capture_start` (persistently install EVP+SSL hooks, no restore)/`capture_drain` (return and clear accumulated)/`capture_stop` (restore).
  ② **idhd auto pipeline**: on agent connect, `capture_start` + every 1.5s `capture_drain` into storage/broadcast; auto `art_dexfiles`→dump each (downloadable).
  New endpoints `/api/captures` (list)/`/api/captures/:id` (plaintext UTF-8 decoding, Chinese readable).
  ③ **sandbox App adds a live crypto driver** (rotating plaintext every 2.5s "order amount=… yuan"), auto-filled as soon as the panel is opened.
  ④ **Web rewritten as a Chinese panel**: default "crypto" master-detail live list (auto-fill, click to see plaintext/ciphertext/thread/time), "unpack (DEX)" one-click Dump+download, process info bar, other features localized to Chinese; debug console kept.
  ⑤ **conflict fix**: persistent hooks/drain contend with one-shot probe endpoints (crypto/net/flow) for the same GOT slots + buffers → idhd `withCaptureSuspended` suspends persistent capture during these three endpoints (pause drain+capture_stop→run→capture_start).
  Hard signal: `/api/captures total>0 on=true`, plaintext `IDH_LIVE_0003_订单金额=121.00元`; `/api/dumps` 4 dex-auto. **verify_all 26/26.**
- 2026-07-10 (usability closed-loop round · referencing iOS): closed the loop product-style on "how to open the observation console", referencing `.ref/ios-decrypt-helper`
  (its `http_server.m` getifaddrs gets the LAN IP, fail-loud states "local access only", floating window URL click-to-copy).
  ① **idhd detects the host LAN IP** (`os.networkInterfaces`, filtering virtual adapters like vEthernet/WSL/docker, preferring 192.168./10./172.16-31.),
  `/health` adds `web:{port,local,lan[]}`, startup banner prints local/LAN (fail-loud if no LAN). Measured `http://192.168.100.11:8760`.
  ② **Web top bar shows the access address** (LAN preferred, click to copy).
  ③ **`dev_up.sh` adds `adb reverse tcp:8760`**—phone browser and computer use the same `127.0.0.1:8760` (via tunnel).
  ④ **sandbox App main screen redone**: shows copyable LAN address + local address + "open in phone browser" button + **live online indicator**
  (polls idhd `/health`: green=console online and shows agent count, red=prompt to run `dev_up.sh` on the computer).
  ⑤ **Web console adds a Debug panel**: monkeypatch fetch to uniformly record every REST/MCP request + WS event (method/status/duration).
  Closed-loop hard signal: the device-side App reads via reverse tunnel `health: ok=true agents=2 lan='http://192.168.100.11:8760'`. **verify_all still 26/26.**
- 2026-07-10 (review hardening round): per the senior review, fixed 3 correctness/stealth defects on the agent side and added verification for each—
  ① **`got_replace` restores original page protection + write barrier after hooking**: after rewriting a RELRO(r--) slot, publish via `__atomic_thread_fence` then `mprotect` back to r--, no longer leaving rw- behind (weakens RELRO / integrity self-check bait). selftest measured `origPerms=r--p slotPerms=r--p protRestored=true`, and the verification script includes it as a pass condition.
  ② **`resolve_sym` uses DT_HASH(nchain)/DT_GNU_HASH to compute the dynsym count**, demoting section-adjacency inference to a fallback—no longer depends on the non-standard layout of `.dynstr` adjacent to `.dynsym`.
  ③ **`got_replace` generalized across all caller modules** (each module still only changes the first real RELRO slot to avoid trampoline deadlock), single-caller behavior unchanged. **verify_all still 26/26**, 1 commit.
- 2026-07-10 (loop#18): **QBDI instruction-level dynamic trace complete—project wrapped up**. Release direct link bypassed the API block to pull v0.12.1 arm64 prebuilt; agent dlopens libQBDI.so, trace idh_trace_target gives retval=30 + 64 instructions. **verify_all 26/26, v0.2–v1.0 all complete. Loop stopped (cron deleted).** 2 commits.
- 2026-07-10 (loop#17): v1.0 session recording/replay (events persisted to idhd-data/events.jsonl, replay verified after restarting idhd) + Web Events tab. suite 25/25, 3 commits. **Features complete, only QBDI(Blocked) remains; no substantive automated to-dos.**
- 2026-07-10 (loop#16): v1.0 polish—MCP brought up to 25 tools + diagnostics export (/api/export/report, metadata only) + generated docs (architecture/threat-model/mcp-tools). suite 24/24, 3 commits. All features except QBDI(Blocked) complete and verified.
- 2026-07-10 (loop#15): v1.0 function-level trace first-class (generic trace_run, any native symbol, args+tid+ts+pointer→string preview, access("/system/xbin/su")). suite 23/23, 4 commits. **QBDI instruction-level trace marked Blocked** (network restrictions prevented pulling the prebuilt + reintegration risk); remaining v1.0 polish items (export/replay/docs/MCP completion).
- 2026-07-10 (loop#14): v0.9 complete—Method Body Recovery (L.7 passive, extract method code_item). v1.0—**Web console** (multi-panel, calls the full API set). suite 22/22, 4 commits. **All core features complete, only QBDI instruction-level trace remains** (high risk, done last).
- 2026-07-10 (loop#13): v0.9 wrap-up—direct syscall scanning (E.9, svc #0 hotspots). v1.0 big item—**MCP Server (19 tools, JSON-RPC, AI-programmable control)**. suite 20/20, 3 commits. Remaining Web UI + Method Body Recovery + QBDI.
- 2026-07-10 (loop#12): v0.8 wrap-up—dex invoke-xref (instruction width table, 21820 methods 0% desync, Cipher.doFinal←JavaCrypto.run). v0.9 start—native crypto constant scanning (H.4: AES S-box/Base64/SHA/MD5/TEA). suite 18/18, 2 commits.
- 2026-07-10 (loop#11): v0.8 core complete—native disassembly (llvm-objdump) + native binary analysis (llvm-readelf: exports/imports/NEEDED/strings). Tools bundled with NDK, no extra dependencies. suite 16/16, 2 commits. invoke-xref + Web UI to do.
- 2026-07-10 (loop#10): v0.7 complete—network↔crypto correlation (forensics closed loop: plaintext IDH_CORRELATE_v1 linked to the TLS request carrying its ciphertext, same thread Δ~33ms). v0.8 start—dex search index (string/class/method). suite 14/14, 2 commits.
- 2026-07-10 (loop#9): v0.7 network TLS plaintext capture complete—GOT-hook Conscrypt SSL_write/SSL_read, captures request (X-Idh-Marker)+response plaintext, bypasses TLS. Built own local HTTPS test stack (selfsigned v5 async cert trap). **Fixed the serious hazard of build_agent swallowing compile errors and running an old .so**. suite 12/12, 1 commit. Correlation (network↔crypto) to do.
- 2026-07-10 (loop#8): v0.6 complete—Runtime Object Inspector (reflection reads live object fields + no-arg method calls). Reached the object via static field, read token/count/note, getToken() call succeeded. Full Java.choose heap enumeration deferred (needs JVMTI/ART heap traversal). suite 11/11, 2 commits.
- 2026-07-10 (loop#7): v0.5 complete—V anti-analysis behavior observation (GOT-hook target native ptrace/access/prop detection, captured defense map + neutralized TRACEME) + S tamper-resistance diagnostics (compat_probe). sandbox adds libidhdetect.so. suite 10/10, 3 commits.
- 2026-07-10 (loop#6): **v0.4 complete—#1 selling point plaintext-boundary crypto capture verified**. Native EVP GOT hook captures AES plaintext "IDH_CRYPTO_PLAINTEXT_v1" (before encryption) in libjavacrypto(Conscrypt). Includes resolve_sym in-memory dynsym resolution, crypto_probe location, JNI reflection trigger. suite 9/9. 2 commits.
- 2026-07-10 (loop#5): v0.4 dynamic channel foundation—native GOT/PLT hook engine (E.8.1) complete and verified on physical device (hook agent's own close, intercept+trampoline does not crash). Dug into two bugs: RELRO slot location, single-slot hook (multi-slot trampoline deadlock). suite 8/8, 1 commit. Next step use the engine to hook EVP and capture plaintext.
- 2026-07-10 (loop#4): v0.4 static crypto channel—DEX parser (dex.ts) + crypto static scanning, host verified (probe dex parses + multi-dex hits Cipher/Mac/AES/HmacSHA256). sandbox adds JavaCrypto. Dynamic hook channel deliberately deferred to a dedicated round (switched to the safer native EVP GOT hook, plan recorded). suite 7/7. 1 commit.
- 2026-07-10 (loop#3): v0.3 ART structural dex capture complete—JNI reflection foundation + ClassLoader cookie→art::DexFile*→begin_ enumeration (untag tagged pointer) + structural dump byte-level sha256 check against known InMemoryDex. Root-caused two bugs on site (tagged pointer pread EFAULT, response buffer truncation dropping newline). 2 commits, suite 6/6.
- 2026-07-10 (loop#2): v0.2 complete—so reconstruction (SoFixer-lite, rebuilt libidh_agent.so valid) + dex header repair (real 5MB dex byte-level restore) + main regression verify_all.sh 5/5. 3 commits.
- 2026-07-10 (loop#1): v0.2 Dump Engine core complete—command channel + maps/read/scan_magic/search/dump+dedup, all verified on physical device (dump byte-level sha256 check against mock dex). 3 commits.
- 2026-07-10: requirements finalized, generalization, injection plan settled (Zygisk root version + gadget/repackaging non-root version), added "anti-analysis behavior observation (V)", infrastructure built. v0.1 end-to-end verification.
