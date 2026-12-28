# Practical Case Studies

> This records **results ADH produced on real targets**—not a roadmap, nor an acceptance checklist.
> Each case answers two questions: ① what was actually obtained this time; ② **what ADH exposed as a tool**.
> Target names are kept (all are public apps), but there are **no accounts, IDs, message contents, keys, or raw captures**—
> those exist only under the gitignored `dumps/` and do not enter the repo.

---

## Case 0 — JD.com (`com.jingdong.app.mall`): eliminating one field illuminated three holes in the tool

### 2026-10-24 Tool supplement (no new target algorithm conclusion)

Steps in the practice that relied on ad-hoc scripts have been hardened: `runtime_diagnostics` distinguishes freeze, generation error, and insufficient evidence; native hook provides per-item observation counts plus filtering/sampling/total control; `trace_session` persists bounded active-call traces, queries with paging, and performs conservative register slicing; `crypto_evidence` verifies each intermediate/final stage by explicit source and full byte pairing. Also fixed FP/SIMD and dual-register return save, after-event mismatch, and thunk/context reuse risk during uninstallation.

This round's verification used a public synthetic fixture and an independent ARM64 self-loading host: 32,813 real QBDI instructions fully drained, root perf real write events/kernel registers/stack/generation checks passed; Host 400 unit tests passed. The randomized evidence challenge covers 4 combination chains, 6 parameter groups, and missing/mismatched negative cases; it verifies verification capability when a candidate and source exist, and cannot prove an unknown VM or key derivation has been automatically recovered. The original JD K/mask initialization and cross-device verification remain unfinished. This round did not deploy a new agent in the JD process; integration status follows `FEATURE_STATUS §2.5`.

### 2026-10-23 Current conclusion (supersedes earlier assumptions below)

The computation chain is `hex(T32(HMAC-SHA256(K36, T16(MD5(message)))))`, where
`Tn(v)[i] = ((v[i] + An[i]) mod 256) XOR Bn[i]`. b5's message is the raw bytes of the request line; b6's is the raw bytes of the signature JSON excluding b6. Under the same local private configuration, the new oracle got **13/13 each for b5/b6**, historical complete device requests **12/12**, JSON **13/13**; 6 complete JSONs from the old process also matched.

The key breakthrough was independent root perf: when the app domain was denied, the root domain could still capture real writes under SELinux Enforcing. Kernel GPR/thread stack located the interpreter's byte addition/mod 256/XOR, then confirmed the standard primitive at the six-parameter HMAC boundary. The generic capability has been consolidated as `root_watch`, with no target addresses/keys in the source; the calculator and parameters stay only in the gitignored directory.

Scope limits: the runtime values of K and the transformation parameters have been obtained; initialization/derivation and cross-device remain unrecovered. The 2026-10-22 record below is kept as the historical scene; its "b6 = MD5", "not a formatter", and incomplete-trace exclusions have been corrected by later experiments. The current complete handover is in `HANDOVER_JDGS_B5.md`; do not restart the elimination from old conclusions.

Date 2026-10-22. Target is `b5` in the `jdgs` header (64 hex characters). Conclusions already established:
`b4 = base64(RC4_key20(zlib(fingerprint)))` matched 412/412 bytes, `b6 = md5(JSON without b6)` matched 6/6.
`b5 = hex(X)`, X is 32 bytes—this is **positive identification**: hook the generic hex encoder; its hex output exactly equals the b5 the target itself writes into JSON, not "looks similar".

### What was obtained

**X is not any of these** (each item uses "first prove it matches", not guessing):

- Not `sha256(request line)`, not `sha256(JSON)`: hooked the SHA-256 driver (5-state dispatch, `(buf,len,out)`) and captured 26 complete messages; neither byte order matched;
- Not any of md5/sha1/sha512/sha3/blake2s/sm3 × 4 byte orders: all 6080 combinations did not match;
- Not "JSON with b5 removed then hashed": none of the three splitting methods matched;
- Not the RC4 keystream: replayed the hooked 20-byte key + textbook KSA already verified 256/256, scanning the first 4096 bytes × 3 byte orders; no match.

**Two disassembly facts that fixed the direction**:

1. `libjdg+0xf643c` is **a single step of the bytecode interpreter**, not a formatter—`ldr x8,[x2,#0x20]` fetches the current instruction record, XORs the opcode from `[x8+4]`/`[x8+8]`, and after `cmp #0x23a` takes the jump table `br` at `.rodata` 0x64320. The instruction record is 10 bytes. Earlier `trace_digest` ran only 31 instructions then `completed`—not because the function was small, but because **stale state sent it into the out-of-range opcode branch**.
2. SHA-256's IV/K **are standard values but stored little-endian per word** (read in-process as `67 e6 09 6a …` / `98 2f 8a 42 …`). So when "the structure is clearly SHA-256 but it doesn't match", suspect output byte order first, not the algorithm.

### What ADH exposed (fixed this round)

| Symptom | True cause | Fix |
|------|------|------|
| The instruction record pointed to by `*(state+0x20)` in the VM frame **could never be read** | `mem` could only take a window from a register, not follow one level of pointer; by the second `memory_read` that page was already munmap'd | Added `@x2+32:512` indirect window (record supports `deref`/`ptr`), `verify_v112` |
| Three times concluded "`memAfter` produced nothing" | post-call records had **no seq**, so the documented `(hookId, seq)` never matched; shape also differed from pre records (flat vs `mem:[…]`), and host preview stayed empty | seq passed via a saved empty slot + shape normalization, `verify_v113` |
| Calling a function that "writes output" killed the target directly | `native_call` `args` fills x0..x7; passing a NULL destination pointer means writing to address 0 | `malloc` first, then pass (learned from restarting the target 3 times this round) |
| Running the `memAfter` A/B, the A group (without memAfter) also crashed | What was hooked was `strlen`—hooking an extremely hot function by itself kills the target, unrelated to the stub | A/B must use cold functions (`atoi`/`labs`) |

Also two pure measurement traps: `memory_read`'s parameter is `size`; passing `len` returned `bad size` for every address (looks like a permission problem); `live_captures`'s `category:"system"` filters the ring buffer first, and `total` reports the count **after filtering**, so judging "hook did not hit" from it is wrong.

---

## Case 1 — Chaoxing Learning (`com.chaoxing.mobile` 7.0.4 / SecNeo Bangcle hardening)

Device OnePlus PGP110 `aa165071` / Android 15, module `adh` v0.3.10 onward. Date 2026-09-26.

### What was obtained

**Unpacking: 13 dex / 143,312,364 B / 98,135 classes / 748,297 methods**, every dex has `dex_coverage.recoveryRate=1`, `unresolvable=0`, checksum and signature all valid (**no method extraction**). The 13 real dex produced by one-click `dump_all_dex` are **byte-for-byte identical in sha256** to the earlier manual extraction.

**Protocol: Easemob/Hyphenate IM — MSYNC.** See "Target intelligence" below.

### ADH defects exposed this time (two fixed, see §improvement log)

| # | Symptom | Root cause |
|---|---|---|
| A | `memory_read`/`search`/`scan_magic`/`dump`/`art_dexfiles` **all failed as a group** | Target `prctl(PR_SET_DUMPABLE,0)` → `open("/proc/self/mem")` returns EACCES even for itself, and all agent memory-read paths went only through this fd |
| B | `art_dexfiles`/`java_hook`/`trigger`/`object_*` all `no JavaVM` | Agent loaded by Zygisk via **memfd**; linker refused `dlopen("libart.so")` (`not accessible for the namespace "(default)"`), and the bare name was not in the app's search path |
| C | `memory_scan_magic` could not scan app heap | Budget (256 hits / 512MB / 64MB per region) was consumed by framework OAT dex magic, and clipped regions were not reported |
| D | `dex_repair` returned a 120MB dex inline as base64 (160MB reply) | Reply's `repairedB64` echoed the whole file, while the caller already had those bytes |

**Key point: neither A nor B is a design error; it's "nobody tested that path."** All 79 device acceptance tests ran on the sandbox `System.loadLibrary` self-load path—that path structurally cannot produce a memfd-loaded agent, nor encounter an undumpable process. **The gate happened to bypass the very reason this tool exists.** (See Case conclusion #1)

### Target intelligence (reusable hardening shape)

**SecNeo / Bangcle (`libDexHelper.so` + `com.secneo.apkwrapper.*`) decoy structure:**

- ART names it `[anon:dalvik-classes.dex extracted in memory from …/base.apk]`, and **`file_size` is inflated to 120MB**—it looks exactly like "the big dex I'm looking for".
- But its `class_defs_size` is **only 17**, content is `com.secneo.apkwrapper.*` + ARouter routing table. **This is a shell, not code.**
- **Real dex is in `[anon:libc_malloc]` regions** (this time 13 evenly spaced slots in a 160MB region), **ART gave it no name**.
- So **relying only on `art_dexfiles` (ART DexFile enumeration) completely misses the real payload**; must use memory scan / region dump. (Both paths were run this time: after fixing B, `art_dexfiles` reported 14 DexFiles, exactly 1 shell + 13 real dex; magic scan alone still couldn't find them at that time.)

**Heuristic for identifying a "decoy dex"**: `file_size` is grossly disproportionate to actual `class_defs_size`/`data_size` (this time 120MB vs 17 classes / data_size 19,480 bytes).

### Target intelligence: Easemob IM (MSYNC)

- Protocol **not in dex**, in `libhyphenate.so` (8.9MB). Dex only has the JNI adapter layer `com/hyphenate/chat/adapter` (95 classes); top-level SDK class names not obfuscated, `com.hyphenate.chat.core` obfuscated.
- Protocol name **MSYNC**, protobuf, package `easemob.pb`; envelope `{verison(original typo), command, payload, trace_id, compress_algorimth, encrypt_type}`.
- **Payload not encrypted** (`encrypt_type:[0]`, `compress_algorimth:0`), security only in TLS.
- IM channel is **WebSocket over TLS** (`:443`), plus REST and a separate reporting channel.
- **Most valuable methodological finding: the SDK itself logs the protocol plaintext to logcat** (tag `ONE SDK`), one decoded MSYNC per line. **Repeatable, non-invasive, no need to decrypt TLS.**

**Unresolved**: the **binary field numbers** of MSYNC in WebSocket frames. The protobuf descriptor table is stripped; field numbers exist only in generated serialization code; and GOT hooks on libc symbols (`send`/`recv`/`sendmsg`/`recvmsg`/`readv`/`connect`) got **0 hits in 5 minutes** with heartbeats every 30s—showing this I/O path **does not go through those symbols**.
→ **This is an open problem for ADH; see Case conclusion #2.**

### Case conclusions (fed back into tool improvement)

1. **Verification blind spot is the most important problem for this project** (✅ done, roadmap adds WS-L). Everything green at the gate ≠ usable on device.
   · ~~Originally proposed fix: add "only via Zygisk injection" variant + "call `prctl(PR_SET_DUMPABLE,0)` at startup" variant to sandbox.~~
   · **Measured correction**: `prctl(4,0)` **does not block** self-reading `/proc/self/mem` on this ROM; even if that variant were built it **would not fail**, so it's decorative → not built (this does not affect A's conclusion: targets that deny that fd do exist, they just cannot be manufactured by prctl).
   · **Actual fix**: ① assert **Java/ART capability** on the **existing** injection-path acceptance—`verify_v75` already created the "memfd injection, no `JNI_OnLoad`" condition, but never asserted Java capability (new `verify_v98`); ② add a **force-direct-read** switch so the memory-read fallback covers **all** read commands (extend `verify_v97`). Mutation control has proven v98 has teeth: disabling JavaVM lookup makes it FAIL, with symptoms character-for-character identical to the real defect.
2. **`native_hook` `ok:true` + `hits:0` cannot self-attest** (✅ done): on successful install `original`/`replacement` look fine, but whether the hook landed on the real call path cannot be judged—this time it could only be inferred by **external reasoning** like "heartbeat period vs 0 hits".
   → status now gives mechanism facts: `slot`/`slotsPatched` (which slot changed), `slotCurrent` (whether patch is still there), `pageProtRestored` (whether RELRO was left writable), `firstHitMs`, and derived `verdict` (`fired` vs `installed-never-fired`).
3. **Can't aim accurately on large targets** (✅ done): memory scan had no range parameters, no paging; `dump_all_dex` only reported counts not nature (which of 14 is the decoy shell, a human had to look).
   → scan adds `minAddr`/`maxAddr` (outside-window regions skipped, reply echoes window, adds `regionClipped`); `dump_all_dex` classifies each dex's carrier and **builds the index in the same pass**. Chaoxing re-verification: `realDexCount 13 / carrierCount 1`, `realBytes 143MB` vs `totalBytes 263MB`.
4. **Artifact lifecycle** (✅ done): `dumps` map only in memory (disk artifacts "disappear" after daemon restart); disk `captures/*.bin` had no reclamation, leaving about 1.1GB this round.
   → on daemon startup **re-adopt** from `captures/` (re-hash, self-heal, no side index), plus `settings.artifacts{maxBytes,maxAgeDays}` reclamation (deleting files also deletes dex index rows). Acceptance `verify_v99`: 281 artifacts all returned after a real restart, marked `disk-reload`, no dangling paths.
5. **Lacks one-click orchestration** (✅ partially done): pieces exist (scope → cold start → probe → `art_dexfiles` → `dump_all_dex` → index → coverage) but are not wired together; this time ~20 tool calls of archaeology.
   → `dump_all_dex` now has built-in classification + index building, one step "dump then read report"; **cold start/probe still manual**, and the T0/T1 recovery session that was intentionally deleted is **not** restored.

---

## Case 2 — KilaKila / Manbo (`com.uxin.kilaaudio` 1.6.18, **no packer**)

Device OnePlus PGP110 `aa165071` / Android 15, module `adh` v0.3.12. Date 2026-10-12.
(Full field notes contain keys and plaintext, under gitignored `dumps/kilaaudio/ANALYSIS.md`.)

### What was obtained

**Unpacking**: one `unpack` produced **10 real dex / 65.6 MiB / 0 decoy shells**, indexed directly—the target was not packed, so this time there was no Chaoxing-style "unpack first before analysis" act.

**Login phone number encryption — algorithm + key + proof**. One UI-driven action (adb taps + input) triggered "send verification code"; `EVP_CipherUpdate` captured **11 bytes of plaintext (phone number)**, and the agent's ctx→key link simultaneously gave the **16-byte key and IV**; recomputing locally with those two values produced output **byte-for-byte identical** to the `cellPhone` field the App actually put in the request parameters. Algorithm is **AES-128-CBC / PKCS7**; IV is a string constant in the source, key is not (see below).

**Panorama from the same toolkit**: the App's own AES/RSA utility classes, certificate-pinning config decryption path (AES-CBC + RSA, key delivered by server as `ENCRYPTED_AES_KEY`), player's AES-CBC/NoPadding, IM's HMAC-SHA1/MD5, **analytics channel's AEAD (GCM-like)**, plus several third-party SDKs' respective AES. Classification relied on `dex_index_search`'s `stringCallers` ("which code references this algorithm name") + `callers` ("who calls JCE"), one command per class, far faster than chewing bytecode function by function.

**Business login protocol fully recovered + signature broken** (same evening): all four fields of `POST /api/v549/user/login/password` form (encrypted phone / encrypted password / source / signature) recovered; the **entire request body recomputed locally matched the device byte for byte**, and the server accepted it (random number returned "user does not exist" (`用户不存在`) rather than "signature verification failed" (`签名校验失败`)). Algorithm details in "Addendum: signature algorithm" below.

### ADH defects / environment facts exposed this time

| # | Symptom | Explanation |
|---|---|---|
| A | **Business request not sent**; capture only had analytics domain | App's own `PublicKeyManager` reported `server public key check fail`, business call `Failed to get response after 3 retries`; searching the 500 records for known encrypted phone also 0 hits → request intercepted client-side. Removing our hooks and retrying **showed no difference**, so at least it's not caused by our GOT hooks, but it also wasn't proven that removing them would work. **TODO** |
| B | `am start -n <pkg>/main.MainActivity` rejected with `SecurityException: not exported` | Cold start must use launcher entry (SplashActivity from `cmd package resolve-activity`) or `monkey -p`. `verify_v102_policy.sh` already did this, but hand-written scripts tripped once |
| C | Process with LSPlant/GOT hooks leaves `SIGSEGV code 0 (SI_USER)` tombstone on `force-stop` | Stack in ART `MarkCompact::UpdateLivenessInfo`—**died in GC thread while process was being torn down**. Reading it as "target integrity self-check suicide" last round was **over-interpretation**; this case corrects it |
| D | `dex_crypto_scan`'s `cryptoApis` always empty for App's own dex | It only matches methods **declared** in `javax/crypto`, `java/security` prefix classes; the App does not declare those classes. Useful is the same response's `algoStrings` + indexed `stringCallers`. **TODO**: either change `cryptoApis` to "App methods referencing these classes", or clearly document what it is |
| E | `java_hook`'s `lastArg` for a `byte[]` parameter is `[B@…` | So "hook the encryption function and see the key" doesn't work; getting the key this time relied on the **agent's own native-layer ctx→key link**, not a Java hook |
| F | **Installing LSPlant Java hooks crashes the target** | After cold start, installing just one `okio.RealBufferedSink#writeUtf8` hook: process `SIGSEGV` in `ClassLinker::SetupClass` within ~6 s, `pc` lands in an `<unknown>` mapping (not belonging to any loaded so)—like code in a replaced ART. **Native (GOT) hooks on the same timeline were stable throughout**. **Diagnosed 2026-10-13** (see below): crash cause is "**hooked a class the bridge itself depends on**", not "hot", not "class not loaded"; the latter's `pc` location was pinned down—sandwiched **between** two Dalvik GC anonymous regions, not in any mapping. |
| G | `CAnonymous::PrintLog` logs are dead code | Target native layer has logs like `"input string was:"` / `"version:N,actual salt was:"`, but only emitted when the external logger pointer is non-null, and the App never registers one → never visible in `logcat`. **Don't treat "not in logs" as "path not taken".** |

### Addendum: diagnosing the Java hook crash (2026-10-13)

Test `Init` and `Hook` separately (`javahook_probe` only does `adh_javahook_init`, explicitly no hooks), then a frequency ladder:

| Variant (all install one hook after cold start) | Result |
|---|---|
| `javahook_probe` (Init only, no hook) | ✅ survived 75 s |
| `okio.RealBufferedSink#writeUtf8` (~42/s) | ✅ survived 240 s, 10k+ hits |
| `java.util.HashMap#get(Object)` (77/s, boot classpath) | ✅ survived 90 s, 6897 hits |
| `java.lang.String#length()` | ❌ **dead in 3.1 s** (reproduced twice, both 3.1 s) |

**Conclusion: not "hot", not "class not loaded", but "hooked a class the hook bridge itself depends on".** The bridge uses `java.lang.String` when rendering arguments/return values/event JSON; hooking `String` makes the bridge recurse into itself. The usable rule is **do not hook `java.lang.String` (and classes the bridge itself depends on)**; other classes are fine—this changes Java hooks from "unusable" to "has clear forbidden zones, usable".

The two crash signatures differ, both downstream manifestations of this family:
* Hot/self-reference: `SIGSEGV` in **JIT thread pool**, `art::LiveInterval::AddUse` ← `SsaLivenessAnalysis` ← `ComputeLiveness`;
* The other: `ClassLinker::SetupClass+348` calls out, `pc` sandwiched **between** two Dalvik GC anonymous regions (not in any mapping).

**Also fixed a real defect**: patch 3 of `tools/fetch_lsplant.sh` let `JitCodeCache::Init` "keep running" on failure, so `JitCodeCache::Available()` was false and `RecordJitMovement()` never ran—JIT code movement tracking **never started at all**. Root cause was not "symbol stripped" but **renamed**: `GarbageCollectCache` does not exist in dynsym or symtab, while `JitCodeCache::DoCollection(Thread*)` exists and is exported with the same parameter shape. `HookSyms()` already supports multiple candidates, so patch 5 only added one candidate (normal ROM behavior unchanged), and patch 6 reports `jitTracking` in the probe receipt. Two independent pieces of evidence: `javahook_probe` went from `jitTracking:false` to `true`.

### Addendum: signature algorithm (same evening)

The business interface's `sign` is **mandatory**—without it the server directly returns "signature verification failed", and it is computed in native; Java only sees one forwarding call. The cracking path is worth noting because **it needs no Java hooks**:

1. **Get payload from SSL plaintext, not Java hooks**. After `capture_start`, the agent's native SSL hooks were already providing TLS plaintext; `live_captures` with `category:'net'` got the complete request body in one read. This path also avoids defect F.
2. **Don't reverse the algorithm from a hooked signature**—a signature is a "function of parameters"; if what you hooked was another request (different endpoint/different field set), the equations you reverse are wrong. Must pin down the **payload** first, then talk about the algorithm.
3. **If the target so is not stripped, read symbols directly**. `llvm-nm -D` lists `EncryptSalt` / `mapToQuery` / `CAnonymous::Encrypt` / `EncodeTool1` / `EncodeTool2`; following the JNI entry and disassembling 40 lines reveals the main flow, an order of magnitude faster than guessing interceptors in Java. **"Impressively named custom digests" must be tested**: here `EncodeTool1`'s IV and K tables were just standard MD5, `EncodeTool2` was SHA-256—names are untrustworthy, constant tables are trustworthy.
4. **Read compile-time constants directly from the file**: salt is a `std::string` in `.bss`, initialized by `_GLOBAL__sub_I_*.cpp` from a `.rodata` literal—disassemble those three `__cxx_global_var_init*` to get the address, then read the string from the file; no need to run or dump memory.
5. The server became the final arbiter: after fixing, a random number returned **"user does not exist"** (`用户不存在`, business verdict) rather than **"signature verification failed"** (`签名校验失败`, protocol verdict)—**the change in error code is the pass/fail signal**.

### Target intelligence (reusable shape)


- **Encryption utility class obfuscated to single letters**: `<pkg>.base.utils.encrypt.a` (AESUtil), methods `b/c/g/h/i/t/u/v/w/x/y`; static boolean field is "initialized or not", calling before initialization throws—**this itself is a locating clue**: whoever still needs initialization wasn't used by this flow.
- **Fixed IV + server-delivered key**: AES IV is hardcoded in `certpin.c` as a string constant, key comes via config delivery. So "search dex for key" is doomed; "search dex for IV / algorithm name" usually works.
- **Multiple key sets coexist in one App**: login one set, certificate config one, player one, analytics one, third-party SDKs each one, and **at least two sets have key == IV** (`key == iv`). Seeing 11 bytes of plaintext, don't rush to call it a phone number; first compute candidate plaintexts with its key/IV and compare.

### Addendum: two real boundaries of the capture path (2026-10-13)

- **Multi-process**: this target runs main process + `:core` + `:player`. Confirmed on device—ADH's scope originally matched **process name** literally, so "checked the package name" only covered the main process; secondary processes had no agent at all. **If an App's network stack is in a secondary process, no matter how good the side-channel is, that process has nothing**. Fixed (package name covers all processes of the package), but this lesson is general: when suspecting "can't capture", first confirm whether **the process sending requests** actually has a capture surface.
- **The proxy itself**: in device reproduction, even with the side-channel installed in all three processes (`on 12/13`) and the system proxy set to the local port, the target's sockets this round still **connected directly to 443** (`/proc/net/tcp`, filtered by uid), 0 connections at the proxy—i.e. this round it didn't use the system proxy; while on the same machine, same proxy, an earlier round did decrypt the login request. **Conclusions must be separated**: whether the side-channel works is ADH's responsibility (provable on device); whether the proxy can see plaintext also depends on whether the target is willing to use the system proxy, which is outside ADH's control. **Evening of 2026-10-13: this 13-item Java side-channel has been removed from the product.** After silent callbacks, the same address still killed the process in `MarkVisiblyInitialized` (uptime ~1 hour). TLS plaintext continues via native `SSL_read`/`SSL_write`.

---

## Case 3 — China Mobile (`com.greenpoint.android.mc10086.activity`)

Device OnePlus PGP110 `aa165071` / Android 15. Date 2026-10-21. Main process logged in; `:tools` process online, but did not assemble HTTP.

### What was obtained

Two signature headers on business interfaces after login. Recomputed from the plaintext at `EVP_DigestUpdate` in the process and compared with header values: **all 16 with these two headers matched, 0 mismatched**. One of them's input shape was also verified item by item (URL + `_` + JSON + fixed suffix). Another interface's body was decrypted to JSON with the captured AES-128-CBC key, and re-encrypting that plaintext matched the body **byte for byte** (3 items).

The SMS login request is not in this batch of exchanges. The large body of the business interface could not be decrypted with seen keys (21 items). Response bodies also couldn't be decrypted with these keys (26 have body, 0 decrypted).

Capture ring `complete:false`, `dropped` is far larger than what remains in the window. The numbers above only cover the 37 still in the exchange list, not all requests the process ever sent.

### ADH defects exposed this time

| # | Symptom | Root cause |
|---|---|---|
| A | Had to hand-write scripts for signatures, pairing digest plaintext with one HTTP request | No result for "which header this digest hit, how many matched" |
| B | Decryption side only sees ciphertext; some `EVP_CipherUpdate` have no key/iv | Hook copies input at entry. Key comes from an earlier Init; if it doesn't match, left blank |
| C | List preview often has no path | Preview truncates on long fields before the digest; must open details one by one |
| D | `llvm-nm -D` / `readelf --dyn-syms` empty for dumped so | Rebuilt file has no section header; dynamic symbols exist, tools just don't see them |
| E | Conclusions easily become "the protocol is just these" | Ring overflow only in health; analysis conclusions don't automatically carry "window incomplete" |

## Case 4 — JD.com (`com.jingdong.app.mall` 16.1.50): the `jdgs` header

Device OnePlus PGP110 `aa165071` / Android 15 / SDK 35, Zygisk injection. Date 2026-10-22. Target had no packer, but signature library `libjdg.so` only exports `JNI_OnLoad`, internally a custom VM.

### What was obtained

`jdgs` is a JSON in the request header: `b1` device UUID, `b2` JDGuard version, `b3` protocol version, `b4` Base64 payload, `b5`/`b6` two SHA-256, `b7` timestamp. Generation point is `JDGuardHelper$1#genSign(URI, byte[], String, String, boolean)`, returns `Map` with only the `jdgs` key; call chain `HttpSettingTool#doSignUsingJdGuard → ParamBuilderFor*#setupParams`. It is generated for **every** signed request, not just the login SDK.

`b4`'s input was captured: hooked zlib `compress` on `libjdg.so`'s GOT; the hit's `x2/x3` are the full pre-compression plaintext (371 B, `x3=0x173` matches), content `{"e1":<eid>,"e2":"<version>§§0§§<package name>|<32hex>|<client version>§§-…","e3":<millis>,"e5":<33 B>,"e4":<uuid>}`—`e4` differs each time (nonce), the rest is device/package/version fingerprint. Compressing the same plaintext locally yielded 293 B, while `b4` decoded to 296 B.

**Not recovered**: the secondary transform of those 296 B. `native_crypto_const` found only SHA-256 / MD5 / SHA-1 / Base64 in the library; `crypto_variant_scan` found no AES structure; `e5` is not standard Base64 either. It's an implementation inside libjdg's own VM, not a call at the OpenSSL/JCA boundary, so `capture_start`'s crypto hooks (EVP/JCA) completely miss it.

### ADH defects exposed this time

Status column: **fixed** = has code + acceptance; **withdrawn** = removed after proving unsafe; **unfixed** = known, not done yet (with a feasible next step).

| # | Symptom | Root cause | Status |
|---|---|---|---|
| A | In Java hook events, args are `java.net.URI@30d92b0`, return `java.util.HashMap@20b20ae` | Bridge only renders `args[0]`, objects all degrade to `classname@hash`; protocol analysis has no arguments | **Fixed** (round 1): all args + `byte[]` hex, URI/Map/JSON `toString`; `MAX_ARG_BYTES` 64 → 2048 |
| B | Wanted to hook `libjdg` native, only one `JNI_OnLoad` export visible | Methods all registered dynamically via `RegisterNatives`; installing `jni_hook` afterward doesn't see registrations that already happened | **Unfixed**. Enumerating this half is enough (`java_enum` marks `native`; measured `Bridge` only has `main` native); to get fnPtr either read `ArtMethod.data_` (parse ART layout per API), or automate the static chain `JNI_OnLoad → RegisterNatives → ADRP/ADD table address`. Manual recipe see row C |
| C | Tried pre-installing `jni_hook` at hello; App **SIGILL** within 5 min, another time **ART GC null pointer** | Inline patch `RegisterNatives` in `libart.so`; wrapper itself normal (stable when installed late at 40 s) | **Withdrawn**: capability removed from startup policy. Safe solution is statically reading the registration table: `native_disasm JNI_OnLoad` → only `RegisterNatives` call → `memory_read` method table → `{main, (I[Ljava/lang/Object;)[Ljava/lang/Object;, fnPtr}` |
| D | `native_hook` could only capture memory **before the call**, couldn't get `compress` output | No `memAfter`; at the time could only "read x0 before next hit", measured all zeros | **Fixed** (round 5): `memAfter` post-call window (1..512 B, `phase:"after"` + `ret`); on device inflated `78 9c…` back to 371 B plaintext |
| E | `memory_disasm module+offset` failed directly, reporting `Failed to disassemble, error: OK (CS_ERR_OK)` | capstone-wasm throws on **zero instructions**; error branch printed success code as error | **Fixed**: returns `count:0` + `undecodedBytes` + `note`, 3 unit tests |
| F | `native_analyze` on a 1.6 MB so returned ~19 MB strings | No paging/length truncation, fills context in one shot | **Fixed** (round 7): `maxStrings`/`stringsOffset` paging + per-item `maxStringChars` truncation + `nextOffset`/`longStrings`/`scanCapped` explaining what was omitted; also fixed "string at EOF dropped" |
| G | With multiple targets, `live_captures` mixed sandbox self-test data and target in one stream | Tool lacked `session`/`package` filter (`http_exchanges` had it) | **Fixed** (round 7): same filter semantics (records first stamped with their own package) |
| H | Static reading of Java logic still manual | `dex_method_code` only returned bytecode hex, no Dalvik disassembly | **Fixed** (round 7): `disasm:true` goes through SDK `dexdump -d`, streaming parse, keep only matched methods, per-method `maxInsns` limit; states clearly when tool missing/head check stale and keeps original bytecode |

### Round 2: facade, opcode, and oracle

`Bridge` (`com.jd.security.jdguard.core.Bridge`) is JDGuard's Java facade, exposing only a `static native Object[] main(int, Object[])` and one layer `entry(int, Object[])`. `getAppKey()` returns exactly `b1` (so `b1` is not a device UUID, it's the key JDGuard gives this App), `getJDGVN()` gives the bulk of `b2`, `androidId()` is the 16 hex appearing in requests.

Hooking `entry` yielded a complete sample: `opcode=101`, args `[byte[1727] "POST /client.action <md5(body)>…", <device placeholder string>, <eid>, "1.0", <e5>, <nonce>, null]`, return `[jdgs JSON]`. **Thus b4's input is fixed: request line + body digest + device fields + e5 + nonce**; the pre-compression plaintext captured last round is the JSON the native side assembles from these fields.

To turn it into a repeatable oracle, first added array marshaling to `java_call`. First time passing the first element as `String`, target aborted right at `GetArrayLength` (`not an array: java.lang.String`)—which in turn proved the call really entered `main`; after changing to `byte[]` and calling again, **command timed out, process subsequently killed**. `entry` depends on real call context; calling remotely from the agent's command thread hangs, and `java_call` has no isolation: one blocking target method drags the whole command channel down. **The oracle path must first solve "call on the target's own thread + abandon after timeout"**; it's not solvable by adding a parameter.

### Round 3: structure of `b4`

Pair the two events within the same signing operation by **tid** (pairing by timestamp fails: 2 concurrent signatures in the same millisecond), independently recover a keystream from each; the two agree on **291/294 bytes (99%)**; any other two calls only 0–1.4%. Thus fixed:

```
b4 = base64( zlib(JSON) ⊕ keystream )
```

**Corrected in round 5 after `memAfter` got the target's own compression output**: ciphertext and compressed stream are **exactly equal in length** (295/295, 294/294, 294/294, 293/293), so no prefix, it's **equal-length XOR**; the "1-byte header" seen in round 3 was an artifact of local zlib differing by one byte from the target zlib. Exclusions unchanged: within one operation when plaintext differs by only 4 bytes (timestamp), ciphertext differs by only 6 bytes and positions are preserved—**no avalanche, not AES-CBC/ECB**; byte-wise comparison also not plain deflate; with the exact compressed stream, keystreams of any two calls agree 0–0.7%.

**Keystream carries a per-call salt**: two calls of the same request (same `t=`, same functionId) within one operation have **completely different `b4`**—so K is not determined only by the request, it mixes a per-call quantity (most likely the `e3` timestamp).

Also corrected: `e4`/`e5` are install constants (6 calls within 90 s all identical), not nonces. What remains unknown is keystream derivation—its SHA256/MD5 over `e3/e4/e5/e1/e2` and counter modes don't match; it's a PRG inside libjdg's custom VM.

### Round 4: keystream derived per request

After raising the `byte[]` render limit to 2048, hooking `Bridge.entry` directly sees the signature input itself (255-byte ASCII): `POST /client.action <40 hex digest>&area=…&build=…&client=android&clientVersion=…&ef=1&eid=…`. The signature covers **request line + body digest + selected query parameters**, which explains `b4`'s per-request variation.

Keystream derived per request: two calls of the same request recover the same K prefix; different requests 0–1.4%. Exclusions: `rand`/`random`/`srand` are imported but called 0 times on the signing path; no textbook PRNG constants in the library; `SHA256/SHA1/MD5/HMAC-SHA256` over the request (concatenating `e5`/`e4`/`eid`/`appKey`/`e2` respectively, adding counter0, trying both prefix/suffix)—53 constructs all failed. What remains is a custom PRG inside the VM.

### Round 6: eliminating standard cryptography cleanly

With exact D and C from the same call, can cleanly test standard constructs: `AES-128/256-CTR` and `ChaCha20` (12 seeds × 5 IVs, 112 groups), `RC4` (12 seeds × 5 drop, 60 groups), and hash chains between 32-byte blocks—**all failed**. `e4` corrected to a "per-session" identifier (stable within the same process, changes on restart).

Incidentally saw jdguard using `access()` to probe emulator traces (`vboxguest.ko`/`vboxsf`/`qemu_pipe`/`goldfish`/`bluestacks`/`androVM`…)—such behavior should be summarized by `detect_summary`'s sys hooks; this time it was seen incidentally from the `access` GOT; no `/dev/urandom` reads in the sampling window.

**Lesson from this case**: once the target moves cryptography into its own VM, "capture at standard library boundaries" and "scan standard constants" both fail simultaneously; at that point what saves you is not guessing algorithms again, but whether the **input side** (pre-compression plaintext already captured) and **output side** (`b4`'s byte structure) can align. ADH's input side was sufficient this time; the output side lacked `memAfter`.

### Round 12: breakthrough—20-byte key, b4 fully recoverable

```
b4 = base64( RC4_key( zlib_compress(fingerprint JSON) ) )
```

key = the **20 bytes** passed to `libjdg+0x89480` (KSA). Verification: using the captured key, run KSA+PRGA on the same call's b4 → got `78 9c …` → **inflated to `{"e1":…,"e2":…,"e3":…,"e5":…,"e4":…}`**.

Key points:
- State is **per-thread cached** (after the first signing the state address doesn't change, no longer written) → KSA only runs on **the first signing on a new thread**; therefore must "restart App → capture immediately".
- `0x89480` hook without `mem` hit once and **didn't crash**; `mem:"x1:32"` is only valid when copying the key at the call moment (reading that pointer later is reused garbage).
- The 20-byte key has a "fixed salt + varying bytes" structure (bytes 3–7, 10–15, 19 identical across two captures; 0–2/8–9/16–18 differ), like pointer/timestamp bytes mixed into fixed salt.
- **Disable hardware watchpoints**: after installing perf breakpoints on JD, target SIGSEGV'd the third time (JDGuard anti-tamper detects hardware breakpoints). Use hooks/static from then on.

**Lesson from this case (updated)**: after three consecutive misidentifications of obfuscated code as algorithm (xor compare, character state machine, width storage table), what actually broke it open was **data flow**: `memAfter` gets compressed output → watchpoint points out "who touches it" → find RC4 → then follow the `(state,key,len)` inputs to grab key. Not by understanding 542 KB of obfuscated body, but by making the target hand over the key data itself.

### Round 11: b4 is RC4 (byte-by-byte proof), only key left

Conclusion: `b4 = base64( RC4_{key}( zlib(fingerprint JSON) ) )`. Not a custom VM PRG, just RC4.

How it was found (the previous three guesses were wrong; this one hit via a watchpoint):

| Location | I once thought it was | Actually |
|---|---|---|
| `0x97b78` `eor lsl #5/#29/#28` | xorshift PRG | obfuscated compare `cmp (a^(a<<5)),(b^(b<<5))` |
| `0xf6474` `eor w9,w9,w23` | keystream loop | per-character state machine (16-bit jump table) |
| `0x1020a4` 11-entry jump table | bytecode VM | width-based storage helper (`strb/strh/str/w`) |
| **`0x89608`** `ldrb w9,[x20,x22]` | — | **the instruction where RC4 PRGA reads plaintext** |

Evidence chain (all self-consistent within one call):
1. GOT hook `compress` + `memAfter:"x0:512"` → target's own compression output D.
2. At compress return moment install rw watchpoint with `hw_watch action:"after"` (x0) → first instruction accessing D = `libjdg+0x89608`, its function entry `0x89574`, swap helper `0x89560`.
3. At that entry install `mem:"x0:192,x0+192:66"` + `memAfter:"x2:192"` → captured 258-byte state (`S[256]+i+j`, **valid permutation**, `i=j=0`) and the first 192 output bytes of the same call.
4. Run PRGA with that state over D → **byte-for-byte equal** to those 192 bytes, and equal to the first 192 bytes of `base64decode(b4)`. **RC4 + state both matched.**

Key unknown, but candidates precisely excluded (KSA deterministic: compare full 256 bits): `e5`, `eid`, per-call uuid, full request, `e5+eid`/`eid+e5`, their `sha256`/`md5`, `sha256(JSON)`, `sha256(D)`, `md5(D)`, `appKey`—best score 3/256 (random ≈ 1).

Next step (decided): take the state buffer's first-byte address from the `NATIVE_HOOK` event's `x0`, install watchpoint → next call hits **KSA's `S[0]=0`** write instruction → disassemble → key pointer/length → grab key.

Tool side: `hw_watch` was added this round (`perf_event_open` breakpoint + sampling ring + auto-disarm, supports "arm by register at hook return"); two pitfalls recorded in `PROGRESS.md`: must explicitly `IOC_ENABLE`, and under SELinux the app domain gets EACCES (`perf_event_paranoid=-1` is not enough). **Cost**: after installing the `mem+memAfter` inline hook at `0x89574`, the target crashed once with SIGSEGV (evidence already captured beforehand).

### Round 7: circle back to fill in F/G/H of this table and `java_call`

After analysis wrapped up, fix item by item per the table; changes and acceptance see the same-day round 7 record in `PROGRESS.md`. Two new target facts learned this round:

- **`java_call` is no longer a "drags the channel down" call**: added a separate attach thread on the agent side; `java_call {detach:true}` immediately returns `callId`, `java_call_result` queries status. Verified on device with `Thread.sleep(15000)`: startup returned in 87 ms, during sleep `agent_ping` 3.17 ms, finally `done elapsedMs=15007`. **This is the half that was stuck in round 2's "`entry` oracle"**—now a blocking method only occupies one thread, not the whole session; the remaining half is on the target side (`entry` needs the exact 7-element argument array), which is target work, not a tool gap.
- **JDGuard state is "per-process"**: `Bridge.getAppKey()` returns the 36-char appKey in the main process (matches jdgs `b1`), but in the `:jdpush` process **returns null** (`getJDGVN()` normal on both). So "which process to inject into" directly changes oracle answers—for multi-process targets (JD, WeChat), first `process_list` to pick the main process, don't use `capabilities`' default choice.

Also: `docs/mcp-tools.md` was always generated from `/api/mcp/doc`, but the header said 65 tools while actually it was already 77—documentation drifted by an order of magnitude without anyone noticing. Regenerated (78 tools); `adhd-data/regen-mcp-doc.mjs` is the generator.

### Round 8: native entry, opcode dispatch, and "replayable signature"

**Static pin of entry** (`libjdg.so` 1,631,472 B, sha `47dac66f…`, pulled directly from the APK's `lib/arm64/`)
- `JNI_OnLoad`(0xa1770) first assembles `com/jd/security/jdguard/core/Bridge` (32-byte constant + append `idge` on stack), then `ldr x8,[x8,#0x6b8]` (JNIEnv idx 215 = RegisterNatives), `x2=0x159118`, `w3=1`: **registers only one native**.
- Table all zeros in the file, must read `.rela.dyn` addends: `name@0x5bda2="main"`, `sig@0x5bda7="(I[Ljava/lang/Object;)[Ljava/lang/Object;"`, **`fnPtr@0xa236c`**. This closes defect B for this kind of so—no hook, no need to race at load time.
- The same `JNI_OnLoad` also reads a **runtime-decrypted property name** (0x1593cc is ciphertext, decrypted via 0xa2044), `atoi >= 28` takes the API-28 branch. `strings` doesn't see it.

**`main` is the opcode dispatcher**: `sub w8,w8,#0x65; cmp w8,#8; ldrh w11,[0x63e48+w8*2]; br x10` (table base 0xa3858), **101..109** go here, `>998` goes to 0xb3580. `entry` is generic RPC: 101 sign / 102 env query / 104 / 106 digest (`(int,"<32hex>&<e5>",long)` → 32 hex).

**Full 101 vector** (previously only saw 524 chars, actually 3,318):

```
[ byte[1530] "POST /client.action <40hex>&…&eid=…&ep=<urlenc JSON>&ext=<urlenc JSON>&…",
  "-§§-§§-§§-§§-§§-§§-§§-", <eid>, "1.0", <e5>, <uuid>, null ]
```

Element 0 carries two URL-encoded JSONs (device fingerprint `ep`, extension `ext`), separate from jdguard's own `e2`; element 5 is **a uuid per call**.

**Oracle (key capability this round)**: replay this vector verbatim with `java_call {detach:true}`, get complete jdgs in **3 ms**. So signing goes from "wait for the target to send" to a repeatable experiment:
- Same input called 3 times consecutively: `b4` different each time, `b5` **same all three times**, `b6` changes each time.
- Change only element 5 (uuid): `b5` unchanged, `b4` changes and **length 408→396**—nonce went into the compressed plaintext, not just the keystream.
- `b5` ≠ `sha256(request bytes/request hex/40 hex digest/"/client.action")`; `b6` ≠ `sha256(base64decode(b4))`, ≠ `sha256(b4 ascii)`.

**Native chain** (backtrace at `compress` hit moment):
`main(0xa236c) → 0x97144 → 0x97828 → 0xf65f8 → 0x102108 → 0x102d40 → 0x103288(six-arg forwarding) → 0x104000(variadic thunk, blr x9) → zlib compress`, GOT hook hit once. Note the `0x9a240` group `deflateInit_/deflate/deflateEnd` is **not** on the 101 path (inline hook hit 0)—two compression code sets in the same so, don't mix them.

**Tool defects exposed and fixed this round** (each discovered only when the next step got stuck)
| Symptom | Root cause | Status |
|---|---|---|
| dispatcher args only show the first element (524 chars) | `bounded(Object[])` truncates the whole array by the **single-value** limit 512 | Fixed: arrays use `MAX_ARG_CHARS`, raised 1600 → 4608; `byte[]` hex no longer truncated at 512 |
| replay reports `unterminated JSON string` | agent `jargs[2048]` truncates 3 KB args | Fixed: 16 KiB |
| can't put `byte[]` in `Object[]` | JSON array has no types | Fixed: `{"$bytes":…}` / `{"$bytesHex":…}` |
| returns `[Ljava.lang.String;@ec1a0e7` | return value goes through `String.valueOf(Object)` | Fixed: render arrays element-by-element (max 64 slots) |
| hook hit (hits=1) but `native_backtrace` says no event | backtrace only checks the daemon capture store; the store needs `capture_start` drain to have data | Unfixed (should drain on-demand once when not found) |
| after restart, selecting session via `process_list` hits the just-died process | old session has a tens-of-seconds `online` window | Unfixed (scripts `agent_ping` before selecting; tool layer should guarantee itself) |
| `qbdi_trace` only works by exported symbol, can't reach `main` | command layer forces `symLib+symbol` (agent internally works by function pointer already) | Fixed: `addr` absolute-address entry, `trace_digest` supports in sync; on device pushed `libQBDI.so` into App private dir + `load_library`, then `qbdi_trace {addr: libjdg+0xf6430}` returned 3 instructions, `retval` correct |
| `memory_search` "hits" itself | decodes request pattern onto **its own command thread's stack**, then scans that stack | Fixed: scan skips current thread stack. Evidence: a random 16-byte pattern never sent also hit the same fixed address `74430168f0`; 0 hits after fix |
| no `hw_watch` (hardware write watchpoint) | couldn't answer "who wrote this buffer" (writer is an unexported VM handler; instruction-level trace drowns in flattened code) | Added: `perf_event_open(PERF_TYPE_BREAKPOINT)` + sampling ring, on hit reports `ip`+kernel call chain and auto-disarms. **Platform constraint**: under SELinux Enforcing the app domain gets `EACCES` (even with `perf_event_paranoid=-1`); can arm after `setenforce 0` |

### Round 9: b6 settled (`md5(plaintext JSON)`), and "tool can't read that buffer"

Round 8 tried `b5`/`b6` as SHA-256 across 24 body shapes, 19 input combos, HMAC/salt/fixed string all negative. This round changed approach: **don't guess input, hook the hash body directly**, and first remove the tool limit "can't see the full input".

**Fix tools first (prerequisite for a result)**

- `mem` limit was originally **192 B × 4 windows / total 512 B**, while this signing chain's preimage is **1530–1636 bytes**—i.e. "the only buffer worth looking at" was exactly what the tool couldn't read. Raised to **1024 × 4 / 4096**, `NATIVE_HOOK_MEM` record buffer derived from the limit, daemon constants and unit tests updated together (unit tests had 192/512 hardcoded).
- Event `fp` (8 vector registers) ~600 B/record, 128 records = 75 KB noise, filling one capture; changed to **not emit when q0–q7 are all zero**.

**Locating**: constant scan confirmed the package has the SHA-256 IV/K table (`+0x156284` / `+0x1562a4`), the only reference to the K table is function `+0x8c1f8`; it has one caller `+0x98998`, and `+0x98998` only allocates **33 bytes** (32 hex + NUL)—so this chain is "hex of a 16-byte digest", not SHA-256.

**Measured**: inline hook at `+0x8c1f8`, `mem:"x0:1024,x0+1024:1024"` + `memAfter:"x2:32"`, got "input + target's own computed output" in one shot. **52/52 hits were all MD5**, byte-for-byte equal to the 16 bytes the target writes. Two calls per request:

| preimage | length | content |
|---|---|---|
| A | ~1530–1636 | `POST /client.action <query/body>` |
| B | ~564–568 | `{"b1":…,"b2":…,"b3":…,"b4":…,"b5":"<64 hex>","b7":…}` (**no b6**) |

Thus `b6 = md5_hex(B after A)`, while `b5` is **already filled** in B, length 64 hex = 32 bytes. B's key order fixed `b1,b2,b3,b4,b5,b7`.

**`b5` still unsettled**, but exclusions already broad: the module has **only one hex formatter** (33-byte allocation), **no 65-byte allocation**—libjdg internally has no "hex 32 bytes into 64 chars" code, so b5 is either two 32-hex strings concatenated, or produced by another module/Java layer. Already excluded: `sha256(entire args)`, `sha256(args minus method and path)`, `sha256(path+args)`, 9 `md5(a)‖md5(b)` combos, `sha256/md5(b4)`, `sha256(b4+b7)`, `sha256/md5(JSON without b5)` (two-level signature hypothesis); any ≥8-char substring of b5 does **not appear** in the args string. Next step points to **HMAC-SHA256** (the module does carry SHA-256 tables, just not on this chain; and b5 is exactly 32 bytes)—need to restart App first to capture that 20-byte KSA key.

**Most important lesson this round: analysis scripts can "silently lie" too.**

| Symptom | Root cause |
|---|---|
| ADRP scan reported "0 references", almost wrote "these constant tables have no code reference" | In JS `w & 0x9f000000` is a **signed** negative, never equals `0x90000000`. After the fix the same file immediately has **12342** ADRPs |
| "find 65-byte allocation → 0 places" | `Number.parseInt('0x41', 16)` is counterintuitive, actually searching for 101. After changing to `Number()` immediately hit |

Conclusion written into `PROGRESS.md`: **whenever "0 hits", must also print "how many instructions/bytes were scanned"**, otherwise 0 is just a silent lie.

### Round 10: trace actually used for the first time—it killed the target, root cause was our own patch

Up to this round, `jdgs` analysis relied entirely on hooks + static ELF lookup; **`qbdi_trace` / `trace_digest` had never been used once**. When added:

| Call | Result |
|---|---|
| `trace_digest {symLib:"libc.so", symbol:"malloc"}` @ sandbox | ✅ 143 instructions, `retval` normal |
| `trace_digest {addr: libjdg+0x8c1f8}` @ JD | ❌ timeout → **SIGBUS (pc=0x2a, BUS_ADRALN)**, process killed (`tombstone_10`) |

First attribution was wrong ("QBDI's return model misled by the target's flattened control flow"). After fixing and re-testing found the truth: **the `native_hook` patch that had just been soft-unhooked at that address was still there**. Soft unhook semantics is "leave the patch in place, just turn off the switch" (to avoid Dobby re-activation), so function entry is still `b <trampoline>`; QBDI faithfully followed that jump into the trampoline, **never returned to the emulator**, finally landing at `pc=lr=0x2a`. In the controlled experiment **at the same address, no hook**: 1327 instructions, 1.2 s, `completed`—libjdg trace itself is fine.

Two fixes (both accepted on device, `tools/verify_v110_trace_guard.sh`):

1. **Refuse** addresses with our own patch, error names hook id and state (`active` / `soft-unhooked`). Judgment uses `used && patched && target`, **must not use `active`**—what needs catching is exactly the `active==0` soft state.
2. **Defense in depth**: every instrumented instruction address must fall in the "executable mapping snapshot" (otherwise `QBDI_STOP` + `stopReason:"ran-away"` + `stopPc`), plus a 200k instruction execution budget (previously only capture limit, no execution limit, could run to host timeout). Host surfaces `stopReason` / `stopPc` / `retvalValid` at top level of result; stopped runs **no longer pass off x0 as return value**.

**Most important this round**: crash attribution must first do a **control group** (same address, no patch). Otherwise you write your own tool's leftover state as "target's feature", then design protection based on the wrong conclusion—the first version's plan ("reject this kind of hardened module") was wrong; the real rule is "**don't trace addresses you patched yourself**".

### Round 13: in-hook trace delivered, first time reading interpreter internals in a real target

After round 10, `trace` was still "start at function entry, execute afterward", while this target's key state is **request-scoped**: capture args first, trace afterward, and when trace actually runs that memory is already freed (hit repeatedly in rounds 4/5). So this round moved trace into the **hook callback**: `native_hook { traceInsns, traceFrom }`, runs N instructions in place at the hit point, summary written into the **same event record**'s `trace` sub-object (no separate record—the `memAfter` lesson is "one more record means one more mismatch mode").

Four implementation points (details in `PROGRESS.md` round 47): per-thread VM (`pthread_getspecific`, **no global lock**); three guards (instruction budget / 300 ms wall clock / exec-range); **inline hooks must start from Dobby trampoline** (the entry is our own branch; round 10 died this way), and add the function's module to the instrumentation range; `pc == lr` stops first in PREINST, don't expect QBDI to stop on its own (report `left-range` when none of these, don't claim `completed`).

**Acceptance** (`tools/verify_v117_inhook_trace.sh`, already in `verify_all.sh`): sites hook `traceInsns:32` → event has `seen=32`, `stopReason=instruction-budget`, `mnemonics=[ldr×11 add×8 str×6 cmp×3]`, `first[0]` address **== hooked entry**; inline hook same function → start is trampoline and can see `sub sp…` → `ldr x17,#8` → `br x17` jumping back to the function body; `traceInsns` absent → event has **no** `trace` key; `traceInsns + skipOriginal` rejected; two calls return the same value, target alive.

**What was read with it on JD** (`libjdg` unsymbolized, obfuscated):

- `0x101da0` (sub-interpreter called by 486 hex render instructions) entry 24 instructions: `mrs x22,TPIDR_EL0` gets the thread-private struct, **`mov x26, x6`** (bank base is the 7th arg), `mov x28,x3` (10-byte instruction record), `mov x19,x4` (dst), `mov x27,x2`/`mov x24,x1` (two slot pointers), then `ldrh/ldrsh` decodes the instruction record field by field, `cmp w23,w0` validates the count.
- `0x98c1c` (generic hex encoder) is a **pure function**: `bfi` computes `2n+1` → `bl` allocate → GOT stub jump; hooking it is safe.
- **Per signing the encoder is called twice, src is the same arena slot**: once 32 bytes = `b5`'s X, once 32 bytes = `b6`. `b6` is also 64 hex / 32 bytes, and the on-site computed `md5(signature JSON)` **is not** it—round 9's "b6 = md5(JSON)" conclusion needs rechecking on this path.
- X (the 32 bytes of b5) **is not** any whole or half of the "visible material" through md5/sha1/sha256/sha512/sha3-256/ripemd160 (request line, signature JSON, b4, b1..b7, eid, uuid, including pairwise concatenation and H(H(m)), 1360 groups total). Origin still undetermined, so **the b5 reproducer was not delivered this round**.

**Tool facts exposed by this case** (all written into the handover doc): ① real device targets by default **don't have** `libQBDI.so`; must first push to the App private dir (chown/chcon) + `load_library`, otherwise trace in hook only returns `did-not-run: libQBDI.so not available (dlopen)`; ② after inline-patching libjdg's **own function** and signing, the process SIGSEGVs at `libjdg+0x10404c` (inside the variadic trampoline), while with only sites hooks the same operation survives—suspected its own integrity check, **for this target always use `mode:sites`**; ③ what `live_captures` can see depends on whether the daemon's drain loop is already armed (async arm after hello); reading at the startup moment sees an empty store, don't read that as "feature broken".






