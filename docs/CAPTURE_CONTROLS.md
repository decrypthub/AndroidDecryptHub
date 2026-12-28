# Two-Level Hook Management

Host, Web, and MCP share `capture_controls`. It is not record filtering, nor does it infer installation from hit counts.

## Operation semantics

- `get`: read-only config, actual Native / Java method catalog, process generation, and control version. When Java has not been discovered, the catalog is explicitly not ready.
- `discover`: explicitly requests Java catalog reload, does not enable observation; a target operation constrained by the version fence.
- `save`: saves a draft by `serial + package`, validating config version. Offline uses an explicitly marked historical catalog; does not store addresses or runtime handles, does not auto-reconnect the app.
- `apply`: names a verified online session, with config `expectedRevision`, freshly read `runtimeToken`, and Host `_operation` version. First drain, stop, set the exact selection and family policy, then start and read back item by item. Shared methods take the union of the sets selected by enabled features; required dependencies are marked separately. A session already held by a Hook plan refuses overwrite.

The parent is an independent master switch; closing it preserves child selections; reopening does not automatically select newly added methods. Java disable is a soft disable of observation, underlying LSPlant patches may remain; Native restores only GOT slots still owned by this capturer.

States distinguish saved-pending-apply, fully applied, partial failure, and unknown. Unknown writes are not replayed, not auto-rolled back; step-by-step receipts are retained and quarantined by the existing operation ledger. Timeout cannot be equated with failure: in this round a real device entered the system freezer, all threads' wchan was `do_freezer_trap`; the test switched to an owned foreground Host for verification, without modifying system freezer policy.

## Interface

HTTP: `GET/POST /api/capture/controls`; MCP: `capture_controls`. Parameters are `action, serial, package, session, expectedRevision, runtimeToken, config, confirmRisk`. Writes also require existing `_operation` metadata. `get` returns the target control snapshot and `saveControl` (Host config write snapshot); the version of one resource cannot substitute for the other.

`config.schemaVersion=1`; `features` contains digest, hmac, symmetric, asymmetric, tls, aead, system, file, each with independent `enabled` and a stable method ID array `methods`. `modules` specifies the Native module scope for crypto/file/system; crypto left empty means scan loaded modules; Native apply must explicitly confirm risk.

## This round's implementation and remaining gaps

Web settings converge to Hook Management / Display Filter / UI Preferences / Advanced. Hook Management uses a fixed catalog snapshot, feature/method two columns, process selection, combined apply, cross-target draft keep/discard, and explicit version adoption after read-only refresh. Display filter no longer shows record counts; the old "Hook state generated from hit records" entry has been removed; analysis scope remains under Advanced.

A real ART dual-reload test exposed that the old installer intercepted SIGSEGV and long-jumped across JNI; that mechanism has been removed. The ART Dobby adapter now uses a full absolute jump and serializes protection of Dobby's global near option; ordinary Native hooks keep the original preference. After the change, the same-Host self-load path on two authorized phones passed measurement of exact digest, device isolation, and shared HTTP version fence; phone A additionally passed Native access, parent disable with child retention, second reload install, and three start/stop rounds; phone B's original digest was retained at the same time. Actual Web also verified phone A's dual-reload independent start/stop, parent disable and recovery, cross-feature search, and mobile layout. This conclusion covers only executed paths, not a universal proof for all ROMs.

Manager's current device-domain user path, all algorithms/tools and real injection matrix, final context-free independent experience, old-logic closeout, and final delivery are not yet complete; this file must not substitute for final acceptance.

Preview recheck's 9 functional checks passed, but strict before/after site comparison failed: original `com.adh.sandbox` TCP session changed from s_2zgr to s_3lcx, PID 28885 / starttime 53704094 unchanged. Both phones' scope/endpoint/module hashes and original reverse are identical, own packages and uploads cleaned up. Report keeps FAIL; functional success is not passed off as the whole site check passing; the earlier browser-less corrected dual-phone 9/9 report passed strict site comparison.

## MessageDigest cumulative input evidence (earlier phase)

2026-11-28 The earlier digest-phase Hook observed `getInstance`, `update`, `reset`, `clone`, and all `digest` overloads at the same time; finalization records associate input by object identity and computation cycle, not guessed by tid/time proximity. `digest()` having no arguments this time does not mean the digest input is empty; the array in `digest(byte[] output,int offset,int length)` is output.

- `inputScope=digest-update-chain-before-call` / `java-rich/3`: cumulative observed input copied before the call; `cryptoObjectId`/`cryptoFlowId` distinguish object/cycle; `inputUpdateCount` records successful outer update count.
- `inputComplete` only indicates lifecycle coverage for the current cycle; `inputTruncated` and `inputGap` must also be checked together. Only up to a 1024B prefix is kept per object, cumulative total is a decimal string `inputTotalBytes`; the truncated prefix cannot be used to recompute a full digest.
- Enable/disable or coverage generation changes, updates before attachment, exceptions, object concurrency, state eviction, and custom public method overrides can all cause gaps. Gaps are not disguised as known empty input; calls that do not pass through the hooked methods remain a blind spot.
- `reset` / successful finalization starts a new cycle; nested overloads inside the same object are not double-counted. Copying ByteBuffer does not consume the original position; the original method executes only once, return value/exception are not replaced. Agent only collects; digest consistency verification is left to the Host.
- Historical `java-rich/2` retains the original "sample parameters after call returns" semantics and cannot recover bytes not collected at the time; this is historical data reading, not a fallback to the old execution protocol. Mac/Cipher segmented state is outside this MessageDigest fix.

## Current unified MessageDigest / Mac / Cipher lifecycle

The user approved raising the bounded Java catalog capacity from 40 to 64. Current API35 measured 54 items: MessageDigest 12, Mac 11, Cipher 23, Signature 8; catalog or selection exceeding capacity is explicitly rejected (CATALOG_CAPACITY_EXCEEDED / INVALID_SELECTION), without truncating the latter half and claiming full coverage. Finalization call dependencies include all lifecycle overloads of the same class; missing methods, coverage changes, or incomplete installation will not produce a complete marker. Signature uses the existing path; this round does not claim to fix its update input chain.

- The current three lifecycle records generate `java-rich/4` / `inputScope=jca-update-chain-before-call`. Shared `CryptoInputCapture` links by weak-reference object identity + cycle, not by thread or adjacent records. Old digest-only execution implementation and Native ABI have been deleted; rich/2, rich/3 read historical data only by original semantics.
- Successful `init` associates the current Key, actual IV, mode; `reset`, successful finalization, and re-initialization correctly switch cycles; Mac retains the initialized Key, re-initialization clears the old context. When the key is non-exportable, bytes are not fabricated. Attachment prefix, object concurrency/eviction, exceptions, and coverage changes are explicitly gaps.
- `Mac.doFinal(output,offset)`'s byte[] is output and the method returns void; Cipher's integer return value and array/direct ByteBuffer copy only the actually written region. Input is copied before the original call; streaming output merges update and doFinal; nested overloads are not double-counted. The original method still executes only once; original return value, exception, and buffer position are unchanged.
- GCM `updateAAD` is associated separately, not mixed into plaintext. `outputTotalBytes/outputComplete/outputTruncated/outputGap` and `aadTotalBytes/aadUpdateCount/aadComplete/aadTruncated/aadGap` describe the two streams respectively. `initializationObserved/keyBytesPresent/ivBytesPresent` distinguish initialization and byte visibility.
- State holds at most 128 objects (JVM actually pushed 141 objects, table still 128, retained array 395264B, less than 405504B budget, evicted prefix explicitly marked as gap); input/output/AAD each keep only a 1024B prefix, Key 64B, IV 32B, real cumulative length retained. Native rich-record compile gate does not exceed 4KiB; existing 128-slot unified journal does not exceed 5MiB (Native slot is the largest union member, not enlarged for added AAD). Do not read complete=true together with truncated=true as "full bytes retained".
- Host detail/persistence and explicit byte export retain AAD and verification; ordinary lists, historical lists, and live metadata all drop raw AAD bytes. Panel shows input object/cycle, update count, merged output, and independent AAD, with explicit hints for partial/truncated/unknown initialization. Missing historical input cannot be recovered.

This round's real injection acceptance used a same-signed own sandbox external APK with no Agent/no self-load, confirming the global module source by full-file SHA of the actual memfd backing ELF; 12 controlled cases were independently recomputed by the Host. Scope is the current dedicated API35 device and executed platform Provider, not a universal promise for all ROMs/custom Providers.
