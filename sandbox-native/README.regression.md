# Deterministic sandbox regressions

These are synthetic targets in **com.adh.sandbox**, not production-app probes.
Builds do not install anything. Android/ART checks are deferred until the coordinated
deployment; the host suite is not a claim of device acceptance.

## Build and host checks (repository root)

```powershell
& 'C:\Program Files\Git\bin\bash.exe' tools/build_agent.sh
& 'C:\Program Files\Git\bin\bash.exe' tools/build_zygisk.sh
& 'C:\Program Files\Git\bin\bash.exe' tools/build_detect.sh
cd sandbox-app; .\gradlew.bat :app:assembleDebug; cd ..
node sandbox-native/tests/test_agent_glue.mjs .
node sandbox-native/tests/test_host_regressions.mjs
node sandbox-native/tests/test_critical_balance.mjs
```

The second host test compiles the unchanged regression C/JNI targets and shipping
`AdhJavaHookBridge` / `CryptoInputCapture`, runs Java with `-Xcheck:jni`, and checks
real return preservation, Signature key clearing and 150-instance concurrent MAC
churn. It requires GCC and JAVA_HOME; Android Studio's header-less JBR uses the
pinned NDK's VM-neutral JNI header. Test artifacts/logs are local under `.wave4-glue/`.
It does **not** test ART patch installation, Android EFAULT, bulk transport, or the
cross-process DEX loader.

## Exported triggers (after coordinated deployment only)

Main action: `com.adh.sandbox.REGRESSION_PROBE`, component
`com.adh.sandbox/.RegressionProbeReceiver`.

Secondary-process action: `com.adh.sandbox.REGRESSION_PROBE_WORKER`, component
`com.adh.sandbox/.RegressionWorker2Receiver`, process `com.adh.sandbox:worker2`.

Both receivers accept identical extras:
- `--es mode MODE` (default `all`)
- `--es runId LABEL` (echoed, capped at 128 characters)
- optional `--el startAtElapsedMs TIME` (elapsed-realtime clock, at most 2 seconds ahead)

Every fixture emits a complete JSON record with `fixture`, `runId`, `pid`, `process`,
`elapsedMs`, `ok`, and fixture-specific evidence. Filter logcat tag `ADH_REPRO_RESULT`;
the message starts with the literal `ADH_REPRO_RESULT: `.

```sh
adb -s SERIAL shell am broadcast -a com.adh.sandbox.REGRESSION_PROBE -n com.adh.sandbox/.RegressionProbeReceiver --es mode all --es runId wave4
adb -s SERIAL logcat -d -s ADH_REPRO_RESULT:I
```

| mode | Exact JNI/Java target | Local oracle |
|---|---|---|
| `stack_args` | `Detection.stackArgsProbe`, `stackArgsVtableProbe`; `adh_stack_args_target(a0..a11)` | each return 7150, out=11758 |
| `jni_narrow_a` | `Detection.jniNarrowAFormProbe`; `RegressionTargets.narrowStatic` / `narrowInstance(boolean,byte,short,char)` | 9080, inputs false/-1/-2/0x1234; dirty jvalue padding |
| `jni_nested_critical` | `Detection.jniNestedCriticalProbe` | 0x11223344; arrays 11223344 and 55667788 |
| `efault_write` | `Detection.efaultWriteProbe`; `adh_efault_write_probe` | write/access=-1, errno=EFAULT (14), bits=3 |
| `all_ff_64k` | `Detection.allFfBufferAddr`, `allFfBufferChecksum`; `adh_all_ff_64k_addr` | retained 65536 bytes of FF, sum=16711680 |
| `double_return` | `Detection.noargDoubleReturn`; `adh_noarg_double_return()` | PI bits 400921fb54442d18 |
| `return_edges` | `RegressionTargets.returnThrowingCharSequence`, `returnSelfReferentialArray` | original object identity/self-cycle preserved |
| `signature_reinit` | `RegressionTargets.signatureReinitProbe` | one Signature, extractable key -> opaque key, both synthetic signatures correct |
| `crypto_eviction` | `RegressionTargets.cryptoEvictionProbe` | in-flight Mac.update + 150 other retained Macs; 384-byte known input, correct synthetic MAC |
| `reflection` | `RegressionTargets.invokeViaReflection(String)` | ADH_REFLECT:known |
| `prepare` / `bridge` | agent load + `RegressionTargets.bridgePing(int)` | bridgePing(23)=720; pid/process identify each VM |
| `all` | all modes except `prepare` | one result per fixture, continues after fixture failures |

Stack arguments a0..a10 are 11,22,...121; a11 points to a word initially 132.
The weighted sum is `sum((i+1)*a[i], i=0..10) + 12*(*a11)`, and the writeback
is sum+0x1200. `adh_stack_args_site_probe` retains a real ARM64 BL; the RELRO
`adh_stack_args_vtable` retains an indirect BLR. `stackArgsVtableAddr` exposes its
slot address, `stackArgsOutAddr` its retained output word, and `stackArgsOutValue`
the last writeback, for matching inline/site/vtable/memAfter runs.

The EFAULT write uses a valid pipe fd: `/dev/null` can succeed without reading the
bad buffer, so it is not a valid EFAULT oracle. The narrow JNI probe initializes
each jvalue with nonzero high bytes, including `.i=0x7f7f7f00` while `.z=0`.

Critical-array releases are legal for both copied and directly pinned storage.
Only a **copy** is committed and retained until release(0); a **non-copy** remains
pinned until its single release(0), with no extra acquisition. The deterministic
critical-depth adapter covers copied/direct storage, but does not prove hooked ART.
No unrelated
JNI call, allocation, I/O, or blocking occurs inside the critical regions.
The 65,536-byte FF fixture uses one anonymous Android `mmap`, not static ELF .bss;
the complete range is page-aligned in one mapping. Allocation failure returns address
and checksum zero. Host checks use a 64 KiB-aligned allocation and verify all bytes;
the single Android bulk response still requires live verification.

## Observation checks (not implied by local `ok`)

Arm the relevant observation in the sandbox's authenticated controller **before**
triggering a mode. `ok` checks app behavior; fields such as `observationCheck` and
`dexLoadCheck` explicitly mark checks requiring real Agent/Host events:

- JNI narrow events must decode z=false, b=-1, s=-2, c=4660, not polluted `.i` values.
- Critical-array hooks must not introduce unrelated JNI calls or CheckJNI aborts.
- With capture hooks armed, EFAULT must survive and retain both errno values.
- Read exactly 65536 bytes at the FF buffer address through Device/Host bulk;
  JSON-decode **before** base64-decoding. Expect 87384 base64 characters, all decoded
  bytes 255 and sum 16711680. AOSP JSON may encode `/` as `\/`.
- Use `native_call` on `adh_noarg_double_return` with **zero FP args** and check d0 bits.
- Hook both return-edge methods, then confirm caller behavior and events independently.
- Signature sign event after the second init must have no key, never the first 32 bytes.
- Match the MAC event by 384-byte input/output marker; reject COMPLETE=true with total=0.
- Attempt `java_hook` on `java.lang.reflect.Method.invoke` (params
  `java.lang.Object,java.lang.Object[]`); require a clean rejection, then run `reflection`.

## Two-process real DEX race

1. Trigger `prepare` on **both** explicit components above, concurrently, and retain
   their distinct pid/process JSON results. Both processes share the app files directory.
2. Through existing authenticated controllers, concurrently issue this operation
   to **each reported pid** (normal controller/ownership fields remain required):
   `{"op":"java_hook","action":"hook","className":"com.adh.sandbox.RegressionTargets","method":"bridgePing","params":"int"}`.
   This invokes the **production** adh_bridge.dex creation/loading path. The fixture
   intentionally does not duplicate or bypass that loader/controller.
3. Trigger `bridge` concurrently on both components (or give both the same future
   `startAtElapsedMs`); assert two successful bridgePing(23)=720 records and the real
   per-process JAVA_HOOK events. A successful agent load alone is not a DEX-race pass.

No MainActivity, existing target method, old broadcast action, or provider ordering
was changed. The fixture provider is explicitly passed to getInstance and is never
globally installed; its checksum algorithms are not cryptographic implementations.
