# Handover document — read this first as the Agent taking over ADH development

> Written for **the next Agent taking over this project**. You are most likely on **another machine**, and the user will give you **a phone that can flash modules and has root**.
> Cross-references (contents not repeated): spec `REQUIREMENTS.md` / roadmap `DEVELOPMENT_PLAN.md` / current progress `PROGRESS.md` /
> feature status `FEATURE_STATUS.md` / field notes `CASE_STUDIES.md` / hard rules `CLAUDE.md` (**auto-loaded; read it first**).
> This file contains only three things: **environment truth (by profile)**, **pitfalls not in other docs**, **what to do next**.
> Written 2026-09-29, based on HEAD `34f8ecc`.

---

## 0. Status in one sentence

`libadh_agent.so` + Host ADH Daemon + `adh` CLI are all implemented; for injection backends, **only Zygisk is the official path** (plus two experimental backends, Gadget/eCapture). **The gate has been run in full**:
On 2026-10-01 on the Linux takeover machine (device `aa165071`, agent replaced with the locally built `78d9d20f…`), see `FEATURE_STATUS §2.1`;
the round before last, 2026-09-29 (2), **103 PASS / 11 FAIL / 4 SKIP**
(host 36 = 29/5/2, device 82 = 74/6/2). **None of the 11 FAILs can be attributed to product code**: 7 are missing
Windows toolchains/dependencies on this machine, 2 are **assertion defects in the gate itself**, and 2 are known intermittent issues documented in the docs. **The device half is healthy**
(all 4 pre-predicted environment noises hit; no unexpected red). See `PROGRESS.md` 2026-09-29 (2) for details item by item.
For the capability map of the crypto/unpacking/capture lines, see §5 — **the most important next step is §5 first tier item 1b: fix those 9 environment items**,
otherwise the gate will keep carrying known noise on this machine.

---

## 1. Environment truth — **first confirm which group you are in; the two groups have opposite conclusions**

### 1.0 Run this first (30-second triage)

```bash
adb devices                                  # get the serial
adb -s <serial> shell 'id; which su'         # uid=0 / has su → you are group B
adb -s <serial> shell getprop ro.build.version.sdk   # record the API level (see §1.3; this determines what to do first)
```

**Group A (original Windows workstation + the user's daily phone)**: no root, **do not touch that phone**.
**Group B (the machine you take over + the flashable phone the user gives you)**: root and module flashing are all available; **follow the normal path**.

### 1.1 Group A: the original workstation (applies only when you are working on it)

`a22fecdd` / PGP110 / **Android 15 (SDK 35)** / arm64-v8a, measured (2026-09-29):

| Check | Command | Result |
|---|---|---|
| No root | `adb shell id` | `uid=2000(shell)`, non-root |
| No su | `adb shell which su` | none |
| No Magisk | `adb shell ls /data/adb` | `Permission denied` |
| Sandbox not installed | `adb shell pm list packages \| grep adh` | empty |

**This is the phone the user uses daily.** Therefore: ❌ do not flash (`tools/flash_device.sh`), ❌ do not install (`install_apk_root` uses
`su + pm install`, which must fail without su; switching to `adb install` also installs an app on the user's phone—do not do it), ❌ do not use
`am force-stop`/`am start` to start or stop the sandbox. ⚠️ `tools/dev_up.sh` runs `adb reverse` against **the currently connected device**
(creating two reverse tunnels on the user's phone)—for host-only work just `cd daemon && node src/index.ts`, do not run it.

**Result**: the 82 device scripts can neither start the sandbox nor connect to the agent, and will **fail or hang** (measured last round: hung for over an hour and
had to be killed manually). So **do not run the full `tools/verify_all.sh` in group A**; run only the host subset (§2.2).

### 1.2 Group B: the machine you take over (**the expected main scenario**)

The user will give you **a phone that can flash modules and has root**. Thus the normal path is fully available:

> ⚠️ **Read §1.5 first**: on 2026-10-09 SDK 36 and the Gradle 8.9 wrapper cache were added; the public snapshot's Agent, APK, and Zygisk bundle can all be built locally, but the new Release has not been flashed to the physical device. The wrapper in the private SMB working tree lacks the executable bit, so the build scripts use `bash ./gradlew`.

- `tools/fetch_qbdi.sh` / `fetch_dobby.sh` / `fetch_lsplant.sh` (one-time third-party fetch, into `agent/third_party/`)
- `tools/build_agent.sh` / `build_detect.sh` / `build_zygisk.sh` / `build_bundle.sh`
- `tools/flash_device.sh --reboot` (flashes the Zygisk module via KernelSU/Magisk; with multiple devices `export ANDROID_SERIAL=<serial>`)
- `install_apk_root` (`su` + `pm install`) installs the sandbox
- `tools/verify_all.sh` **full run** (**118 scripts = 36 host + 82 device**; since 2026-10-01 the eCapture entry is out of the gate)—this is the designed regular gate

**The first thing you must do: record the device facts in the table in §1.3 of this document** (model / API / ABI / root method / serial).
Everyone after you (including the next agent) relies on this table to judge ART resolver coverage and available backends.

### 1.3 Hard constraints on device selection (**read this before deciding where to start**)

- **The ART structure-level dex resolver has currently only been verified up to SDK 35 (primary) / 36 (secondary)**. It is implemented via per-API-level struct layouts
  (`agent/src/runtime/art.c`) + host-side DEX parsing.
  **If the phone you get is not SDK 35/36, your first task is to extend resolver coverage**; the symptom will be `art_dexfiles` failing or
  returning 0—**do not treat it as “the tool is broken”**; it is a coverage issue, and it is itself a valuable result.
- **The agent ABI delivers only `arm64-v8a`** (`ABI="${ABI:-arm64-v8a}"` in `tools/lib/env.sh`). The phone must be arm64.
  **This is a confirmed product boundary (2026-10-01 decision), not something temporarily undone**: neither armeabi-v7a nor x86_64 is done;
  the only condition for reconsidering is “a real 32-bit target that must be supported appears”.
- This project's reference device is the OnePlus PGP110, whose ColorOS ROM **`libart.so` is heavily stripped**—so the
  native inline hook backend uses the verified Dobby, and **hooking certain ART internal functions by symbol name may fail to find the symbol**
  (the gen-2 restore point hits this; see §5 B2).
- An emulator is not recommended as a substitute for a physical device: most things this project verifies (Zygisk injection, memfd loading, real hardened targets) are mostly
  invalid or untrustworthy on an emulator. **An emulator is only a last-resort substitute “when no physical device is at hand”**, and two blockers must be solved first: the image is x86_64
  vs the agent delivers only arm64-v8a (**this blocker is permanent**—multi-architecture was decided not to be done); the image is API 37 vs the resolver covers only 35/36.

#### 1.3.1 Recorded device facts

> Whenever you switch to a different machine/phone, **update this table before proceeding**.

| Machine profile | serial | Model / ROM | Android / SDK | ABI | root | Measurement date |
|---|---|---|---|---|---|---|
| **Group B · Linux takeover machine** (working tree is the SMB share `//Russell.lan/X`, see §1.5) | `aa165071` | OnePlus PGP110 (`OP5551L1`, `PGP110_15.0.0.1901(CN01)`) | 15 / **35** | arm64-v8a | **KernelSU** (`su` → `uid=0(root)`) | 2026-09-29 |
| Group A · original Windows workstation (daily phone, **do not touch**) | `a22fecdd` | OnePlus PGP110 | 15 / 35 | arm64-v8a | **none** | 2026-09-29 |

**2026-10-24 Windows workstation recheck**: this round connected to the dedicated root phone `aa165071`, SDK35 / arm64 / KernelSU,
SELinux Enforcing; only a newly created UUID-directory native self-loading test host was run against it; the daily phone was not touched.
Automatic approval rejected replacing the installed sandbox library and restarting the app, so v123/v125/v126 finally switched to the independent `com.adh.nativefixture`.
This host is not a product injection entry and contains no JavaVM; passing it cannot be equated with passing Android/ART integration.
It has a 300-second lifetime and cooperative stop/cleanup; the new tool services are separate 18088/18761, and the old 8088 was not restarted.
Later on the same day, round 54: the daily 8088/8761 services successfully switched to the new version (85 tools), and the root_watch prepare hardware self-check passed;
the earlier restriction that old services were not restarted has been lifted. The device App/module agent was not updated as a result; see PROGRESS round 54.
The Agent uses the WSL SDK `/home/r/Android/Sdk`'s NDK `29.0.13113456` and CMake `3.22.1`,
with a new cache at `agent/build/analysis-20261023`; the old `build-wsl` cache may lock an older compiler, so the actual version cannot be inferred from toolchain parameters alone.
Host acceptance uses Git Bash + Windows Node24; the system `bash.exe` points to WSL/Node16 and cannot be used for TS acceptance.

The serial `aa165071` **is the same machine as the 2026-09-23 full gate run with 113 PASS / 0 FAIL / 0 SKIP**—
so it is the “known all-green” reference device, not a new device.

> ⚠️ **2026-10-01 update**: the agent on the device has been switched from `82e0cfb5…` to **the locally built `78d9d20f…`** (the artifact after deleting the 9 sandbox-coupled commands).
> The three APKs (Manager / Device Daemon / Zygisk companion) are unchanged; **no need to re-flash the module**.

**Measured on takeover day: the packages flashed on the device are byte-for-byte identical to this repository's HEAD; no re-flash is needed.** (2026-09-29, HEAD `c273ef4`):

| File | Device path | sha256 (device == this repo's build artifact) |
|---|---|---|
| agent | `/data/adb/modules/adh/libadh_agent.so` | **`78d9d20f…`** (2026-10-01 update) == `agent/build/libadh_agent.so`; the same value is also written into the sandbox `…/lib/arm64/libadh_agent.so` |
| Manager | `/data/adb/modules/adh/manager.apk` | `e0b2a83d…` == `device/manager/build/…/manager-debug.apk` |
| Device Daemon | `/data/adb/modules/adh/daemon.apk` | `87c2df98…` == `device/daemon/build/…/daemon-debug.apk` |
| Sandbox | `com.adh.sandbox` (`lastUpdateTime` 2026-09-27 00:13:07) | same build as this repo's `sandbox-app/…/app-debug.apk` |

Therefore the statement in `FEATURE_STATUS.md` that “the current source requires rebuilding the release bundle before release/flashing” is an **outdated conclusion**, already corrected.

### 1.4 Reference repository (target source, machine-independent)

- `https://github.com/CYRUS-STUDIO/CyReverse` — **educational reverse-engineering example code** (not a packer sample set),
  companion source for 104 articles: packing/unpacking/anti-debugging/capture/modified algorithms are all covered.
- This repository has already built `fixtures/crypto-variants/` based on it (clean-room code + identical constant values).
- Useful originals (if you need to re-pull: `git clone --depth 1` outside the repo):
  - Mutation algorithms: `app/src/main/cpp/{md5_change_constant,sha1_change_constant,custom_base64_alphabet,dynamic_base64_alphabet,custom_crc32_table}.cpp`
  - Extraction shell: `app/src/main/java/com/cyrus/example/shell/DexExtract.kt` + `hook/CyrusStudioHook.kt`
    + `app/src/main/cpp/cyrus_studio_hook.cpp`; assets `app/src/main/assets/classes3{,_extracted}.dex`
- ⚠️ **There is no LICENSE at the top level** (= all rights reserved). **Do not copy its source into this repository**. You may “write your own based on the principles + use it as an
  external target (build it yourself outside the repo)”.

### 1.5 Toolchain truth on the takeover machine (**added 2026-09-29; corrected 2026-10-01 — read this first**)

> **2026-10-09 latest addendum**: Android SDK `/home/r/Android/Sdk` has platform 36 installed; NDK `/home/r/tools/android-ndk-r29`, the Gradle 8.9 wrapper cache, and CMake/Ninja/Java 21 are available. From the public snapshot `/home/r/AndroidDecryptHub-public`, `ANDROID_SDK_ROOT=/home/r/Android/Sdk ANDROID_NDK_HOME=/home/r/tools/android-ndk-r29 bash tools/build_agent.sh` and `bash tools/build_bundle.sh` were both measured successful, and `device :core:test :daemon:assembleDebug :manager:assembleDebug` succeeded. **The paragraphs below marked “missing gradle / cannot build APK” are historical facts from 2026-10-01 and are no longer current limitations.** The private SMB tree's Gradle wrapper is 664; use `bash ./gradlew`; do not mistake the public snapshot build passing for an independent build passing on the private tree. The new ZIP has not yet been flashed to the device.

§1.2 assumes “the normal path is fully available on a group B machine”. Measured: **the takeover machine is Linux, not Windows**; `su`/flashing/installing APKs all work.
**On 2026-10-09, the agent `.so`, APK, and Zygisk bundle were successfully built locally from the public snapshot.**

- ✅ **Can run**: Host ADH Daemon, `adh` CLI, and all `tools/verify_*:host` host scripts (node runs `.ts` directly).
- ✅ **The agent `.so` can be rebuilt locally**: this machine has CMake/Ninja and NDK `/home/r/tools/android-ndk-r29`.
  `tools/build_agent.sh` already has a Linux fallback and avoids CMake caches generated on Windows; measured successful on the public snapshot on local disk. Command:
  `ANDROID_SDK_ROOT=/home/r/Android/Sdk ANDROID_NDK_HOME=/home/r/tools/android-ndk-r29 bash tools/build_agent.sh`.
- ✅ **APK / Zygisk bundle can be built locally**: `/home/r/Android/Sdk` has platform 36, and the Gradle 8.9 wrapper is cached;
  the public snapshot's `device :core:test :daemon:assembleDebug :manager:assembleDebug` and `bash tools/build_bundle.sh` succeeded.
  The private SMB working tree has not yet independently rerun the build, and the wrapper file has no executable bit; use `bash ./gradlew` when invoking the wrapper.
- **You can deploy a new agent to the device without rebuilding the APK (measured 2026-10-01)**: the sandbox's native library is installed **extracted**,
  so `adb push` the new `.so` → `su -c 'cp … /data/app/*/com.adh.sandbox*/lib/arm64/libadh_agent.so'`
  + `chcon u:object_r:apk_data_file:s0` → `am force-stop` / `am start` is enough (the Zygisk path also replaces
  `/data/adb/modules/adh/libadh_agent.so`). **If you change agent source you must take this step**, otherwise the device still runs the old `.so`
  while the gate lies green (§3.1). The prerequisite is that **not a single line of the sandbox fixture changes**—that requires rebuilding the APK.
- The private tree's `agent/build/` and `device/*/build/` are **old artifacts on the shared tree**, and some caches still contain Windows paths.
  The agent script detects Windows caches and opens a separate Linux build directory; SMB I/O is slow, so release rebuilds prefer the public snapshot on local disk.
- Other measured deviations:
  - `node` is **v22.23.2** (this document/`CLAUDE.md` says v24). Strip-only TS still runs (`adh --help` works normally),
    but do not rely on behavior unique to node 24.
  - The working tree is mounted over **SMB2** (`//Russell.lan/X`); I/O is the main cost on this machine: daemon **cold start ~33s**
    (re-hashing from disk to restore 290 artifacts / 1304 MiB), a single host acceptance script **40–80s**.
    A process stuck in `D` state (`folio_wait_bit_common`) is **normal, not a deadlock**; wait for it to finish reading.
  - Passwordless `sudo` is available. `/etc/udev/rules.d/51-android.rules` originally had **only one Google `18d1` entry**,
    so OPPO/OnePlus (`22d9`) reported `no permissions`—the `22d9` rule was added and
    `sudo udevadm control --reload-rules` + `udevadm trigger` were run (no need to replug).
  - ⚠️ **With multiple devices `dev_up.sh` picks the wrong device**: it uses `adb devices | awk 'NR==2{print $1}'` to take the first one,
    and on the takeover machine `NR==2` is that **unauthorized** Google phone (`1A281FDEE003ZV unauthorized`),
    so `adb reverse` silently lands on the wrong device, the OPPO has no tunnel, and device scripts cannot connect to the agent.
    **Before running `dev_up.sh` (as well as `flash_device.sh`, `verify_all.sh`), always first `export ANDROID_SERIAL=aa165071`.**
    Note that `am force-stop`/`am start` inside `verify_all.sh` also **do not carry `-s`**, so they depend even more on this variable (adb itself honors it,
    one export covers all).
  - ⚠️ **`tools/frida/node_modules/` is a cross-OS pitfall**: the copy in the shared tree was **installed on Windows**
    and carries `@esbuild/win32-x64`, so `verify_v30_fridagadget.sh` gets `bundle failed` on Linux (`loader rc=1`).
    Conversely, `npm install` on Linux may overwrite the Windows copy. **Such dependencies should not travel with the SMB tree.**
  - ⚠️ **`adhd-data/` should not be on a network drive—on this machine it has already caused damage and must be changed (measured 2026-09-30)**:
    `dex-index.sqlite` was **written by two machines at the same time** (the same SMB shared tree) and the database was directly corrupted—the daemon reported
    `SQLITE_CORRUPT` ("database disk image is malformed"), and **3 of 4 dexes failed classification**;
    even more absurdly, **on Linux it could not even be renamed** (`mv` → "device or resource busy" because **the other side still had it open**)—
    this is direct evidence of "two writers".
    **`export ADH_DATA_DIR=/home/r/adh-data` (local disk) before starting the daemon**; measured, the same index went from
    "3/4 failed" to **4/4 classified, completed in 1 second**, and `queryMs` in `verify_v29_dexindex` dropped from **466ms to 1.72ms**.
    ⚠️ **Note that `dev_up.sh` does not set this variable for you when it starts the daemon**—you must export it yourself
    (`verify_all.sh` calls `dev_up.sh`, so export it before running the gate too).
    `state.ts:123` reads `ADH_DATA_DIR` (the default is still the in-repo `adhd-data/`; single-machine use is unaffected).
    `dex_index.ts` has a separate `ADH_SQLITE_JOURNAL` escape valve (default is still `WAL`, **default not changed**—see the comment there:
    concurrent writers are the real measured cause, and changing the journal mode was not measured to prevent anything).
  - ⚠️ **The TLS test servers started by `v07` / `v07_flow` / `v34_ecapture` cannot be killed on Linux**:
    their cleanup uses `powershell.exe` + `taskkill`, which is a **no-op** on this machine, so
    `daemon/tls_test_server.mjs` lingers (one was measured alive for 23 hours). The side effect is not just dirt:
    **the next v07 run may pass by talking to this stale server**. After running the gate, remember to check for leftovers.
  - ⚠️ **No file on the shared tree can ever be executable** (measured 2026-09-30; wide impact):
    the CIFS mount options are `nounix,file_mode=0664,dir_mode=0775`—**the server does not store Unix permission bits**,
    and the client forces **all** files to `0664`. So `chmod +x` appears to succeed while `ls` still shows `-rw-rw-r--`.
    The symptom is "not found/permission error", e.g. esbuild installed by `npm install` reports
    `spawn …/@esbuild/linux-x64/bin/esbuild EACCES`.
    **Anything that needs to *execute* from this tree must first copy the executable to local disk**—
    `tools/compile_frida_script.sh` already does this (copies to `~/.cache/adh/` and sets `ESBUILD_BINARY_PATH`).
  - **There is already a usable Linux NDK on this machine**: `/home/r/tools/android-ndk-r29` (includes `clang` / `jni.h` / llvm tools).
    `tools/lib/env.sh` now automatically resolves `ADH_NDK_BIN`/`CLANG`/`JNI_H` (checks `ANDROID_NDK_HOME` first, then the configured `$NDK`,
    then scans `~/tools/android-ndk-*`, `~/Android/Sdk/ndk/*`, `/opt/android-ndk-*`).
    **`$NDK` itself is deliberately left untouched** (it drives the Windows build path), so on this machine `$NDK` still points to a Windows path
    while `$CLANG`/`$JNI_H` point to the local r29—this is intentional. `llvm-objdump`/`llvm-readelf` come from apt's `llvm` (21.x),
    with output format matching the NDK copy. **`verify_v01` still lacks the build chain (`cmake`/`ninja`/`gradle` + Android SDK);
    that is an environment decision of "whether to do a full build on this machine", not a path bug.**

---

## 2. How to work

### 2.1 Loop (consistent with `CLAUDE.md`)

**Explore → Plan → Implement → Verify → update `docs/PROGRESS.md` → commit**, one closed loop per slice.
**Without a pass/fail signal it is not done**—this is the hardest rule of this project; see §3.1.

### 2.2 Gate

- **Group B (flashable phone available)**: `bash tools/dev_up.sh` then the full `bash tools/verify_all.sh`. Device scripts start and stop
  the sandbox themselves; SKIP means "prerequisites missing", not pass (see §3.1).
  ⚠️ With multiple devices first `export ANDROID_SERIAL=<serial>`—`dev_up.sh` selects the device with `adb devices | awk 'NR==2{print $1}'`,
  which picks the first one (possibly the unauthorized one), and `adb reverse` silently lands on the wrong device (§1.5).
- **Group A (no root)**: run only the host subset. **The recipe below treats SKIP as PASS** (SKIP usually `exit 0`),
  so **you must recheck against the `RESULT:` sentinel**:

```bash
cd daemon && node src/index.ts &      # do not run dev_up.sh; it touches the user's phone
cd .. && for s in $(grep -oE '"verify_[^"]+\.sh:host"' tools/verify_all.sh | tr -d '"' | sed 's/:host//'); do
  bash "tools/$s" >/tmp/vr_$s.log 2>&1
  if   grep -q 'RESULT:SKIP' /tmp/vr_$s.log; then echo "SKIP $s"
  elif grep -q 'RESULT:FAIL' /tmp/vr_$s.log; then echo "FAIL $s"; tail -5 /tmp/vr_$s.log
  elif grep -q 'RESULT:PASS' /tmp/vr_$s.log; then echo "PASS $s"
  else echo "?    $s (no RESULT sentinel — check the ✅/❌ lines in the log)"; fi
done
```

**2026-09-29 (2) baseline on the Linux takeover machine: 29 PASS / 5 FAIL / 2 SKIP**, with per-item reasons in the same-day section of `PROGRESS.md`.
**Do not take these 5 FAILs as "the code is broken"**—3 are missing LLVM tools under Windows paths,
1 is an assertion defect in the gate itself, and 1 is a structural SQLite timeout on SMB.

### 2.3 New machine takeover order (follow `CLAUDE.md`'s reproduction order; filling in the easy-to-miss parts here)

1. Toolchain: **node 24** (the daemon runs `.ts` directly, no build step; node 22 was measured working too, but v101's reporter assertion will bite);
   Android SDK + **NDK `28.2.13676358`** + `cmake/3.22.1`; override `ANDROID_SDK_ROOT` / `ANDROID_NDK_HOME` as needed
   (`tools/lib/env.sh` reads them, but it **hardcodes** `windows-x86_64` and `.exe`, see §1.5).
   **If this machine does not build (only runs the gate), this step can be skipped**—as long as the artifacts in `agent/build/` and `device/*/build/`
   match HEAD (prove it with the sha256 comparison method in §1.3.1).
2. `bash tools/fetch_qbdi.sh` → `fetch_dobby.sh` → (optional) `fetch_lsplant.sh`
3. `bash tools/build_agent.sh` → `build_detect.sh`
4. **First run the host subset (§2.2)** and read the real numbers via the `RESULT:` sentinel (not just the exit code) → then `dev_up.sh` + install the sandbox + full gate.
   This separates "environment not set up" from "code broken".
5. Record the device facts in the **recorded device facts** table in §1.3.1 (model / API / ABI / root method / serial),
   and use the sha256 comparison to confirm "flashed on the device == built from this repo".
6. This project has **no CI**: the gate is the only signal; do not expect anything else to tell you whether something is broken.

### 2.4 Standard action for adding a capability (four-piece set, none may be missing)

1. Implementation (`.so` / daemon `.ts` / CLI subcommand)
2. **Acceptance script** `tools/verify_v1XX_*.sh` (follow the recipe in `tools/MAP.md`)
3. **Register in `SCRIPTS` in `tools/verify_all.sh`** (`:host` or `:device`)—not registered = never runs
4. Documentation sync: `tools/MAP.md` + the corresponding layer's `MAP.md` + `docs/PROGRESS.md` + (if adding MCP tools) `docs/mcp-tools.md`;
   changing `CLAUDE.md` must **sync `AGENTS.md`** (the two must match except for the title line)

### 2.5 Target resolution: use the `adh` CLI, do not hand-roll

```bash
SID="$(cd daemon && node src/cli.ts target --package com.adh.sandbox --quiet)"   # exit 3 = no agent
```

The snippet "find online agent → take the newest by `connectedAt` → get sessionId" was once copied into **76** verify scripts;
now there is only one implementation (`daemon/src/cli.ts`). Step 7 of "adding an acceptance script" in `tools/MAP.md` describes its use.
`adh doctor` directly tells you whether the **agent version flashed on the phone vs this repo's source version** match (if not, re-flash).

---

## 3. Pitfalls (not in other docs)

### 3.1 The gate can lie green—the most important lesson of this project

On-device unpacking on 2026-09-26 exposed this: **all 79 device scripts ran on the sandbox self-load path**, and that path **structurally cannot** produce
"a memfd-loaded agent" or "a target that denies `/proc/self/mem`". So `art_dexfiles`/Java hook/the entire memory-read chain
**died as a group on the physical device, while the gate stayed all green**. The fix was not to change features but to **assert capabilities on the injection path** (`verify_v98`) + add
forced direct reads to memory reading and cover **all** read commands (`verify_v97`).

**Your first discipline**: for any new acceptance check, ask "is the path it runs the same as the real path?"

> ⚠️ **A similar pitfall measured on 2026-10-01 (fixed)**: `verify_v02.sh` runs `install_apk_root` to reinstall the sandbox APK,
> and **the APK ships with its own copy of the agent**—reinstalling overwrites the hot-swapped new `.so` back to the old version, so **all subsequent device
> scripts verify the old agent** (measured three versions behind). Now `install_apk_root` calls `refresh_agent_so()` after installing to
> push `agent/build/libadh_agent.so` back into the sandbox and module directories and print the sha. **After changing agent source you must still close the loop:
> rebuild → deploy → confirm device hash == this repo's hash**.
**How to prove a test has teeth** (you are expected to do this): temporarily break the capability under test, and the assertion test **must** turn red.
That is how `verify_v98` was verified (change the JavaVM lookup to `return NULL` → must FAIL); `verify_v101` includes an assertion that
"the old scan returns the same set of algorithm names for both libraries", **using a measurement to prove the old layer cannot see it**.

### 3.2 The target must be **compiled**, not a buffer the test assembles itself

The first version of `verify_v101` had all 13 unit tests green, but **the compiled target falsified it on the spot**: MD5's 16-byte init is a
**prefix** of SHA1's 20-byte init, so any image that also contains SHA1 makes "is MD5 init present" answer yes → a mutated library is misclassified as standard MD5. Synthetic buffers never contain
both inits at once; **real .so files usually contain both**. See `fixtures/crypto-variants/` + `tools/build_crypto_variants.sh`.

### 3.3 TypeScript in this repository is **strip-only**, with no build step

node 24 runs `.ts` directly and **does not support TS parameter properties** (`constructor(readonly x: T)` is a syntax error).
Be equally cautious with other TS-only syntax.

### 3.4 "A flag accepted but ignored" is worse than not having the flag

Another project's CLI registered `--proxy` in the common arguments, but only one subcommand, `signcode`, consumed it, so `face --proxy …`
**silently ignored** it—while the very purpose of that command was "change the egress". ADH now has two guards: `daemon/test/cli_args.test.ts`
(if declared, someone must consume it) + `verify_v100` (every flag must have an **observable effect**). Do not break them when adding flags.

### 3.5 For timeout/exit and similar "looks right" spots, always measure

Both real bugs in the `adh` CLI were found by measuring: `fetch` + `AbortSignal` aborted at 2s but **the process stayed alive another 8.7s** (undici's pending
connect handle is not cancellable on Windows); after switching to `node:http`, `req.setTimeout` only constrains socket **idle**, not connect,
so the error for `--timeout 2` appeared at **5106ms** while the message said 2 seconds. Now it uses its own wall-clock timer (measured 2090ms),
**and `verify_v100` asserts this bound** to prevent regressing into a lie.

### 3.6 Windows / Git Bash-specific pitfalls (may not apply on Linux/macOS)

- `echo "$OUT" | grep -q` will falsely fail under `pipefail` due to **SIGPIPE** (guaranteed with >64KB payloads); use `verify_grep_q` or a here-string.
- Kill processes with **PowerShell `Stop-Process`**; `taskkill /F` gets swallowed under `MSYS_NO_PATHCONV` (silently ineffective → false green).
- `tools/lib/env.sh` uses `cygpath -m` to convert `ROOT` into Windows form for NDK tools; WSL uses `wsl_env.sh`.
- Windows python cannot read MSYS's `/tmp` (pass data via stdin or heredoc).

### 3.7 Other small but fatal issues

- **A single apostrophe** inside a single-quoted TS string can prevent the daemon from starting, and `node --check` cannot see it (which is exactly why `verify_v71` exists).
- This repository **forbids committing target data** (`captures/`, `dumps/`, `adhd-data/` are already in `.gitignore`); sanitize when writing docs.

---

## 4. Architecture red lines (do not cross)

`libadh_agent.so` (inside the target process; collect/execute only) → Host ADH Daemon (HTTP/MCP/analysis) → Device (scope/process control) → Web UI.
**Never** put HTTP/MCP/database/dex index/Capstone into the agent `.so` or the Device layer.
Module X (phone automation) is retired; **do not restore it** (`CLAUDE.md` has an explicit prohibition).

---

## 5. What to do next (ordered by "forensic value + verifiability"; each item has an acceptance signal)

### First tier (do immediately if you have a flashable phone; highest payoff)

| # | Item | Acceptance signal |
|---|---|---|
| **1** | ~~**First run the full gate** to measure the real state of the device side~~ ✅ **Run on 2026-09-29 (2)**: **103 PASS / 11 FAIL / 4 SKIP** (host 29/5/2, device 74/6/2). None of the 11 FAILs **is attributable to product code**: 7 environment items, 2 gate's own defects, 2 known intermittent issues documented in the docs. **The device half is healthy**—all 4 pre-predicted environment noises hit, no unexpected red. See item 7 of the same day in `PROGRESS.md`. | Done; the next step is to fix those 9 environment items (see below) |
| **1b** | **Fix the environment items that silence the gate** (the newly exposed ones with the most direct payoff): ~~② **Fix the `^ℹ fail 0$` assertions in `v99`/`v100`/`v101`/`v15_dumpall`**, and add the missing `exit 1` in `v99`/`v15_dumpall`~~ ✅ **Fixed on 2026-09-29 (2)**: consolidated into one implementation `verify_unit_pass` (`tools/lib/verify_common.sh`, parses both reporters + strips ANSI + requires `rc==0` + a **`min_pass` lower bound** to prevent silent empty runs), all four call sites updated, **and 5 teeth checks done per §3.1** (including "inserting a guaranteed-failing case must turn red" and "deleting all cases must turn red"). `v101` false red → honest SKIP; `v99` false green → real result; `v15_dumpall` device section all green; `v100` **22 checks/0 problems turned green**. See item 9 of the same day in `PROGRESS.md`.<br>**1 remaining item (partially resolved 2026-10-01)**: `verify_v01` still needs **gradle** (rebuild the sandbox APK)—
the agent `.so` can now be built locally (§1.5), and only gradle still blocks them;
that is an environment decision of "whether to do a full build on this machine", not a path bug. (①②③④ **were all completed this round**—
①④ see below; ②③ see the 2026-09-29 (2) and 2026-09-30 commits.) | After ① is done, `v02_so`/`v08_disasm`/`v08_analyze`/`v26_footprint`/`v30` all turn PASS,
`v90` goes from SKIP to a **real run** (228 indexes checked against jni.h one by one), `v101` goes from SKIP to a **real run** (clang-compiled target + 11 assertions)|
| **2** | ~~**End-to-end `adh target` / `adh unpack`**~~ ✅ **Verified on 2026-09-29 (2) together with `v100` turning green**: `v100` on device **22 checks / 0 problems**, including `target` reporting the unique agent + live facts, "`unpack` classifies every DexFile", "`--out` writes every real dex to disk with byte counts matching the report". The "on-device end-to-end not yet verified" in `FEATURE_STATUS` is obsolete. | Done ✅ |
| **3** | **Gen-2 extraction shell closed loop**: fixture (following the reference repo's shape: extraction = zeroing out the 6-byte method body `1A 00 87 00 11 00` of `PluginClass.getString()`) + **restore point** (hook `art::ClassLinker::LoadMethod` to capture the CodeItem at the moment the method body is decrypted; the reference repo's mangled name is in `cyrus_studio_hook.cpp`) + string "coverage → controlled trigger → restore → rebuild → measure coverage again" into a closed loop with an **assertable recovery rate** | The recovery rate is a **concrete number**; after rebuilding, extracted methods have the same sha as the original; methods that cannot be decoded are explicitly counted as `unresolvable` in the denominator. **Note**: this machine's ROM `libart.so` is stripped; first confirm whether the `LoadMethod` symbol exists—if not, change the hook site |
| **4** | **`mprotect` to read PROT_NONE**: many shells set the ELF header to `PROT_NONE`; the agent **has** `mprotect` internally (used in the hook mechanism) but **no external command**. Add a read-only page-change op. | Can read and reconstruct an ELF header set to `PROT_NONE` (the classic `so_unpack` scenario) |

### Second tier (capability completion)

| # | Item | Acceptance signal |
|---|---|---|
| **5** | **Second step of mutation identification**: runtime-generated code tables (`out[i ^ (len%64)] = std[i]`) and mutations that "swap anchors too" (custom S-box / self-made round function). The static constant method is **structurally blind** to these two classes, as `limits` in `crypto_variants.ts` honestly states. Hook point: **instruction structure** (`trace_digest`/QBDI digest is already raw material). | For a `dynamic_base64_alphabet` target and a self-made S-box target, given only disassembly/instruction stream, report "this is a base64/block-cipher structure", with no false positive on ordinary-code negative controls |
| **6** | **Two capture gaps**: **QUIC/HTTP3** (plaintext capture is built on the TLS/SSL library boundary + EVP boundary; QUIC does not go through `SSL_write/read`), **WebView JS bridge** (the reference repo has `webshell_bridge.cpp` + `bridge.js`) | Get request semantics for Cronet requests; JS bridge calls are enumerable |
| **7** | **Anti-detection range**: use the reference repo's set of Frida/debugging/anti-capture detections (`fridadetector/core/checks/*`, `anti_debug.c`, `SniffDetector.kt`) as **negative controls** to run `stealth` | These detections' verdicts flip before/after stealth (an enhanced version of the `verify_v69` idea) |

### Third tier (engineering hygiene, immediate visible payoff)

| # | Item | Acceptance signal |
|---|---|---|
| **8** | **`adh` CLI slice 2**: `adh watch` (event stream) + `adh hooks` (hook load/unload), and **migrate** several verify scripts to use the CLI for target resolution (migrate 3-5 first, run the gate for each batch) | Script line counts drop significantly after migration and all are green |
| **9** | **Agent-side `agent_inventory` + `unhook_all`**: currently there is only per-hook `unhook`, with no list of "what is currently loaded" and no "unload all" action (the cost was paid: a `strlen` hook that was not unloaded made subsequent assertions fail, and the only way out was restarting the process) | CLI `target` can print the resident hook list; after `unhook_all` the list is empty |
| **10** | **Mutation-testing the gate**: currently "break the capability → assertion test must turn red" is done manually. Make it a mechanism: each guard declares "removing which capability must make you fail", and the gate runs the negative control automatically. | The gate can automatically report "this guard has no teeth" |

### Needs user decision (**do not decide yourself**)

### Decided (2026-10-01; do not ask again)

- **Product positioning**: every scenario type has corresponding tools and workflows; **100% recovery for every shell is not guaranteed, and the recovery rate is reported honestly**
  (merged into `REQUIREMENTS.md §15.5`).
- **Release scope closure, 10 items**: all executed as recommended, merged into `DEVELOPMENT_PLAN.md §6.9.1/§6.9.2/§6.10` (§6.9.5 has been deleted; do not reference it again).
  Key points: arm64-only; QBDI/Frida Gadget/eCapture downgraded, only Zygisk remains the official path;
  full syscall interception is not done; cdex/041 is sample-driven and not scheduled; Web UI is frozen as a read-only viewer;
  **the 9 sandbox-coupled commands were actually deleted** (completed 2026-10-01; the capabilities are now provided by `capture_start/capture_stop` + `java_call` + `native_hook`).
- **The trust model of agent TCP 8761 without authentication**: **closed**—in the 2026-11-28 current-only refactor the TCP 8761 command port was deleted entirely; the command port exists only on the local abstract UDS, dialed in with authentication by the Device Daemon, see `REQUIREMENTS.md §20.1`.

---

## 6. What not to do (red line list)

1. **If you are on a group A machine** (original workstation + user's daily phone): do not flash, do not install, do not start/stop apps; `dev_up.sh` creates adb reverse,
   so do not run it for host-only work; do not run the full `verify_all.sh`.
2. **Do not copy code from the reference repository** (no LICENSE).
3. **Do not commit target data** (`captures/`, `dumps/`, `adhd-data/`).
4. **Do not restore Module X** (phone automation), and do not add analysis capabilities to the Device layer.
5. **Do not add HTTP/MCP/DB/heavy analysis to the agent `.so`.**
6. **Do not take "looks right" as passing**—a change without a pass/fail signal is not done; rather mark `SKIP` than falsely report PASS.

---

## 7. Takeover self-check (run once to confirm the environment matches this document)

```bash
git log --oneline -1                                   # expected starting point: after 34f8ecc
node --version                                         # expected: v24.x (v22.23.2 measured working too)
adb devices                                            # record serial and count (with multiple devices, export ANDROID_SERIAL first)
adb -s <serial> shell 'id; which su'                   # uid=0/has su → group B (flashable); otherwise see §1.1
adb -s <serial> shell getprop ro.build.version.sdk     # 35/36 → resolver usable directly; otherwise extend coverage first (§1.3)
adb -s <serial> shell getprop ro.product.cpu.abi       # must be arm64-v8a
cd daemon && node --test test/*.test.ts 2>&1 | tail -3 # expected: all pass
bash tools/verify_v101_crypto_variants.sh              # ⚠️ see note below; it is not "guaranteed PASS without a device"
cd .. && export ANDROID_SERIAL=<serial> && bash tools/dev_up.sh && bash tools/verify_all.sh
                                                       # group B: full; group A: use the host subset in §2.2 instead
```

> ⚠️ **`verify_v101` falsely turns red on node 22**: its step 1 `grep -qE '^ℹ fail 0$'` matches a marker from node's
> **spec reporter**, but the script captures output via command substitution = **pipe = non-TTY**, so node uses the **TAP reporter**
> and prints `# fail 0`—the assertion **is never true**. The unit tests themselves pass 13/13. The same pattern is in `verify_v99` /
> `verify_v15_dumpall` / `verify_v100`; **before changing them, know this is an assertion defect, not broken code under test**.

If any of these does not match this document (device changed / no root / API not 35-36 / sandbox not installed), **update the table in §1.3.1 before proceeding**—
this table is the basis for everyone who follows. **If the takeover machine itself changes, also update §1.5** (build chain / node version / I/O characteristics).
