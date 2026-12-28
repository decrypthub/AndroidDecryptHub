# All-Module Capture Scan Fix and Isolated Measurement (2026-11-17)

Follow-up resolved the all-module scan timeout in [Release Preparation Closeout](RELEASE_PREPARATION_CLOSEOUT_2026-11-17.md).
Still not a formal Release acceptance pass; default module not upgraded, new Agent has not rerun the 15 formal Zygisk items.

## Cause and changes

Before the fix, COMMAND_TIMEOUT occurred again on isolated Host 18088/18761 and sandbox process 14203.
The in-flight debuggerd snapshot's Agent Build ID is `c806ca95ae137244f3823d3fa734cd592f40005c`;
the command thread stack, symbolized with the companion debug artifacts, is `sscanf → module_base_of:170 → adh_got_replace:268
→ adh_cmd_capture_start:980 → command_loop:843`. Per-file mapping re-read the entire maps table, then repeated per symbol,
causing repeated scans under ART's many mappings. Increasing the command timeout was not used as the fix.

- Uses the linker identity of the current mapped address to obtain the image base, not repeatedly scanning maps by basename. Distinguishes different images in the same APK path by image base; non-linker mappings still rejected, does not restore arbitrary data scanning.
- RELRO mappings may start in a padding region before PT_LOAD; when `dladdr(start)` has no result, only reuse the already verified base of the same path;
  reads and writes remain limited to that image's real relocation slots and cannot be used to scan arbitrary data.
- Empty module name for replacement by name restores "all modules" semantics; strict `adh_got_unique_slot` still requires an explicit module and does not widen its match range.
- Value matching adds DT_ANDROID_RELA/APS2 GLOB_DAT/JUMP_SLOT slot enumeration; SLEB/group size/table truncation/capacity overflow
  rejected, no fallback to value collision. At most 262144 slots per image, packed iteration limit is 16 times that.
- v26 no longer depends on hello auto-arm, but explicitly issues capture_start. v20 explicitly names crypto and file call modules at the same time,
  retaining partial installation detail and real file read/write assertions.

## Measurement scope

Device is the authorized aa165071, PGP110/API35/arm64-v8a. Only updated the com.adh.sandbox test APK;
did not restart phone, did not start/stop Dewu, did not modify default module/Manager. Below is the sandbox JNI self-load path.

Agent Build ID: `f6e82e54a5067ac18adb4069fff0d2ae7f79ddde`.
SHA256: `5c1871a0d50a524d723ce0e578824291d9b9413d8f3171bb9fa35cff3c879a0b`.
Source files are frozen at the commit containing this report; before formal release the full bundle must still be rebuilt from that commit.

| Acceptance | Actual result |
| --- | --- |
| Native production GOT fixture | 11/11, own UUID execution directory cleanup passed; original eight ownership/RELRO items, non-ELF file tail page, all-module getpid install/call/value restore, actual APS2 GLOB_DAT value install/restore |
| v01 new Agent load | 40/40 maps samples match, process 19265 |
| v04 crypto all modules | 19/19, test plaintext hit; first fixed full script about 3127ms; this script accepts the Java report channel, cannot alone prove native EVP hit |
| v26 signature/AEAD | explicit libjavacrypto.so; evp=1, aead.seal=1; signature 2, AEAD 3, two expected markers hit; AEAD allows product Java deduplicated records, not extrapolated as independent hit per native algorithm |
| v07 TLS | 19/19; real SSL_write request marker and SSL_read response marker both hit |
| v20 file | 22/26, open/readChk/writeChk installed; actual file path, write and read-back markers all hit. openat/read/write/syscall not imported remain 0, partial, not changed to full installation |
| Host | 567/567, 0 skip, typecheck passed |
| Default environment protection | Six SHAs scope, endpoint, Agent, Zygisk, daemon.apk, module.prop still equal original baseline; only started own isolated Host/TLS processes |

Private evidence is in the aggregate workspace `.tmp/adh-capture-timeout-20261117-01/`: `capture-before.txt`,
`during-capture.txt`, `crypto-final.txt`, `native-crypto-final.txt`, `tls-final.txt`,
`file-explicit.txt`, `host-tests.txt`, and native fixture final reports `got-packed-01/report.json` and
`native-final-c676141076/report.json`, both 11/11, `cleanupVerified:true`.
Intermediate failure reports retained, not used as pass evidence.

The native fixture's first few failures exposed a RELRO omission respectively, or value restoration not yet complete when the APS2 gap was found.
Operations from the early capture timeout remain unknown, not auto-resolved or replayed. A combined command supplementing
several cold-start acceptances was rejected by automatic approval as `blocked by policy` and not executed; changed to executing
explicit capture intents item by item in the same confirmed-running test process. The real Zygisk path, other ROMs, and unload RPC after ownership loss remain unverified per the remaining list.
