# GOT Unload Ownership Closeout (2026-11-17)

Follow-up RPC measurement: after `verify_v61_got_by_name.sh` completed install/hit in the dedicated sandbox real Agent,
used an independent memory_write intent to change the GOT slot to a synthetic foreign value (without calling that slot during the period),
state changed to ownership-lost, unload returned ownership lost / persistent operation failed, slot was still the foreign value, context still retained.
Then first read to confirm it was still its own synthetic value, then restored the original value, and unloaded with a new intent;
active Hooks 0, probe still returned 30 and no new Hook events were added.
This is simulated foreign writing, not localization of the actual overwriter of libandroid_runtime/getpid.
Log in aggregate workspace private `.tmp/adh-capture-timeout-20261117-01/got-ownership-rpc.txt`, underlying fixture latest 11/11 (including APS2), see [Capture Scan Acceptance](CAPTURE_SCAN_ACCEPTANCE_2026-11-17.md).
The unverified markers below remain as historical records at the early closeout point.

Follow-up: the Agent containing this patch has passed formal Zygisk extension 15/15, including current GOT slot ownership and first-call evidence.
See [P5_ZYGISK_EXTENDED_ACCEPTANCE.md](P5_ZYGISK_EXTENDED_ACCEPTANCE.md);
"not rerun" later on this page refers to the original closeout point; GOT unload conflict RPC still has not been triggered by the later full chain.

Closeout review found: native GOT Hook unload first checks whether it is original, otherwise directly writes back the old original.
If the slot has been rewritten by the runtime, a human, or another tool, this overwrites the other party's new value. What is fixed here is the unload
ownership check; it does **not localize** the specific cause of the earlier libandroid_runtime/getpid later being overwritten.

## Fixed behavior

- `got.c` provides production-shared atomic compare/exchange restore: writes back original only when the current value is this Hook's replacement;
  idempotent pass when already original; other values rejected without writing. Does not use "check first then unconditionally write".
- Retains original RELRO page permissions. Unreadable, unmapped, unaligned, or protection-operation failure returns unconfirmed and retains the stub.
- `native_hook` GOT unload conflict returns `not-unhooked: GOT ownership lost`, keeps failure state,
  does not auto-reinstall Hook, does not retry writing, does not promise unloaded or resources reclaimed.
- Active GOT state adds `slotOwned` (true/false/null); `verdict` is `ownership-lost` when the current slot is lost, `slot-unreadable` when unreadable.
  Historical hits retained, but fired is no longer output based on historical count alone.
  Fields describe a snapshot at read time, not a promise about subsequent writes by other threads.

## This round's measurement

In an independent, short-lived shell native process on aa165071 (PGP110 / API35 / arm64-v8a),
`agent/test/got_restore.c` **directly links this production got.c**, 8/8 passed:
writable-page own value restore, writable-page other's value unchanged, read-only page restore and permission restore, already-restored idempotence,
read-only page other's value and permission unchanged, null/unaligned address rejection, unreadable page rejection, unmapped address rejection.
The test program uses synthetic pointer data and never calls these pointers.

Raw output and reports are in aggregate workspace private directory `.tmp/adh-got-restore-20261117-01/`;
`cleanupVerified=true`, own UUID directory and files cleaned. Did not start/stop Host, modify reverse,
install test package or Zygisk module, restart phone, or start/stop real business Apps.
At closeout again compared the six files scope, host.endpoint, Agent, Zygisk, daemon.apk, module.prop;
SHA matches the earlier Zygisk run-05 original environment baseline; original 8088/8761 reverse retained, four Host/isolated ports not listening.

This time Agent default build and Host typecheck passed; Host 561/561, Android JVM 73/73, both 0 skip;
native Hook selection gate and 94-item MCP registry check passed. Host regression explicitly specified the companion adh-cli's src path,
the 1 item skipped due to missing path on the first two runs retained logs and was not treated as fully passing.
Earlier real Zygisk 6/6 and self-load 11/11 are historical measurements of the old commits/builds listed in their respective docs,
**the modified Agent was not used to rerun the full Zygisk, Hook hit, or unload RPC integration acceptance**.
This round's native fixture result does not replace these un-rerun items.

Reproduce: first `bash tools/build_got_restore_fixture.sh`, then explicitly run
`node tools/verify_got_restore.ts TEST_SERIAL agent/build/adh-got-restore NEW_PRIVATE_OUTPUT`.
Execute only on an authorized independent test device; when device/build conditions are missing, leave unverified and do not fall back to business targets.
