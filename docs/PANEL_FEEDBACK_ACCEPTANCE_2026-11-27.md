# ADH 1.1.0 Panel Feedback and Two-Device Full Verification

## Implemented
- The device window is centered with a 680px max width, constrained by the viewport on narrow screens; device selection uses native buttons showing serial and selected state.
- App selection keeps only personal apps / system apps, search, and an injection pill on the right side of the card. Permission only affects the next cold start and does not pretend to be current capture state; when scope reading fails, the toggles are disabled and re-read is allowed.
- Crypto, system, and network navigation shows the retained event count for the current device + app. Switching identity resets it; other-device / duplicate events are not mixed in.
- Settings changed to a modal dialog, with top-level crypto / system / network and feature master switches and method selection inside. Turning the master switch off preserves sub-items; draft, save-only, and actual apply remain distinct. Other preferences are tucked into a secondary entry.
- Keep the official website's color palette, font, and interactions; the official website was not modified and the Logo was not swapped arbitrarily. High-frequency events are batched; while the modal is open, background record rendering is frozen and catches up with new records after it closes.

## Original Fault and Fix
The old 8088 process still loaded the old backend while the page came from the new build. The old interface had no new protocol flag, device ownership, or method control interface. Ownership filtering was not loosened, nor were old source-less records assigned to the current device. After keeping the stopped original data and a per-file hash backup, it was restarted as the current Host; when the new health protocol does not match, an explicit error is shown.

## Verification Performed
| Area | Input/action | Observation |
|---|---|---|
| Panel regression | All panel tests, types, build | 140/140; type check and Vite exit 0 |
| Host regression | All test/*.test.ts with isolated data root | 880/880, 0 failures, 0 skipped |
| Device unit tests | core debug/release, daemon, manager | 107 items, 0 failures |
| Two-device update | Same bundle, install and restart per device preserving data | Two new boot_ids; formal module, DeviceDaemon, Manager, Sandbox all 1.1.0 |
| Real injection | Temporarily add scope only for own Sandbox and cold-start | Both devices HELLO entry=start, memfd Agent 1.1.0; scope restored to original values |
| Method control | 31 Native + 31 Java catalog | On each device all 62 items read back consistently; 30 Native/31 Java selected take effect; unselected openat also confirmed not enabled |
| UI write-back | Summary method on/off/restore, master switch off/restore | applied each time; sub-items preserved when parent is off, runtime is indeed disabled |
| Pill | Real browser toggles Sandbox injection permission and restores | Only the selected device changes; both devices' scopes read back as restored |
| Ownership isolation | Query records separately on both devices, plus cross-device record details and sessions | Each device has crypto/system file/network records; other-device details 404, other-device session 400 |
| Manager | Actually open and read the UI on both devices | ADH running, module/app 1.1.0, Web UI online |
| Independent experience | SubAgent with no historical context operates hands-on | Independent retest passed after fixing the original 3 defects; original feedback and screenshots kept |

The first device's existing API/File Demo variant was also updated to 1.1.0 preserving data; the second device's original P5 isolation fixture is not a formal component and was not uninstalled or modified without authorization. Existing Host data, injection scope, endpoint, and installation identity were all preserved; sensitive backups are only in an external private verification directory and are not committed to Git. Existing non-ADH reverse mappings were left untouched.

## Corrections from the Independent Experience
1. The system list showed faccessat while the detail showed access with a missing path: detail and list now uniformly use the recorded real method, and the path is decoded from explicit raw fields; unknown paths are not guessed.
2. Device rows were selectable only with the mouse: changed to native buttons; Tab/Enter switching devices was tested.
3. At 390px the Hex byte/ASCII columns were broken: single-width byte blocks keep preformatting and can actually scroll horizontally, and the page does not overflow horizontally.
Later also fixed: the title occupies its own row on narrow screens, source actions yield space, and the directory denominator is explicitly "loaded". These two items were additionally verified by the main Agent and are not claimed to have been re-verified by the independent Agent.

## Boundaries and Rollback
- openat has no corresponding import in the current test module; "the directory exists" was not treated as "already installed". Startup burst records overflowed at one point, so it cannot be claimed that no data was lost.
- Results are limited to these two Android 15/root devices and the own Demo; they do not mean all MCP tools, arbitrary third-party Apps, other ROMs, or LAN deployment passed.
- Configuration is save-only and not auto-applied; after a process restart the current process must be confirmed again. The listening scope was not expanded; the Host remains loopback, and the two devices' USB use different Agent listening routes.
- The cumulative source change package, binary patches, verification run log, and executable rollback scripts use the same four-role set; rollback is executed only on an independent verification copy with hash checks, then the change package is rebuilt.
- The phone's original APK/module/configuration/app data were backed up; no whole-device downgrade recovery was done for testing, and the source rollback test is not called a verified phone rollback.

Raw commands, stdout/stderr/exit codes, hashes, screenshots, and the cold experience report are in a verification directory outside the workspace, to avoid committing capture content, credentials, or APK/SO/ZIP build outputs into the source.
