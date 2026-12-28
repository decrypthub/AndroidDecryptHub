# ADH Engineering Convergence This Round — 2026-11-29

## Completed convergence

- Both the main repo and adh-cli retain only main; the main repo's 14 non-main local branches and 14 old backup refs have been handled item by item. No extra registered worktrees, no stash, no open PRs. This is not skipping branches and runtime directories just because the main directory looks clean.
- 5 branches confirmed by ancestry or patch-id; the other 9 checked against production patches, current entry points, and negative controls, without merging M2 prototypes wholesale. Host/Runtime closeout patches are on mainline; M2's controller.c/runtime_host/old socket migration is replaced by the current runtime_control/runtime_gateway, no compatible implementation restored.
- Reconciliation found that the Unicode rejection in a858d36 had indeed leaked into the current Device entry point. Now AgentRequests.validateUnicode first validates all keys, nested values, and bounded depth before entering control/write validation. Paired surrogate chars are retained; lone surrogates and overly deep JSON are rejected before reservation/dispatch; this is not just a copy change.
- Normal Host startup is unified to the main repo daemon's npm start; private .env.local retains the original data root and external capture directory. Host watch shares the data selection; npm start/npm test first build the in-repo panel. daemon/public no longer tracks old generated HTML.
- panel/build.mjs uses and cleans an independent in-project TEMP for each build; Vite only atomically publishes a complete panel, failure does not truncate existing output. Fixed the real Windows shared-TEMP/esbuild access-denied exposed during controlled switching, not merely a temporary workaround in the acceptance command. CI has added panel dependencies and the panel gate.
- The operability gate previously treated the authorization classifier as a dispatcher, only recognized single-quoted imports, and exempted the deleted capture_drain. It now extracts by real dispatch and preprocesses imports with TypeScript, retaining negative controls for duplicate branches/missing dispatcher/manifest drift; all 42 real raw operations are reachable, 0 exemptions. Original probe/fs/flow, callback closure, and target-agnostic red lines still execute. MCP copy no longer promises deleted TCP/POP compatibility branches.
- 65 retired source copies have been merged into one external archive, 60332 retained files reopened and SHA-verified item by item. Source copies, rebuildable caches, and expired installer packages totaling 83 directories and 72867 regular files were cleaned (logical 1856570943 bytes); did not follow dependency junctions to delete the main repo node_modules. Necessary evidence, original databases, and the four-role rollback baseline are retained; data is not lumped together as garbage.

## Verification and actual runtime

- Host full 983 pass / 0 fail / 0 skip, typecheck passed; panel 292 pass / 0 fail / 0 skip; CLI source 16 items passed. core/daemon/manager total 153 items, 152 executed passed, 1 existing RootWatch scratch skipped, not passed off as fully executed.
- Same Unicode cases: original 1 pass/2 fail, modified 3 pass, independent copy after running original ROLLBACK.sh --convergence 1 pass/2 fail, re-apply 3 pass. All 1001 original source SHAs restored, original Device APK restore hash matches; the original 29 Git refs were also exactly restored in an independent bare copy through the same rollback entry.
- Normal startup contract with same input: original exit1, new exit0, rollback exit1, re-apply exit0. Existing virtualWindow regression keeps original/rollback 0 lines, new 16 lines, assertions unchanged.
- Current 8088 is started from main repo source, HTTP panel SHA equals local current build. Device APK repinned with original Manager certificate and sampler SHA, module updated and only own idle Device service restarted. Real same sandbox, same target/malformed input changed from CONTROLLER_HANDLE_INVALID to INVALID_ARGUMENT; ordinary invalid handle still returns the original error, not all inputs rejected.
- Manager actually shows ADH running and Web UI online; actual browser crypto 549, system 800, network 1106 entries all have visible lists. Original key bytes such as phone boot, sandbox process, global Native payload, scope and device identity retained; did not restart phone/Zygote, did not start/stop other apps. Original unknown quarantine and manual pause not whitewashed, not auto-replayed.

## Branch destinations

| Old branch group | Current disposition |
|---|---|
| device-closeout | 7af23d1, 9839c8e, 5e6204e; follow-up sampling preservation fix already on mainline |
| final-host | 21aa084 corresponds to 0a466e8; 17f5c55 later fully removed old channel |
| final-runtime | 1c536cd corresponds to 8350548, includes current liveness spot-check interval fix |
| host-closeout | Production patch of the same name integrated; doc/parent-tree differences not restored as parallel implementation |
| platform-device-m2 | Current controller/bulk service replaces the prototype; the only missed Unicode mechanism has been added back per current entry |
| platform-host-m2 | runtime_gateway and authenticated Device replace runtime_host/socket rebinding, no old Observer bypass |
| platform-m234-coherent-candidate | Integration snapshot of the above M2 prototype, not another product line to release |
| platform-runtime-m2 | Replaced by c7ad610, b3e62f6, 71c28f1's current control/independent bulk/exact cleanup |
| runtime-closeout | c7ad610, b3e62f6, 71c28f1, 1c59502, 95bdf5a, edc7fee |

## Retained boundaries

This round's convergence does not equal releasing a new GitHub Release/PyPI version, nor full coverage of arbitrary ROM/target/custom Provider. Historical captures, databases, necessary rollback sources, and original unknown are retained data, not an executable old compatibility layer. Detailed per-command stdout/stderr, SHA, branch mapping, and archive index continue to be written to the local original four roles; target data or compiled APK/SO are not committed.
