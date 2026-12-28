# Large Artifact Input and Persistent Result Acceptance (2026-11-17)

Fixed two defects from release preparation: the 9,604,000 B sandbox DEX rejected by the 8 MiB JSON limit, and stripped results omitted by the task layer then returned as complete results. Only used an independent worktree and own Host 18088/18761; did not upgrade the default module.

## Final behavior

- `http/request_body.ts` classifies by entry point uniformly: specified DEX/ELF analysis requests, corresponding MCP tools, operations
  snapshot/submit, and REST prepare/submit can accept up to 64 MiB JSON; including package-pinned MCP entry.
  Ordinary config/control requests still reject bodies over 8 MiB. MCP/operation envelopes must be read first to classify; temporary
  read limit is still 64 MiB, and over-limit control requests are not dispatched after classification. Does not depend on Content-Length; chunked is equally bounded.
- 413 is no longer caught by router/operations and changed to 403/409. Top-level error responses use production-shared
  `http/response_error.ts`: over-limit data is no longer retained, drain at most one second, then reply 413 and close.
  Tests prove unfinished uploads also do not hold the response indefinitely; old behavior of directly destroying the connection causing ECONNRESET is fixed.
- Persistent result file limit changed from 8 MiB to 64 MiB (including HTTP envelope), kept in the private results directory,
  not stuffed into the ledger. After process restart it can still be fully read via HTTP/MCP, not only temporarily kept in the original call stack.
- Results over the result limit, and historically omitted results, still retain omitted/bytes/sha256; the interface explicitly returns
  RESULT_OMITTED (HTTP422), not disguised as original tool success data. Original task execution state retained; unknown remains
  UNKNOWN_EXECUTION/504, not auto-confirmed, not auto-replayed. Lost old output cannot be recovered by this patch.
- Did not modify state version, permissions, idempotency, unknown-side-effect isolation rules, nor clear historical tasks or captures.

## Evidence

Host typecheck and full test suite 572/572, 0 skip; then extended large-envelope tests covering MCP/REST persistent submit,
with corresponding 5 targeted tests all passing. Tests use production router/error response, covering real JSON over 8 MiB,
ordinary/package-pinned MCP, REST, prepare/submit, config/control rejection, 64 MiB absolute limit, unfinished upload,
and content hash and old omitted state of a 9 MiB result after cross-Operations rebuild.

The 9,604,000 B DEX (pure test artifact) extracted from the local sandbox APK passed the following existing gates:

| Path | Actual result |
| --- | --- |
| v02 dexrepair | Repaired header/checksum/signature, storage and SHA download passed |
| v04 dexparse | Parse and crypto constant scan passed |
| v08 dexsearch | Class/method/string hits passed |
| v08 xref | Method call graph passed, 46954 method bodies, desyncRate=0 |
| v09 methodcode | Test method body recovery passed |
| v95 trycatch | Full 99 B code_item and tries byte-identical; truncated capture still 422 rejected |
| v96 map | map_list relocation/self-check/truncation and file_size negative case passed |
| v12 rebuild | Standard DEX rebuild and corresponding verification passed |
| v13 recover | After stripping one method, recovered from recovery image, original bytes identical |
| v29 dexindex | Persistent index, call relations, reflection, and MCP path passed |

After the input limit was fixed, first-round v95/v13 still failed, which localized the original task result 8 MiB omission; failure logs retained.
The 10 items above are targeted paths, not full release gate already passing, and do not prove inline input over 64 MiB is supported.
Did not repeat already successful real-device capture tests to prove the Host JSON change.

Private logs are in aggregate workspace `.tmp/adh-capture-timeout-20261117-01/`: `dexrepair-large.txt`,
each `verify_v*.large.txt`, v95/v13 `*.full-result.txt`, `result-host-tests.txt`,
`result-typecheck.txt`. DEX, captures, private operation results, or credentials were not committed to the repo.

Follow-up still requires full release gate, default upgrade/rollback, GOT ownership-loss unload RPC, overwriting writer, second real environment,
and Dewu dhw pure algorithm; this page cannot replace those acceptances.
