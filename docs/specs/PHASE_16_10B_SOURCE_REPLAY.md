# PHASE 16.10B - Source replay and scoped reasoning integration

Date: 2026-12-10
Status: accepted bounded normalized-import replay. Semantic evidence
provenance and independent policy validation remain open.

## Public contracts

verify_import_replay(source: ImportResult, *, raw: bytes) -> SourceReplayReport

evaluate_replayed_scoped(source: ImportResult, *, raw: bytes, manifest,
acceptance, selection, context_bytes=None, accepted_context=None)
-> ReplayedScopedEvaluation

Original bytes must be supplied by the local caller. Reuse the same HAR,
not a new capture or another account. No filesystem or network I/O by the
new APIs. Verify exact SHA-256 and length against a single registered blob
and receipt. Reconstruct the recorded receipt and validate bounded import
limits. Reimport using the existing HAR 1.2 importer into a clean ResearchCase
with the same case, source and registration key. Only nonempty, complete
imports are eligible. Compare all modeled source graph, summary, diagnostics,
adapter/profile metadata, normalized exchanges and message fields against
the fresh result. Model types, field sets, tuples, order and scalar types
must agree. Compare floats using their hexadecimal representation. Only
ImportRun.timestamp is excluded; no historical time proof is inferred.
Comparison traverses the trusted replay tree, without dumping arbitrary
caller-supplied nested models. Cases already containing unrelated artifacts
or derived evidence/claims/findings cannot match the fresh import.

Limits: original raw bytes at most 32 MiB, supplied normalized exchanges
at most 2048, registration strings at most 8192 characters. Existing
importer resource/depth/time limits apply; replay additionally caps normalized
processing at 2048 entries. The importer may register discovered occurrences
up to its existing 100000-entry hard ceiling before normalization. The
original recorded options are retained for comparison after successful
complete replay. This checks reproducibility, not authenticated historical
execution of those exact limits. Replay failures return fixed diagnostics
(invalid_input, unsupported_import, incomplete_import, source_mismatch,
resource_limit, replay_incomplete, normalized_mismatch). No raw values in
the report. Success reports receipt/blob/case digests and exchange/message
counts. The report is local metadata, not a signed attestation.

The integrated reasoning API always performs a fresh replay itself, then
passes the freshly reconstructed ImportResult to evaluate_scoped. It never
accepts a caller-supplied replay report as authority. Retain the prior
complete/whole-observed-request scope gate and exact compiled rule
selection, existing independent-context checks and native result. Both
reports are bound to identical receipt, blob and case digests. The nested
ScopedEvaluation keeps its existing false source_bytes_verified flag
because that component does not itself verify bytes; the separate replay
report records byte integrity and normalization match. Native positive
results remain Potential Findings only. No automatic confirmation.

## Boundaries

Replay uses the same importer, not an independent parser or a lossless
wire capture. Unmodeled HAR fields are not compared as normalized data;
omitted bodies or exporter-normalized content remain subject to existing
coverage restrictions. Recorded timestamps do not prove chronology.
Matching raw bytes and current normalization do not establish original
network authenticity, ownership, authorization, policy validity, assertion
truth, or generic semantic replay of Evidence selectors and transformations.
Existing raw locator resolver remains existence-only. No new detection rule,
active request, GUI wiring or source isolation of the existing baseline.
No additional dependency. No real HAR or target traffic used in tests.

Next 16.10C: define the reasoning contract over source-replayed native
evidence, explicit policy premises, refutation and missing/contradictory
evidence. Separate mechanical reproduction from semantic support; never
promote arbitrary caller assertions or locator existence. Connect the
existing components rather than creating duplicate detectors. ChatGPT owns
auxiliary integration and tests; assess need for Codex only for complex
main reasoning logic.
