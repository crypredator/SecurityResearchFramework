# PHASE 13.1 — Source Coverage & Privacy Policy: Local Implementation

**Status:** Local technical review passed; release accepted for publication. No separate author-independent review.
**Baseline:** d50df833b71d8238a019ab4b0fee09b6aa6fee2a

## Recovery and implementation

Codex stopped after saving the synthetic baseline corpus, shared detector refactoring, public coverage API, tests and benchmark. Initial independent local execution failed during collection in four test modules because `srf.analyzers._coverage_sources` was missing. The reviewer completed that resolver, preserved the existing corpus and legacy analyzer semantics, and extended the implementation and tests. A test expecting legacy complete was corrected: a structured form without text is genuinely body_unavailable; the revised fixture uses an omitted request body.

- Public entry point: `inspect_source_coverage(import_result, requests, *, policy, limits)`, with immutable CoverageBatchV1, SourceCoverageV1, SourceLocator, SourceMapping, PrivacyPolicyV1, CoverageLimits and batch-local safe references.
- Shared PHASE 13 detector primitives, independent positive completion proof (CoverageProof records the completed name/value checks), three decisions allow/block/unknown, closed generated reason codes and bounded output.
- Receipt/occurrence/message/link binding, exact original source ordinal, full shared canonical payload consistency across all appearances in the import, fail-closed missing/conflicting data and budget exhaustion.
- Bounded JSON grammar preflight before parsing; whole-body duplicate-key and non-finite checks, strict media declarations, charset and Base64 representation consistency. Conservative denial for incomplete header/form collections and file-related form fields.
- Input models are revalidated at the public API boundary even after unchecked Pydantic copy/construct. CoverageContext owns its own inspection results; permits checks original ImportResult instance, exact validated policy/limits and request. Closing context releases its private bindings. It is not a transferable authorization mechanism or protection against arbitrary Python code inside the process.
- Explicit string, int64 and boolean inspection plans; sensitive names block even when null/empty. Benign null/empty, floats and unsupported numeric domains remain unknown. v1 supports quantity and sequence_number for nonnegative integers and signed_delta for signed state comparisons; clear numeric domains are conservatively restricted to absolute values <= 99,999,999. Positive applicable card checks still block. Large values with unresolved identifier-format applicability do not receive allow.
- Output suppression is accounted for independently of detector completion. Known isolated diagnostic loss does not invalidate already complete independent coverage, while unknown/global loss denies affected clearance.

## Verification

Python 3.12.6. Baseline 714 tests. Final full suite: **838 passed in 2.82 s**. New targeted coverage/inspection/resolver/parity suites: **124 passed in 0.58 s**. Full Ruff check PASS. Scoped Ruff format (9 modified/new Python paths), compileall, pip check and git diff --check passed on the preceding 833-test code state; the five later tests were formatted and the final full pytest/Ruff rerun passed. No dependencies added.

Independent parity: extracted src from the exact baseline Git commit into a temporary directory, confirmed imports use that tree, and executed all four preserved parity cases: **4 passed**. Current tree also passes the same four tests comparing both full model_dump(mode="json") and model_dump_json for PHASE 13, 14.1 and 14.2. The existing golden files were not regenerated or modified during recovery. This proves parity for the fixed corpus, not every possible input.

Synthetic regressions include type discrimination, sensitive names/values, malformed/duplicate JSON, MIME/charset and body representation conflicts, header/form ordinal gaps and duplicate names, cross-receipt/occurrence/context reuse, shared payload mismatch outside the requested position, exhausted comparison/detector budgets, suppressed evidence and diagnostics, no-network socket/DNS tests, and unchanged legacy null/empty behavior. The contract contains 56 numbered scenario specifications; the targeted test count is not a one-to-one traceability count.

## Synthetic benchmark

`scripts/benchmark_source_coverage.py`, wall time excludes import/fixture construction. Each traced run compared its complete result with an untraced run. The runner explicitly raises the detector invocation budget to 65,536 (shared workload also raises locators/message); limited workload sets detector invocations to 100. Python peak excludes the already materialized import.

| Scenario | Requests | Wall ms | Traced wall ms | Python peak bytes | Allow / block / unknown |
| --- | ---: | ---: | ---: | ---: | --- |
| individual | 100 | 36.89 | 144.28 | 644178 | 100 / 0 / 0 |
| individual | 500 | 182.32 | 740.65 | 2850365 | 500 / 0 / 0 |
| individual | 1000 | 427.69 | 1558.23 | 5618963 | 1000 / 0 / 0 |
| multiple_members | 100 | 30.28 | 115.42 | 543017 | 100 / 0 / 0 |
| shared | 100 | 293.43 | 617.72 | 567458 | 100 / 0 / 0 |
| repeat_locator | 100 | 11.06 | 50.13 | 401438 | 100 / 0 / 0 |
| detector_heavy | 100 | 85.71 | 290.58 | 681889 | 100 / 0 / 0 |
| limited | 100 | 24.03 | 89.05 | 455379 | 2 / 0 / 98 |

1000 individual: source_bytes=293074, candidate_bytes=285000, detector_invocations=41000, comparison_bytes=594000, cache_entries=128, cache_bytes=65536 (estimated), no exhaustion. Shared: comparison_bytes=2758132; repeat_locator: 75 cache hits; detector_heavy: 4800 match validations. Limited: partial, detector_invocations exhausted at 100. Production defaults remain provisional.

## Files and security review

Modified: src/srf/analyzers/__init__.py, sensitive_data.py. New: source_coverage.py, _coverage_sources.py, tests/test_source_coverage.py, tests/test_coverage_inspection.py, tests/test_coverage_sources.py, tests/test_source_coverage_parity.py, tests/fixtures/source_coverage/ (preserved Codex baseline), scripts/benchmark_source_coverage.py, contract and this report.

Core, HAR adapter, PHASE 14.1/14.2 implementations unchanged. No real network requests, no actual captures added. Both decoded baseline HAR fixture files used api.invalid (2 and 3 entries). High-confidence secret-pattern scan of the 17-file changeset produced one PEM marker match in sensitive_data.py (detector source), no other matches. A separate baseline comparison of that marker was requested; do not claim a definitive all-secret guarantee. Tests intentionally use synthetic detector-positive markers.

## Remaining acceptance gates

Implementation was completed by the reviewing assistant after Codex stopped, so this is not an independent final acceptance of the combined code. Perform final separate code review and contract-to-test traceability check before publishing. Particular attention: bounded source traversal under malformed manually constructed models, diagnostic reason fidelity on repeated failed shared-message checks, output reason-code model restrictions, and budget accounting (cache bytes are estimates, not actual allocation measurements). No production real HAR evaluation or remote CI. Allow means clearance under this policy only, not absence of all secrets, backend state, authorization or ownership proof.

No commit or push was performed. HEAD remains the published PHASE 14.3 architecture baseline; local implementation is uncommitted. Do not start PHASE 14.3.1 until this prerequisite has been independently accepted.


## 2026-12-05 — Final local technical review (supersedes earlier local checkpoint)

**Decision:** local implementation and executable acceptance checks passed. Ready for publication decision; no commit/push performed in this review. The reviewing assistant also authored recovery/hardening code, so this is not an author-independent review.

Review amendments and regression results:

- Raw form text, if available, is strictly decoded only to corroborate ordered structured form parameters; conflicting/malformed representations fail closed. JSON with a competing structured form representation is rejected. Structured-only HAR forms with unavailable raw text remain supported.
- Repeated shared-message failure retains its original fixed reason, including comparison-budget exhaustion. Current receipt links, discovered/processed rows, observed slots and summary counts must agree; missing appearances and unknown/global diagnostic dependencies cannot grant clearance.
- Exact completed detector-code lists are checked against the versioned shared plan. Public record/proof/diagnostic models enforce closed reason/check codes and safe validation errors. The context owns its inspected request snapshots and rejects external proof objects, different usages/configurations/receipts, and closed contexts.
- Limits report explicit exhausted counters independently of diagnostic emission. JSON depth/node bounds have separate reason codes. Unchecked payload containers, non-finite numeric values and incompatible provenance fail closed. A new negative test initially exposed a single-message payload validation gap; the resolver now validates every normalized message, not only shared messages. The test passes after correction.
- No changes to Core, HAR adapter, PHASE 14.1/14.2 source, dependency declarations, or baseline golden fixtures.

### Final executable checks

| Check | Result |
| --- | --- |
| Full pytest | 884 passed in 2.88 s |
| PHASE 13.1 targeted suites (5 files) | 170 passed in 0.66 s |
| Existing baseline | 714 tests preserved |
| Preserved legacy parity corpus | 4/4 on current code and exact Git baseline |
| Extra differential parity | 30/30 exact complete PHASE 13 serializations; zero mismatches |
| Ruff check | PASS |
| Scoped Ruff format | PASS, 10 Python paths |
| Compileall | PASS |
| Pip check | PASS |
| Git diff check | PASS (tracked changes), plus explicit new-file whitespace scan |

Extra differential parity was an ephemeral acceptance check using the exact Git baseline source archive and current source, 3 synthetic traffic corpora x 10 effective SensitiveOptions configurations (including match/evidence/diagnostic/candidate/body caps), comparing both complete legacy serializers. Temporary files were automatically removed. This complements, rather than replaces, the retained four fixed parity fixtures and does not establish parity for every possible input.

### Final synthetic benchmark

Analysis-only wall time; input import/fixture construction excluded. Traced run result matches untraced run. Detector invocation cap raised to 65,536 for standard workloads; shared workload also raises locators/message. Limited workload cap=100. Peak Python allocations exclude materialized ImportResult.

| Scenario | Requests | Wall ms | Traced wall ms | Python peak bytes | Allow / block / unknown |
| --- | ---: | ---: | ---: | ---: | --- |
| individual | 100 | 43.02 | 165.32 | 638242 | 100 / 0 / 0 |
| individual | 500 | 215.33 | 831.54 | 2846037 | 500 / 0 / 0 |
| individual | 1000 | 427.10 | 1779.64 | 5614410 | 1000 / 0 / 0 |
| multiple_members | 100 | 31.58 | 127.97 | 543556 | 100 / 0 / 0 |
| shared | 100 | 305.61 | 641.14 | 573870 | 100 / 0 / 0 |
| repeat_locator | 100 | 13.40 | 59.92 | 409644 | 100 / 0 / 0 |
| detector_heavy | 100 | 97.98 | 324.87 | 673899 | 100 / 0 / 0 |
| limited | 100 | 30.33 | 116.95 | 465715 | 2 / 0 / 98 |

1000 individual: 293074 source_bytes (conservative work accounting), 285000 candidate_bytes, 41000 detector_invocations, 912890 comparison_bytes; 128 estimated cache entries (65536 bytes), zero exhausted budgets. Shared: comparison_bytes=2789922. Repeat locator: 75 hits. Detector-heavy: 4800 match validations. Limited: partial and detector_invocations exhausted. Shared canonical reference scans may be expensive for dense groups; comparison-byte budget bounds attempted work but this is not a universal linear complexity or CPU/RAM guarantee. Default 32768 detector invocations does not cover all 1000 distinct benign string locators in this workload.

### Acceptance matrix traceability (contract §16, rows 1–56)

T = tests/test_source_coverage.py; S = tests/test_coverage_sources.py; I = tests/test_coverage_inspection.py; P = tests/test_source_coverage_parity.py; A = tests/test_coverage_acceptance.py. All named tests are present in passing suites. Parameterized tests cover multiple rows. This maps tested decisions and invariants, not a claim that every illustrative reason label in the design is emitted literally: the trusted lookup is a boolean permits API, so mismatch labels for consumer lookup are conceptual until PHASE 14.3.1; an earlier global/provenance failure can supersede a more specific locator denial. Unknown arbitrary usage strings are rejected at typed input validation; reserved workflow_correlation is explicitly blocked. An ordinal gap with an importer diagnostic denies clearance as collection_incomplete; a wrong ordinal in an otherwise valid source yields ordinal_mismatch.

| Contract row | Verified behavior | Executable test references |
| --- | --- | --- |
| 1 | allow | T:test_type_plans (benign string) |
| 2 | block | T:test_type_plans (sensitive name) |
| 3 | block | T:test_type_plans (synthetic detector-positive value) |
| 4 | block / invalid input denied | T:test_closed_usage_static_block_and_sensitive_metadata; S:test_model_copy_cannot_inject_raw_output_or_bypass_validation |
| 5 | unknown | A:test_exact_json_denial_reasons (missing) |
| 6 | unknown | T:test_type_plans (null) |
| 7 | unknown | A:test_exact_json_denial_reasons (duplicate member) |
| 8 | unknown | A:test_exact_json_denial_reasons (nested duplicate) |
| 9 | unknown | A:test_truncated_body_has_specific_import_reason; A:test_truncated_representation_with_visible_scalar_is_not_complete |
| 10 | unknown | A:test_exact_json_denial_reasons (invalid trailing JSON) |
| 11 | unknown | S:test_mime_charset_conflict (unsupported charset) |
| 12 | unknown | S:test_mime_charset_conflict (conflicting declarations) |
| 13 | unknown | A:test_coverage_body_byte_limit_before_decode |
| 14 | unknown | A:test_exhaustion_at_last_detector_cannot_issue_proof; I:test_complete_at_exact_budget_and_interrupt_one_unit_earlier |
| 15 | unknown for unserved | A:test_record_limit_is_explicit_unserved_unknown |
| 16 | unknown | A:test_unknown_local_diagnostic_dependency_is_not_isolated |
| 17 | allow only independently complete locator | S:test_suppressed_diagnostic_does_not_invalidate_independent_clearance; S:test_isolated_import_diagnostic_at_other_position |
| 18 | unknown | A:test_exact_header_form_and_ordinal_denials (duplicate header) |
| 19 | allow | S:test_header_case_fold_and_exact_original_ordinal |
| 20 | unknown | A:test_exact_header_form_and_ordinal_denials (missing value) |
| 21 | unknown | S:test_original_header_ordinal_after_import_skipped_malformed_element |
| 22 | unknown | S:test_original_header_ordinal_after_import_skipped_malformed_element; A:test_exact_header_form_and_ordinal_denials (wrong ordinal) |
| 23 | unknown | S:test_bad_header_ordinals |
| 24 | unknown | S:test_source_direction_and_selector_mismatch |
| 25 | deny reused clearance; fresh allow | A:test_same_blob_new_receipt_requires_fresh_coverage |
| 26 | deny reused clearance | S:test_context_cannot_transfer_to_another_valid_shared_occurrence |
| 27 | two independent occurrence bindings | S:test_shared_payload_identical_has_distinct_occurrence_bindings |
| 28 | unknown for both | A:test_conflicting_shared_payload_denies_both_records_with_same_reason; S:test_conflicting_shared_payload_outside_requested_page |
| 29 | unknown | S:test_missing_receipt_link_and_wrong_message; A:test_wrong_blob_occurrence_link_is_denied |
| 30 | no clearance from evidence | T:test_legacy_evidence_never_grants_clearance |
| 31 | unknown without verified member | T:test_legacy_evidence_never_grants_clearance |
| 32 | block despite suppressed legacy evidence | S:test_suppressed_legacy_body_match_cannot_enable_coverage |
| 33 | identical results | T:test_unknown_diagnostic_loss_and_offline_determinism |
| 34 | deny version mismatch | T:test_context_reuse_is_bound_to_run_config_and_complete_locator |
| 35 | no raw metadata in public channels | T:test_output_privacy_and_custom_mapping; A:test_no_raw_or_arbitrary_metadata_in_public_dump; A:test_public_error_paths_do_not_log_sensitive_metadata; A:test_invalid_output_model_error_does_not_expose_extra_field_name |
| 36 | legacy parity | P:test_full_legacy_serializations_match_baseline |
| 37 | workflow parity | P:test_full_legacy_serializations_match_baseline |
| 38 | offline allow | T:test_unknown_diagnostic_loss_and_offline_determinism (socket/DNS patched) |
| 39 | block | T:test_type_plans (sensitive null); A:test_same_body_null_and_empty_sensitive_names_without_legacy_evidence |
| 40 | block | T:test_type_plans (sensitive empty); A:test_same_body_null_and_empty_sensitive_names_without_legacy_evidence |
| 41 | allow | T:test_type_plans (bounded quantity 17) |
| 42 | block | T:test_type_plans (synthetic Luhn-positive integer); I:test_integer_card_match_precedes_repeat_or_final_search |
| 43 | unknown | T:test_type_plans (out-of-range int64) |
| 44 | boolean allow / integer mismatch unknown | T:test_type_plans (False as boolean and integer) |
| 45 | distinct zero/false/null/empty/missing | T:test_type_plans; A:test_exact_json_denial_reasons (missing) |
| 46 | unknown | T:test_type_plans (unspecified domain); S:test_integer_domain_cannot_expand_by_mapping_label |
| 47 | untrusted record denied | T:test_context_reuse_is_bound_to_run_config_and_complete_locator; A:test_closed_output_codes_and_full_proof |
| 48 | other usage requires own clearance | A:test_distinct_individually_permitted_usages_require_separate_clearance |
| 49 | effective config mismatch denied | T:test_context_reuse_is_bound_to_run_config_and_complete_locator |
| 50 | sensitive source name blocked; invalid metadata denied | T:test_output_privacy_and_custom_mapping |
| 51 | allow with safe case reference | T:test_output_privacy_and_custom_mapping |
| 52 | unknown | A:test_unknown_local_diagnostic_dependency_is_not_isolated |
| 53 | unknown before positive match validation | A:test_validation_budget_stops_between_rejected_and_positive_match |
| 54 | unknown across shared appearances | S:test_shared_comparison_budget_exhausted_before_last_appearance; A:test_repeated_shared_failure_preserves_root_diagnostic |
| 55 | allow custom mapped field | T:test_output_privacy_and_custom_mapping |
| 56 | coverage block, legacy unchanged | A:test_same_body_null_and_empty_sensitive_names_without_legacy_evidence; S:test_empty_sensitive_field_legacy_early_return_remains_unchanged |

### Remaining limitations and publication gate

All coverage conclusions refer to normalized, versioned HAR source evidence under the declared policy, not wire authenticity, business correctness, absence of every secret, or authorization. Numeric domains and allowed source types remain deliberately narrow. Diagnostic locality is conservative; unresolved input provenance yields unknown. Cache memory counters are estimates. No real capture validation or remote CI has been performed. The completed code has not been reviewed by a separate agent after assistant-authored changes. No commit/push: publication is pending explicit authorization. PHASE 14.3.1 remains a separate next task.

## Release decision (2026-12-05)

User authorized publication after local technical review. Repeat full pytest: 884 passed in 3.54 s; Ruff, scoped formatting (10 files), compileall, pip check and diff check passed. The Git commit containing this report identifies the release. Earlier no-push/pending-publication notes describe historical checkpoints, not the current release decision. PHASE 14.3.1 implementation is out of scope. The same assistant authored some recovery/hardening changes; no separate author-independent review or production validation is claimed.
