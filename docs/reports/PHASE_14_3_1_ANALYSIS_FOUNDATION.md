# PHASE 14.3.1 — Analysis Foundation: Local Implementation

**Status:** Final local technical acceptance passed; release authorized. No separate author-independent review.
**Baseline:** 9c9c4076d4b1e21f4330a76fe5181066b55b98aa (published PHASE 13.1).
**Contract:** [PHASE 14.3 v1.0, stage A](../PHASE_14_3_ADVANCED_STATEFUL_SECURITY_CANDIDATES_CONTRACT.md).

## Scope

Foundation only. No business-rule, idempotency, race, TOCTOU, stale-state or conflicting-transition candidate is emitted. No network I/O, replay, persistent state, Core mutation, HAR adapter changes, PHASE 13/13.1/14.1/14.2 implementation changes, or dependencies added.

## API and implementation

- Public `srf.analyzers.analyze_foundation(import_result, requests=(), *, options=None, profile=None, policy=None) -> FoundationAnalysis`.
- `FoundationOptions` and `AggregateLimits` contain bounded, validated effective numeric options. `AnalysisManifest.v1` publishes source blob/receipt references, case/config/profile run-local references, safe numeric configuration identity, effective limits, adapter/ruleset versions, upstream statuses and declared work reservation.
- _foundation_config.py: strict bounded validation of configuration and relevant normalized source trees; explicit 9-field BusinessLogicOptions and 17-field SensitiveOptions propagation from WorkflowCorrelationOptions; checked legacy defaults and schema drift; typed numeric canonical JSON (binary64 float.hex for max_seconds); independent frozen configuration snapshot.
- Private frozen bundle owned by one run; standalone PHASE 13 and 14.1 each once, workflow once (which runs 13 and 14.1 internally), then one CoverageContext. Top-level summary upstream_calls counts 3 dispatches, coverage_calls counts 1; tests instrument both standalone and internal legacy calls and compare full options. Native metadata, receipt, source, versions, statuses, and full structural config snapshot are checked even for empty results. No public external bundle, manifest, upstream outputs, or evaluator argument.
- Privacy-preserving configuration decision: public numeric_config_id covers all numeric effective limits, not private names or mappings. Private profiles and policies are compared structurally in the owning bundle; custom metadata and its new digests are not published. Existing workflow profile fingerprint is used internally solely to validate the native result. Profile/rule semantic candidate identity is a separate stage B requirement; numeric_config_id is not a profile identity.
- Reuse PHASE 13.1 internal SourceResolver for bounded source membership, shared canonical consistency and extraction; no duplicate parser or privacy classifier. This is intentionally version-pinned private coupling to the current prerequisite; a public shared resolver contract can be considered separately. Whole-import provenance is checked before calling upstream. Unresolved global import coverage or budget failures prevent a bundle; localized message failures allow independent completed fields when exact coverage exists.
- Only a fresh exact CoverageContext allow with full proof and matching receipt/occurrence/message/direction/slot/source ordinal/mapping/usage permits extraction for downstream use. PHASE 14.1 state/request fields must match exact source-linked observation ID, ordinal, selector, pointer, type and declared label semantics. Non-state declared operands bind to source events; resource corroboration requires a covered response JSON member explicitly in lifecycle resource_fields. No newly extracted raw path/query/cookie/JWT values.
- Private strict integer, boolean, enum, opaque string and opaque reference kinds. No coercion; numeric domain, namespace and usage must match. Benign null/empty, floats and other unsupported types remain unknown under PHASE 13.1. Raw operands are held only inside the owning run and only after positive clearance and count/byte limits. Private cache keys are exact CoverageRequest objects. Context and cache are released in finally, without a claim of secure Python memory zeroing.
- Internal typed relation primitive (not public rule evaluator): same-event scalar equality/ordered integer comparison; cross-event state comparison requires common observed tenant partition and origin, matching upstream source-linked resource group, and exactly one separately covered matching resource identity mapping on both sides. Origin, tenant observation and resource group membership IDs are checked against native references. Scope proof is bounded and counts its resource equality comparison before state comparison. Assumed/not-applicable/unknown tenant or absent resource corroboration does not establish a cross-event relation. Upstream group equality is a relation over captured representations, not ownership or backend truth. Cross-event operation/effect scopes are deferred to their rule stages.
- Public immutable result contains only closed diagnostics, safe numeric options, source references, batch-local observation/event/resource ordinals, positive coverage proof, outcomes and counters. No raw operands, arbitrary profile/case metadata, upstream full dumps, or new value hashes. A public result is not a transferable authorization token.
- Declared aggregate reservation before upstream dispatch covers two passes each of sensitive/business, one workflow, coverage, resolver and input traversal. Separate input/core/field, extraction, comparison, output/diagnostic and transient cache limits. Reservation units are conservative allowances based on declared upstream ceilings; not exact CPU operations, a strict global allocation proof, or RSS. Existing ImportResult allocation and Python runtime are excluded from analysis-only benchmark. Dense shared canonical payload checking can be costly; limit exhaustion is explicit and fail-closed.

## Executable acceptance

- Baseline full pytest: 884 passed (2.87 s), Ruff PASS; clean HEAD/main/origin/main at 9c9c407.
- Final full pytest: **956 passed in 3.83 s** (all 884 baseline + 72 new cases).
- Targeted PHASE 14.3.1: **72 passed in 1.03 s**.
- Ruff check, scoped Ruff format (5 Python paths), compileall, pip check, git diff --check: PASS.
- Existing PHASE 13.1 legacy parity fixtures run within the full regression suite; no legacy source changes or regenerated goldens.
- Offline socket/DNS tests and deterministic repeat/no-Core-mutation checks pass.
- A new test initially exposed a legacy primary-reference mismatch for path-only resource plus tenant body field; corrected and regression now passes. No new raw URL/path extraction was introduced.

### Traceability to stage A contract

All tests below are in tests/test_analysis_foundation.py. Stage A tests cover foundation requirements, not future vulnerability candidate outputs.

| Master contract row | Foundation verification |
| --- | --- |
| 12 | test_partial_localized_import_preserves_independent_coverage; test_partial_unknown_global_import_has_no_trusted_bundle |
| 13 | test_invalid_unsupported_or_mismatched_body_never_resolves; pre-existing PHASE 13.1 truncation regressions |
| 14 | test_privacy_block_prevents_any_downstream_extraction; test_invalid_private_profile_metadata_never_leaks_into_output |
| 15 | test_exact_effective_options_and_no_extra_dependency_runs; test_empty_bundle_still_validates_receipt_and_options; test_version_and_native_event_mismatches_fail_closed |
| 16 | test_repeated_receipt_stable_source_links_not_transferred_authorization |
| 17 | test_internal_comparison_budget_is_checked_before_work; test_cross_event_comparison_budget_includes_resource_equality; shared and limited synthetic workloads |
| 20 | test_no_network_deterministic_and_no_core_mutation |
| 21–22 | test_coverage_record_missing_even_when_legacy_checks_finish; test_absent_positive_proof_cannot_be_used_even_if_decision_says_allow |
| 23 | test_partial_unknown_global_import_has_no_trusted_bundle; test_diagnostics_suppression_independent_of_partial_status |
| 24 | test_exact_effective_options_and_no_extra_dependency_runs; explicit option schema and default guards |
| 25 | test_same_profile_id_version_different_mappings_cannot_join_bundle |
| 26 | test_public_api_does_not_accept_external_bundle; test_private_bundle_frozen_and_releases_transient_references |
| 27 | test_empty_bundle_still_validates_receipt_and_options; test_empty_sensitive_from_other_receipt_fails_closed; test_coverage_from_another_receipt_cannot_be_used |
| 28 | test_cross_event_typed_compare_requires_observed_scope_and_covered_resource; internal typed relation only, no monotonic rule candidate |
| 29 | test_invalid_unsupported_or_mismatched_body_never_resolves (nested duplicate key) |
| 30 | test_internal_comparison_has_no_coercion_or_cross_namespace; test_public_enum_and_opaque_string_are_separate_types |
| 36 | test_second_operand_source_budget_preserves_completed_first; test_operand_and_evidence_limits_fail_closed |
| 37 | test_invalid_private_profile_metadata_never_leaks_into_output; test_positive_coverage_binding_and_safe_projection; test_untrusted_exception_text_is_not_a_diagnostic |
| 38 | test_cross_event_compare_does_not_infer_scope; test_mismatched_upstream_scope_membership_fails_closed |
| 39 | test_typed_float_config_identity_and_nonfinite_rejection |
| 40 | private exact profile/config binding tested by row 25; semantic rule configuration identity/candidate ID remains stage B, no rule profiles in A |
| 42 | test_original_header_ordinal_gap_never_receives_clearance; test_shared_payload_conflict_outside_requested_occurrence_fails_before_upstream |

## Synthetic benchmark

Reproducible script: scripts/benchmark_analysis_foundation.py. Analysis-only wall time includes preflight, all three top-level dependency dispatches (including two workflow-internal calls), coverage and resolver, excludes fixture creation and import. Separate tracemalloc runs are checked for identical results. Coverage detector invocation cap set to 65,536, locators/message raised to 512 for the shared-message workload. Shared fixture intentionally shares a canonical response message across occurrences; no real captures.

| Scenario | Requests / exchanges | Wall ms | Traced wall ms | Peak Python bytes | Resolved / block / unknown |
| --- | --- | ---: | ---: | ---: | --- |
| individual | 100 / 100 | 366.40 | 1894.68 | 3290399 | 100 / 0 / 0 |
| individual | 500 / 500 | 1724.73 | 9526.33 | 16353259 | 500 / 0 / 0 |
| individual | 1000 / 1000 | 3624.28 | 19629.42 | 32615693 | 1000 / 0 / 0 |
| multiple_members | 100 / 50 | 189.76 | 970.93 | 1865337 | 100 / 0 / 0 |
| shared | 100 / 100 | 857.21 | 2652.96 | 3101645 | 100 / 0 / 0 |
| repeat_locator | 100 / 25 | 94.41 | 483.26 | 1064598 | 100 / 0 / 0 |
| limited | 100 / 100 | 317.26 | 1753.97 | 3332370 | 2 / 0 / 98 |

1000 individual: preflight nodes=103045, preflight bytes=3150706 (conservative accounting), resolver source bytes=718165, resolver comparison bytes=1909566, coverage detector invocations=22000, transient entries=1000, transient bytes=8000 (scalar bytes only, not object overhead), declared work reservation=480641024 bytes, no exhausted budgets. Shared comparison bytes=2899112. Repeated locator: 75 cache hits and 25 extraction attempts. Limited: max_operand_attempts=2, partial with explicit operands/diagnostics exhaustion and 98 unknown. No production or strict linear-complexity claim.

## Remaining acceptance gates

This is local implementation and self-review by the implementing assistant, not a separate author-independent audit. Before publication, review actual code and test traceability, in particular native dependency binding, scope membership and source ordinals, manifest/config semantics, conservative aggregate reservations and malformed manually constructed input. The public numeric digest deliberately excludes private mappings; stage B must establish rule-specific semantic identity without leaking metadata. The Foundation reuses version-pinned private resolver and native metadata helpers; any change in PHASE 13.1/14.1/14.2 needs compatibility review. Source completeness remains limited to exporter-normalized HAR. Partial imports with unresolved global gaps are not accepted into a bundle. No real HAR validation, production load validation, CI or proof of absence of all secrets. No commit/push performed.

Next: author-independent review where possible, then explicit publication decision. PHASE 14.3.2 Business Invariants requires a separate implementation task.


## 2026-12-05 — Final technical acceptance and release decision (supersedes local checkpoint)

The user authorized proceeding with technical acceptance and publication. The implementing assistant reviewed the actual local source against the approved PHASE 14.3 v1.0 and PHASE 13.1 contracts. This is a second technical review by the same author, not an author-independent audit.

### Review findings and corrections

- A failed coverage dependency cannot instantiate a trusted bundle, including malformed failed results containing allow records. Validate the returned batch's actual model fields, schema/policy/detector versions, proof flags/check lists using PHASE 13.1 models, source/usage/request bindings, closed diagnostics, counters and configured budget consumption. A genuine failed batch retains its validated safe coverage counters without a manifest or resolved operands. Malformed results are discarded.
- Cross-event state comparison now requires separate, fresh positive coverage of both tenant and resource identifiers, plus the previously validated native tenant/origin/resource relations. Use only a declared resource_identity_comparison mapping that explicitly treats the tenant identifier as a tenant resource, matches the native tenant observation's exact locator/type, and uses a namespace distinct from the ordinary resource mapping. No new usage is introduced, and reserved workflow_correlation remains prohibited. Initial support is exactly one compatible tenant mapping per event with request header/form or top-level request/response JSON; query/path, response headers, multiple tenant observations, ambiguous namespaces or missing clearance remain indeterminate. Both request messages must have valid source provenance for the existing origin relation. Tenant equality, resource equality and state comparison each consume a comparison unit before execution. These are captured representation relations, never backend state, ownership or authorization evidence.
- Preflight bounds Core metadata separately to 1024 characters per field with conservative aggregate UTF-8 byte accounting and rejects noncanonical unchecked source models rather than silently normalizing them. It reserves work before upstream dispatch.
- Aggregate output reservation includes the 5x correlation group reference multiplier, separate trace/async output sinks, component references and requested operand records. Provisional max_output_slots default increased from 1,000,000 to 3,000,000 declared slots so the existing 1,000-exchange synthetic workload remains admissible. This is not a measurement of actual allocations or a strict global CPU/RSS bound.
- Config identity remains a numeric-limits-only digest in public output; full private profile/policy structure is retained and compared in the owning bundle. This is a deliberate privacy-preserving implementation decision. Rule-specific semantic identity is required in stage B and is not supplied by numeric_config_id.

### Final executable checks

Full pytest **972 passed in 4.13 s**, comprising all 884 baseline tests plus 88 targeted Foundation tests (1.17 s). Ruff, scoped formatting of 5 Python paths, compileall, pip check and git diff check passed. Sixteen additional cases over the previous 72-test checkpoint. No previous analyzer, Core, HAR adapter, dependency or baseline golden fixture changes. Regression checks use synthetic inputs only.

| Review gate | Additional executable traceability (tests/test_analysis_foundation.py) |
| --- | --- |
| Coverage dependency / privacy / global failure (master rows 15,21–27,37) | test_review_rejects_malformed_coverage_dependency; test_genuine_failed_coverage_retains_safe_counters_but_no_bundle |
| Positive tenant/resource scope (28,36,38) | test_cross_event_typed_compare_requires_observed_scope_and_covered_resource; test_cross_event_compare_does_not_infer_scope; test_tenant_clearance_budget_gap_never_authorizes_cross_event_comparison; test_scope_comparison_requires_tenant_resource_and_state_budget |
| Input canonicality / bounded metadata (15,36,37) | test_uncanonical_core_metadata_is_not_silently_normalized; test_long_case_metadata_is_bounded_before_computed_id_work |
| Aggregate preflight (17,36) | test_declared_output_reservation_covers_group_reference_multipliers |

### Final synthetic benchmark (supersedes earlier metrics)

Analysis-only including upstream, preflight, coverage and resolver; fixture/import allocations excluded. Traced pass equals untraced output in all seven workloads. Same explicit coverage limits as the preceding benchmark.

| Scenario | Requests / exchanges | Wall ms | Traced wall ms | Peak Python bytes | Resolved / block / unknown |
| --- | --- | ---: | ---: | ---: | --- |
| individual | 100 / 100 | 349.19 | 1823.78 | 3298066 | 100 / 0 / 0 |
| individual | 500 / 500 | 1814.73 | 9702.91 | 16275658 | 500 / 0 / 0 |
| individual | 1000 / 1000 | 3422.50 | 19799.50 | 32561400 | 1000 / 0 / 0 |
| multiple_members | 100 / 50 | 200.05 | 1046.29 | 1885051 | 100 / 0 / 0 |
| shared | 100 / 100 | 895.03 | 2943.12 | 3102238 | 100 / 0 / 0 |
| repeat_locator | 100 / 25 | 101.68 | 523.14 | 1086453 | 100 / 0 / 0 |
| limited | 100 / 100 | 338.93 | 1914.06 | 3396176 | 2 / 0 / 98 |

1000 individual: reservation_work_bytes=480641024, reservation_output_slots=1431320, resolver source_bytes=718165, comparison_bytes=1909566, coverage detector_invocations=22000, transient scalar bytes=8000, no exhausted budgets. Shared comparison_bytes=2899112. Repeat locator: 75 hits. Limited: partial, operands and diagnostic limits explicitly exhausted; no unauthorized operand resolved. Benchmark measures resolution, not evaluation of domain rules or proof of production scalability.

### Release gate and next task

Local technical acceptance passed; user authorized publication. Commit containing this report identifies release. Earlier pending/no-push checkpoints and their measurements are historical. The actual GitHub main reference must be verified after push. Outstanding limitations: no separate author-independent review, no real HAR/remote CI validation, private version-pinned helper coupling, conservative aggregate reservations, limited tenant binding support, numeric-only public configuration digest. No claims of all-secret detection, backend truth or vulnerability discovery accuracy. Stage B (PHASE 14.3.2 Business Invariants) requires its own approved typed rule/profile semantics and executable acceptance scope, including explicit transition record, epoch/scale, relationship completeness, safe semantic IDs and atomic evidence/candidate budgeting. C and D not implemented.
