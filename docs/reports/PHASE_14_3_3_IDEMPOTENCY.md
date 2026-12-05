# PHASE 14.3.3 — Idempotency: local implementation checkpoint

**Status: Implemented; final local technical checks passed; release authorized. No separate author-independent audit.**
**Published documentation baseline:** 5b23aae0e51b28a4aa3f34e9c9840f742d4a1810.
**Published Stage B code:** cb4452f2f9b1eba7d6a5187bf4e4c892904cadee.
**Scope:** [Stage C implementation scope](../PHASE_14_3_3_IDEMPOTENCY_IMPLEMENTATION_SCOPE.md) and master PHASE 14.3 v1.0, especially section 6.

## Completed

- _idempotency_profiles.py: immutable strict profile and bounded Stage C limits; exact numeric profile/rule IDs/versions, explicit mutation method, item/tenant-item route shape, one-effect policy, complete retry semantics, authoritative attempt echo, relative clock/window semantics, canonical final effect and reversal declarations. Distinct resource/tenant/key/effect/attempt/window namespaces. Closed field vocabulary checked by existing PHASE 13 classifiers before semantic identity construction. Positive integer coverage domain retained (99,999,999 ceiling); actual epoch timestamps are not supported. Header names normalized for safe configuration identity. Full validated workflow/policy snapshots returned; only validated declarations enter digest. No source values or value fingerprints.
- classify_window: bounded relative millisecond ticks, explicit uncertainty, half-open TTL, conservative membership and outside classification. Unknown TTL, ambiguous boundaries, unsupported types and exceeding declared clock range abstain. Same clock/window/anchor is a separate premise, not inferred from HAR.
- _idempotency_attempts.py: private owned-run C2 assessment reuses Stage B exact scope join and Foundation coverage/resolver. Uses native business_logic._route to project only closed structural route tags from an already checked request, with source-byte charge; no new parser or cross-URL/raw path/tenant equality. The old native resource relation does not retain a route-shape tag, so this bounded projection is necessary. Item/tenant-item only; query/fragment/action routes abstain. Exact method and current native resource/observed tenant/origin required; tenant member must bind both workflow and lifecycle. Explicit covered key and all request-equivalence fields, attempt/response echo, authoritative guard, clock/window/start/admission operands. Compare only within same owner and profile; strict types and distinct attempt identities. Different request semantics, window, key or expiry cannot justify duplicate effect. Shared comparison budget.
- _idempotency_effects.py: private final-effect assessment requires current checked 2xx response excluding 202, covered canonical effect identity, declared terminal enum, positive canonical guard and explicit false reversal. Request-effect linkage is already established in C2. Optional declared complete window count requires both exact cleared fields; incompatible counts and contradictions abstain. Equal canonical effect yields pair-local consistency, not exactly-once proof. Different final effects produce only internal potential_duplicate, not a public candidate. plan_window_group checks every supplied group member (no dropping unresolved/nonfinal records), verifies compatible retry relation and distinct attempt identity across all members, checks all known authoritative complete counts against distinct canonical identities, then plans at most N-1 representative pairs. Repeated canonical identity reuses its representative. Group members/evaluation caps checked before planning; comparison budget shared. Group helper requires the caller to establish relevant observed membership and handle truncation/unknown records before invoking it.
- Reuse of existing private native helpers is deliberately version-pinned; no preceding analyzer, Core, HAR adapter, dependency or existing test changes.

## Executable checkpoint

| Gate | Actual result |
| --- | --- |
| New targeted tests (three files) | 109 passed in 2.92 s |
| Full pytest | 1158 passed in 7.64 s |
| Published baseline tests | All 1049 retained |
| Ruff full | PASS |
| Scoped format (six Python files) | PASS |
| Compileall | PASS |
| Pip check | PASS |
| Git diff check (tracked files) | PASS |

Synthetic tests only, including invalid profiles/metadata and namespaces, semantic identity changes, numeric domain and source roles, TTL endpoints/uncertainty, same key with changed request semantics, route/method/tenant/origin/resource mismatch, missing/privacy-blocked key, mismatched echo, distinct attempt check, comparison budget, pending/202, unresolved alias/reversal, incompatible counts and third-observation complete count refuting a potential duplicate. Tests also cover representative reuse, duplicate nonanchor attempts and preplanning caps. Initial formatting warnings were corrected; all final quality gates passed.

## Next operation (not yet implemented)

Create the public owning analyzer (idempotency.py), with one fresh Foundation run and exact checked profile snapshot binding, aggregate Stage C reservation before dispatch, bounded collection of relevant attempts by verified scope/typed key/window, conservative taint for unknown or truncated membership, and group-wide counterevidence assessment before any candidate. Never simply filter to the ready pair: a third complete count may refute it. The group helper is private and does not guarantee that the input group includes every relevant observed attempt.

Add immutable safe public result, exact source/evidence references, proof-bearing verdicts, candidate identity stable across receipt reimport, atomic candidate/evidence emission, explicit suppression/exhaustion counters and finally cleanup. Preserve supported no-key observed repeat distinction without inferring actual key absence from absent coverage; currently key_unavailable abstains. Public API, grouping/aggregate reservation, receipt-stable candidate IDs and atomic output tests, network/privacy assertions over complete public result and benchmark remain pending. No candidate emission is available at this checkpoint.

Run Stage C4 tests, synthetic benchmark and final technical acceptance against master matrix before release. No author-independent review or real HAR validation performed. Do not start Stage D yet. No commit/push performed: incomplete implementation is intentionally local, Stage B remains published. No claim of production scalability or detection accuracy.


## Final local technical verification — 2026-12-05

**Status: Stage C implemented locally; local technical checks passed; release authorized.** The implementing assistant reviewed the code and executed the checks below. No separate author-independent audit or real capture validation is claimed. This section supersedes the earlier unfinished checkpoint.

### Public integration

- Public entry point: `srf.analyzers.analyze_idempotency(import_result, requests, *, profiles, profile, policy, options=None, limits=None)`. The package also exports typed profile, limits, analysis, candidate, evaluation, evidence and WindowProof models. The caller supplies exact CoverageRequests and explicit semantic declarations. No external trusted bundle, arbitrary callback or active replay.
- One owned Foundation run; validated closed profile/workflow/privacy snapshots must match the run and its effective reservation. Reserve combined work/visits/output slots before Foundation dispatch. Native analyzers and prior tests unchanged. All private operands and indexes remain within the run; no source value serialization or value fingerprints.
- Scan relevant observed attempts before publishing group results. Groups are private verified scope + typed key + declared window identity. Check request equivalence, clock/start equality, distinct attempt identity, membership and final effect premises for all group members. Keep unresolved relevant attempts rather than filtering to a favorable pair. Unknown relevant membership or an attempt claiming multiple key/windows taints the profile; incomplete or oversized groups abstain. A third complete window count contradicting two distinct canonical effects suppresses the candidate. At most N-1 representative pairs per verified group; no all-pairs expansion. Different request semantics within the group conservatively abstain. Different positively classified scopes/keys/windows are not compared. No inference of key absence from absent coverage; no separate no-key repeat detector.
- Completeness gate: require complete import, sensitive and coverage status, full event membership, no relevant missing/skipped work. The sole admitted upstream partial exception is explicitly accounted native business unknown_interval and its workflow stateful_analysis_partial dependency diagnostic, because the declared relative server clock is independent of HAR time. Other upstream losses fail closed. Unknown relevant membership may reduce recall even for otherwise independent groups.
- WindowProof contains all classified group members, exact coverage-linked operands, native tenant/origin/resource group references and method, route and response status selectors, plus declared TTL/uncertainty. Pair-level verdicts refer to this shared proof. Not-applicable method/route exclusions have exact request references; proven singleton expiry carries covered operands. Reversal and unsupported/ambiguous group relations abstain rather than assert an unproved positive result. Candidate ID uses versioned semantic profile/rule identity and source-linked pair evidence, not receipt or raw values. Confidence limited; unsearched external counterevidence unknown. No claim of backend effects, exactly-once execution, complete capture or authorization.
- Shared budget includes Foundation operand records, all group proof operands, three structural source refs per member, pair evidence refs and method/route exclusion references. Candidate and evidence emitted atomically; proof budget exhaustion suppresses the whole candidate. Stage C caps and exhaustion/suppression counters are explicit. Reservation units are conservative allowances, not CPU/RSS guarantees. Reused native private helpers and StageBReservation shape remain version-pinned.
- Narrow MVP: item/tenant-item routes only, declared complete request scalar semantics, same exact response tenant member as Stage B, authoritative relative integer server clock with explicit anchor, terminal canonical final-effect record with attempt echo and explicit reversal/canonical guards. No arbitrary action routes, collection-wide create, HAR timestamp inference, async/poll effect linkage or unverified aliases. No new dependency or earlier analyzer changes beyond package exports.

### Actual verification

| Gate | Result |
| --- | --- |
| Full pytest | 1191 passed in 9.99 s |
| Stage C targeted | 142 passed in 5.20 s |
| Published baseline | All 1049 retained |
| Ruff / scoped format (10 Python files) | PASS |
| Compileall / pip check / git diff check | PASS |
| Seven synthetic benchmark scenarios | PASS, traced and untraced results equal |
| Public privacy / offline / no Core mutation / stable reimport | PASS in synthetic regression tests |
| Changeset AST, whitespace and high-confidence secret-pattern scan | PASS for initial 11 paths; release documentation included in final staged review |

The first benchmark configuration used a detector limit above the existing hard ceiling and was rejected before analysis. The benchmark was corrected to the supported 262144 ceiling; no product limit was raised. An import-order lint issue was corrected before the final successful checks.

### Traceability

| Requirement | Executable tests |
| --- | --- |
| Profile semantics / safe identity / types | test_prepares_independent_validated_snapshots; test_semantic_identity_includes_all_declared_semantics; test_invalid_mapping_is_rejected_without_echo; test_owned_configuration_mismatch_fails_closed |
| Exact retry and TTL (master 6,7,30–32) | test_half_open_window_boundaries; test_retry_pair_compatibility; test_attempt_premise_abstention; test_unknown_or_boundary_uncertain_window; test_repeated_same_attempt_not_two_attempts |
| Tenant/resource/origin and exact binding | test_distinct_native_scopes_not_merged; test_missing_scope_or_state_coverage_cannot_prepare_attempt; test_missing_required_locator_cannot_be_filled_from_another_attempt; test_public_candidate_proof_resolves_to_exact_current_coverage |
| Final effects and counterevidence (6,7,11,35) | test_pair_level_effect_relation; test_no_final_effect_from_http_success_or_unresolved_guards; test_third_authoritative_count_refutes_pair_before_publication; test_third_relevant_or_unresolved_observation_blocks_public_candidate; test_same_attempt_in_two_claimed_windows_taints_profile |
| Proof and stable identity (16,40) | test_same_canonical_effect_produces_proof_bearing_consistency; test_stable_candidate_identity_across_reimport_and_changed_config; test_not_applicable_has_source_proof |
| Bounded group work and atomic output (17,36) | test_group_limits_before_pair_planning; test_stage_c_caps_never_publish_incomplete_group; test_aggregate_reservation_denied_before_foundation; test_evidence_budget_includes_foundation_group_and_pair_refs; test_budget_during_membership_scan_cannot_leave_candidate |
| Privacy and dependency boundary | test_effect_pair_from_another_owner_is_not_transferable; test_invalid_profile_and_zero_diagnostic_budget_never_echo_metadata; test_public_output_has_no_raw_operands_and_no_network_or_mutation; test_upstream_unknown_interval_is_only_supported_partial_exception |

### Benchmark

Analysis-only wall time excludes synthetic fixture construction/import. Separate tracemalloc run verifies identical full output. All workloads use the synthetic regression fixture, no real captures. Explicit limits: 2048 requests/records for normal workloads (16384 for capacity), 262144 detector invocations/enumerations/validations, 32 MiB resolver source/comparison, 16384 shared evidence, 64000 comparisons, aggregate work 1 GiB, group members 128, candidates 256 (limited=1). See reproducible script for full configuration.

| Workload | Exchanges / applicable / requested locators | Wall s | Traced s | Peak Python bytes | Evaluations / emitted / indeterminate |
| --- | --- | ---: | ---: | ---: | --- |
| individual | 100 / 100 / 1700 | 1.8060 | 7.7204 | 22345160 | 50 / 50 / 0 |
| mixed | 500 / 100 / 1700 | 2.8135 | 13.2358 | 27924960 | 450 / 50 / 0 |
| mixed | 1000 / 100 / 1700 | 3.9293 | 20.5690 | 35143317 | 950 / 50 / 0 |
| dense | 100 / 100 / 1700 | 1.8285 | 7.5807 | 22893740 | 99 / 99 / 0 |
| limited | 100 / 100 / 1700 | 1.8611 | 7.7752 | 20109685 | 50 / 1 / 49 |
| capacity | 500 / 500 / 8500 | 8.2053 | 32.7494 | 78819270 | 1 / 0 / 1 |
| capacity | 1000 / 1000 / 17000 | 0.0051 | 0.0229 | 65667 | 0 / 0 / 0 |

Mixed 1000: 900 proven inapplicable GET exchanges, 2650 comparisons, 6300 evidence refs, no exhaustion. Dense: 3478 comparisons, 7066 evidence refs, 99 representative candidates over 100 distinct synthetic canonical effects. Limited: 49 atomic candidate suppressions, partial. Capacity 500: 5658 resolved and 2842 unknown of 8500 locators, incomplete observation set, 2781 suppressed diagnostics, no candidate; existing upstream coverage constraints remain. Capacity 1000: 17000 requested locators exceed the 16384 hard ceiling, rejected before upstream dispatch. This is safe bounded behavior, not full analysis of 1000 applicable attempts. Ordinary defaults are lower than benchmark options. No measured real-world false-positive/negative or production scalability claim.

### Release and next stage

Parent documentation baseline: 5b23aae0e51b28a4aa3f34e9c9840f742d4a1810. The commit containing this record identifies the Stage C release after remote verification. User previously authorized completing and publishing through Commander without Codex. The original checkpoint above is historical. Keep PHASE 14.3.4 Concurrency separate; prepare its scoped implementation from the master contract, retaining all 1191 tests. Real HAR compatibility, independent review, application-specific profile validity, automatic locator selection and production accuracy remain open. No active testing, persistence or confirmed Findings.
