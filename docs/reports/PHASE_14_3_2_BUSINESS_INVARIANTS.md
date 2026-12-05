# PHASE 14.3.2 — Business Invariants

**Status:** Final local technical acceptance passed; release authorized. No separate author-independent review.

## Исходное состояние

Ветка `phase-14-2-workflow-correlation`. До создания отчёта рабочая директория была чистой. HEAD, main и локальная ссылка origin/main указывали на `00fce16646c59b30949474c96746ac2e9ab5a720`. Проверки выполнены интерпретатором VENV Python 3.12.6 x64.

| Проверка до изменений | Результат |
| --- | --- |
| Полный pytest | 972 passed, 3.89 с |
| tests/test_analysis_foundation.py | 88 passed, 1.14 с |
| Ruff check проекта | PASS |

## Точка продолжения

Финальный раздел [отчёта Foundation](PHASE_14_3_1_ANALYSIS_FOUNDATION.md) фиксирует принятую базу. В analysis_foundation.py точки интеграции для Stage B — owning run, методы разрешения операндов, проверки scope, списания comparison budget и закрытия run. Существующий benchmark измеряет разрешение операндов. Его результаты не характеризуют стоимость четырёх правил.

Следующая операция — добавить закрытые типизированные профили четырёх правил и параметризованные тесты валидации. Начать с тестов на разные semantic identities при одинаковых rule ID/version, повтор rule ID, несовместимые типы и sensitive metadata. Затем подключать evaluator к одному owning run с явным основанием непосредственности перехода и отдельным основанием порядка для monotonic_constraint.

На этой контрольной точке изменён только этот отчёт. Реализация правил, Stage B tests, benchmark, проверка публичного вывода и итоговая приёмка остаются открытыми. Рабочий baseline сохранён в соответствии с условием checkpoint при ограниченном лимите выполнения.


## Local continuation after Codex usage exhaustion

**Current status: PHASE 14.3.2 — Implemented Locally — Pending Architecture and Code Review.**

The original checkpoint above is historical. Actual recovered working tree had five untracked files: this report, _invariant_profiles.py, business_invariants.py, test_invariant_profiles.py and benchmark_business_invariants.py. The main evaluator imported a missing _invariant_rules.py. Full pytest nevertheless passed 981 cases (972 published baseline + nine profile tests); no test imported the unfinished evaluator. Ruff initially reported nine benchmark formatting/import errors.

The assistant completed the missing module, retained Codex's profile and evaluator structure, strengthened the declarations and added regression tests. No previous analyzer implementation, Foundation, Core, HAR adapter, dependency declarations or golden fixtures were changed. No commit/push performed.

### Public API and rule semantics

Public entry point: srf.analyzers.analyze_business_invariants(import_result, requests, *, profiles, options=None, profile=None, policy=None, limits=None).

- One private Foundation owning run, existing Source Coverage and transient typed resolver. No external bundle/manifest/results/evaluator callback accepted. The initial caller supplies explicit CoverageRequest locators; automatic discovery of rule-specific locators is not included.
- Immutable tagged profiles, numeric IDs/versions, bounded fixed vocabulary, declared operand roles and namespaces. Full validated workflow/lifecycle/policy structure and rules form safe canonical semantic identity; rule order and pair sets are canonicalized, meaningful enum/mapping order is retained. No raw value digest. Same ID/version with changed safe semantics gives a different identity. Private unsupported names and ambiguous mappings rejected.
- Allowed transition: explicit declared single-record before/after semantics, two positively covered observed enums, exhaustive allowed pairs. Snapshot basis is the conservative default; no reconstruction of intervening events. Optional positive intermediate guard refutes immediacy; absent required guard means indeterminate.
- Forbidden transition: same direct-record requirements, forbidden pairs and a bounded boolean exception guard. A proven exception allows the pair; absent required exception evidence is indeterminate.
- Monotonic constraint: bounded integer or finite declared enum order, increasing/decreasing, equality option. Independent sequence_number operand and explicit authoritative-sequence basis and scale, epoch operand, and positively covered boolean authoritative-projection guard. Verified native origin/tenant/resource group plus exact separate resource and tenant coverage in distinct namespaces. Partition by typed epoch in private memory, sort by covered independent sequence, evaluate adjacent members only. Duplicate or missing order is indeterminate; different epochs are not applicable (sequence may reset). No timestamp or HAR order as backend order. Sorting reserves conservative comparison units before work. Scope, epoch and relation checks consume the existing shared comparison budget.
- Required relationship: two positively covered observed members in one response record, strict equality or finite typed allowed pairs, optional positive projection guard. Unsupported, missing, null or type-incompatible operand is indeterminate. No coercion.
- Explicit tenant_independent declaration required for single-record rules; tenant-dependent declarations use the separately covered resource/tenant mappings. Unknown or assumed tenant does not enable cross-event comparisons. Initial applicability is declared collection plus verified method-derived operation intent and checked request provenance, not proof of actual backend operation. Unsupported scope bindings abstain.
- Four verdicts separate from run status. Missing mandatory evidence never creates a candidate. Supporting roles, source IDs, normalized selectors and original ordinals, native observation/resource/operation/scope references, current run manifest and safe coverage table are included. Candidate IDs use semantic profile, rule/version and source-linked evidence (no receipt, timestamps or raw value hashes). Reimport preserves IDs for identical source-linked evidence.
- Confidence is limited only; no independent-effect corroboration search in this MVP. Explicitly modeled counterevidence that refutes a mandatory premise suppresses the candidate. Unsearched counterevidence remains unknown; not a claim of exhaustive absence. No backend state, authorization, vulnerability confirmation, CVSS or severity assertion.
- Shared Foundation comparison/evidence/diagnostic budgets; Stage B profile/rule/evaluation/candidate limits. Separate evaluation/candidate record reservation checked against remaining aggregate work/output allowance before Stage B work. Candidate and all mandatory evidence emitted atomically; insufficient capacity suppresses the complete candidate. Deterministic bounded adjacent pairing, no all-pairs materialization. Explicit partial/exhaustion, suppressed candidates/diagnostics and skipped-rule/truncation indicators. Reservations are declared work allowances rather than strict CPU/RSS guarantees.

### Verification

Baseline SHA: 00fce16646c59b30949474c96746ac2e9ab5a720. HEAD/main/origin/main unchanged; no staged files.

| Gate | Actual result |
| --- | --- |
| Full pytest | 1037 passed in 4.94 s |
| Stage B targeted (two files) | 65 passed in 1.35 s |
| Prior baseline | All 972 retained |
| Ruff check | PASS |
| Scoped Ruff format | PASS, seven Python files |
| Compileall | PASS |
| Pip check | PASS |
| Git diff check | PASS, tracked files |
| New file whitespace/AST checks | PASS |
| High-confidence secret-pattern scan | No unexpected matches in eight-file changeset |
| Offline/no network | PASS, patched socket/DNS tests and source import scan |
| Core mutation | PASS, full synthetic source model unchanged |
| Synthetic benchmark | Five workloads passed; exact expected candidate counts and traced/untraced equality |

The tests use only synthetic traffic with api.invalid/other.invalid. One negative test initially failed at construction of an intentionally malformed profile (Pydantic rejected it); the fixture was changed to exercise an unchecked model_copy at the public API boundary. No legacy tests weakened.

### Contract-to-test traceability

All names below refer to tests/test_business_invariants.py unless noted. Coverage of the master contract is limited to Stage B and its applicable common prerequisites; C/D are not implemented.

| Contract requirement | Executable cases |
| --- | --- |
| Allowed/forbidden direct records (rows 1–3) | test_allowed_transition; test_immediacy_and_intermediate_counterevidence; test_forbidden_transition_exception; test_different_operation_is_not_applicable |
| Monotonic and epoch/order semantics (4,28) | test_monotonic; test_monotonic_authoritative_order_not_har_order; test_epoch_reset_may_reuse_sequence_without_violation; test_monotonic_enum_uses_declared_order_not_lexical_order; test_duplicate_authoritative_order_does_not_choose_one_observation |
| Required relationship (5,30,41) | test_required_relationship; test_missing_and_incompatible_observed_values_do_not_create_candidates; test_projection_guard_must_be_observed_true |
| Tenant/origin/resource and namespace (18,38) | test_cross_event_scope_does_not_infer_equivalence; test_missing_tenant_clearance_prevents_monotonic_candidate; test_same_event_tenant_dependent_requires_declared_scope_coverage |
| Coverage, privacy and provenance (12–15,21–29,37,42) | test_sensitive_operand_never_emitted; test_candidate_proof_is_resolvable_in_public_result; test_privacy_safe_result_and_configuration_failure; test_duplicate_json_representation_and_null_abstain; test_shared_payload_conflict_prevents_any_rule_evaluation; test_wrong_source_ordinal_cannot_grant_candidate; 88 unchanged Foundation tests |
| Stable and semantic identity (16,40) | test_repeated_receipt_does_not_change_candidate_id; test_different_semantic_rules_have_different_candidate_ids; test_invariant_profiles.py: test_rule_configuration_changes_identity_with_same_rule_id_and_version |
| Bounded evaluation and atomic evidence (17,35,36) | test_candidate_budget_atomic_and_deterministic; test_exhaustion_before_required_operand; test_evaluation_budget_stops_deterministically_before_next_evaluation; test_comparison_budget_does_not_publish_partial_evidence; test_stage_b_aggregate_output_reservation_is_not_independent_of_foundation |
| Invalid profile and closed types | test_invariant_profiles.py: test_duplicate_ids_rejected; test_unsafe_or_ambiguous_mappings_rejected_without_echo; test_rejects_malformed_transition |
| Offline, deterministic and no mutation (20) | test_no_network_no_core_mutation |

### Benchmark

scripts/benchmark_business_invariants.py. Wall time includes Foundation and evaluation, excludes input fixture construction/import. Separate traced pass compared complete output with untraced pass. Explicit benchmark options: 2048 requests/coverage records, 131072 detector invocations and match enumerations, 8192 shared evidence references, 512 candidates (limited=1), default 8000 comparison units; other Foundation defaults unchanged.

| Scenario | Exchanges / requests | Wall s | Traced wall s | Peak Python bytes | Evaluations / emitted / indeterminate |
| --- | --- | ---: | ---: | ---: | --- |
| individual | 100 / 200 | 0.3517 | 1.8445 | 3856544 | 300 / 30 / 0 |
| individual | 500 / 1000 | 1.9119 | 9.3930 | 18635160 | 1500 / 150 / 0 |
| individual | 1000 / 2000 | 3.8076 | 20.1669 | 36810447 | 3000 / 300 / 0 |
| dense | 100 / 600 | 0.6622 | 3.0683 | 9721233 | 99 / 99 / 0 |
| limited | 100 / 200 | 0.3480 | 1.8263 | 3757389 | 300 / 1 / 29 |

Dense: 2093 comparison units, 1788 shared evidence references; one epoch, 100 synthetic ordered decreasing samples. Limited: 29 full candidate suppressions, exhausted candidates, partial. Individual 1000: 6000 comparisons, 2600 shared evidence refs, no exhausted budgets. The injected synthetic deviations are not real vulnerabilities or measured detection accuracy.

### Changeset and remaining acceptance

Eight files: package exports; three new analyzer modules (_invariant_profiles.py, _invariant_rules.py, business_invariants.py); two synthetic test files; benchmark and this report. Prior phase source unchanged. No general DSL, new parser/classifier, external plugins, database, network functionality or dependency changes.

Remaining: separate author-independent review and detailed contract acceptance before publication. Review operation applicability (initial method-intent/collection scope), declared semantic authority of direct-record/epoch/projection assertions, completeness of rule-specific locator selection and counterevidence handling, aggregate reservation accounting, precise output references, and unusual partial inputs. Numeric profile IDs and closed vocabulary are intentional MVP limits. No production HAR, CI, real-world performance or false-positive/false-negative validation. Do not start Stage C until Stage B is accepted. No commit or push; do not mark as published.


## 2026-12-05 — Final technical acceptance and release decision

**Final local checks passed; release authorized.** This section supersedes earlier pending checkpoints, benchmark totals and limitations where changed. The review was performed by the implementing assistant, not a separate author-independent auditor.

### Findings and corrections

- Reproduced a concrete unsupported tenant join: a workflow request header claimed tenant 2 while the resource route/response indicated tenant 1; the preceding implementation emitted a candidate. Stage B now requires the positively cleared tenant identifier to be the exact same response JSON member referenced by both native workflow tenant observation and lifecycle resource inputs. Header/form/path/other unsupported joins abstain even if values happen to agree. No raw URL comparisons or changes to Foundation/PHASE 13.1. Known native tenant conflict also abstains.
- Require explicit collection and operation tag in every unpublished Stage B rule. Scope means the declared collection and method-derived operation category, not proof of actual backend execution or endpoint-specific business semantics. Required relationship requires an explicit same_response_projection declaration; absent declaration gives indeterminate. Optional transition projection guard can refute applicability. Null policy remains abstain. Count/revision scales require compatible nonnegative numeric domains.
- Semantic profile identity now binds cloned, fully validated workflow and privacy policy snapshots actually passed to the owning run. Full structural equality with native bundle configuration is checked before rule evaluation. Same ID/version cannot substitute for equality. Closed profile vocabulary, no raw operands or arbitrary metadata digests.
- Every consistent verdict and explicitly refuted premise (intermediate step, projection, exception, different epoch) now retains a complete supporting operand proof. Candidate evaluations link the atomic candidate instead of duplicating its proof. Rule evaluations carry profile/rule refs, source occurrences and native operation/resource refs; profile refs resolve to semantic IDs. Different-epoch evidence uses neutral left/right roles, never invented chronology.
- Candidate and noncandidate proof emission share Foundation evidence limits. Insufficient capacity produces indeterminate and explicit suppression counters; no partial proof is published as consistency. Check evaluation cap before advancing the work iterator, not after it has planned the next group. Stage B reserves rule planning visits plus its own evaluation/candidate/profile output records against remaining Foundation aggregate allowances before building the index. The final result records that reservation. Comparison budget is still shared, not additive. Revalidate native intent shape, basis, source IDs and bounded collection length. Budget reservations are conservative declared operation allowances, not strict CPU/RSS bounds; at an exact monotonic evaluation boundary, unknown remaining work may conservatively be reported as partial.
- Confidence remains limited. Explicit mapped counterevidence refutes mandatory premises and suppresses candidates; unsearched alternatives remain unknown, not absent. No generalized independent-effect corroboration search or contested candidate synthesis. Caller supplies exact CoverageRequests; automatic rule-specific locator selection is not part of this release.

### Final executable checks

Full pytest **1049 passed in 5.12 s** (all 972 published baseline tests, 77 Stage B targeted). Stage B targeted **77 passed in 1.38 s**; unchanged Foundation **88 passed in 1.14 s**. Twelve new regression cases above the 65-case local checkpoint. Ruff full, scoped format (seven Python files), compileall, pip check, git diff check passed. Five benchmark workloads passed with exact expected outcomes and deterministic traced/untraced equality. No new dependencies, Core/HAR changes or previous analyzer implementation changes.

| Review gate | Additional traceability in tests/test_business_invariants.py |
| --- | --- |
| Tenant joins and conflicting claims (rows 4,5,38) | test_workflow_header_claim_is_not_lifecycle_tenant_binding |
| Exact profile binding and namespace (25,40) | test_rule_config_snapshot_must_match_owned_foundation; test_namespace_mismatch_fails_before_foundation |
| Positive proof, premise refutation, projection (1–3,5,18,35,41) | test_consistent_and_refuted_premise_keep_resolvable_evidence; test_relationship_requires_explicit_same_projection_semantics; test_transition_projection_counterevidence; extended test_epoch_reset_may_reuse_sequence_without_violation |
| Atomic proofs and aggregate planning (17,36) | test_consistency_cannot_be_emitted_if_proof_budget_is_exhausted; test_no_rule_work_iterator_advancement_after_evaluation_limit; test_stage_b_planning_visits_share_aggregate_budget |

### Final benchmark (supersedes earlier measurements)

Analysis-only including Foundation and evaluation; fixture creation/import excluded. Separate tracemalloc run verified equal output. Same explicit benchmark limits as previous section: 2048 requests/records, 131072 detector invocations/match enumerations, 8192 shared evidence refs, 512 candidates (limited=1), default 8000 comparison units.

| Scenario | Exchanges / requests | Wall s | Traced wall s | Peak Python bytes | Evaluations / emitted / indeterminate |
| --- | --- | ---: | ---: | ---: | --- |
| individual | 100 / 200 | 0.3805 | 1.9350 | 4715107 | 300 / 30 / 0 |
| individual | 500 / 1000 | 1.8925 | 10.1831 | 22596746 | 1500 / 150 / 0 |
| individual | 1000 / 2000 | 3.9991 | 20.5329 | 45430660 | 3000 / 300 / 0 |
| dense | 100 / 600 | 0.6962 | 3.0266 | 9668935 | 99 / 99 / 0 |
| limited | 100 / 200 | 0.3686 | 1.9917 | 4522895 | 300 / 1 / 29 |

1000 individual: 6000 comparison units, 8000 shared evidence refs, no exhaustion. Increased peak allocations compared to the checkpoint reflect complete proof emission for consistent as well as candidate verdicts. Dense: 2093 comparison units, 1788 evidence refs. Limited: 29 whole candidate suppressions, 742 evidence refs, partial. Counts are synthetic expected deviations, not measured vulnerability detection accuracy.

### Release and next stage

Parent baseline: 00fce16646c59b30949474c96746ac2e9ab5a720. The commit containing this record identifies the Stage B release; verify GitHub main after normal push and synchronize local refs. This replaces earlier uncommitted checkpoint instructions. Separate author-independent review, real browser HAR, CI, measured false positives/negatives and production limits remain outstanding. Support is deliberately bounded to the closed profile vocabulary, explicit same-record or authoritative sequence semantics, exact supplied locators and exact compatible tenant member bindings. Stage C (PHASE 14.3.3 Idempotency) requires a separately approved implementation scope. Stage D Concurrency remains pending. No new network, replay, storage, generic DSL, findings or active testing.
