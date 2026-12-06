# PHASE 14.3.4 — Concurrency Implementation Scope

**Date:** 2026-12-05
**Baseline:** `772bb320d8ef7a14563edc8d2b2fd4339026c37b`
**Status:** Draft for user review — implementation is not yet authorized.
**Architecture source:** `docs/PHASE_14_3_ADVANCED_STATEFUL_SECURITY_CANDIDATES_CONTRACT.md`.

## 1. Goal

Implement the fourth and final stage of PHASE 14.3 as a bounded, offline analyzer that emits evidence-linked hypotheses for:

- Potential Race Condition;
- Potential TOCTOU;
- Stale State;
- Conflicting State Transition.

These are observed security candidates, not confirmed vulnerabilities or proof of backend execution. The implementation must preserve uncertainty, counterevidence, tenant/resource isolation, source coverage, privacy and the existing shared resource budgets.

## 2. Authoritative contract and dependencies

This scope is subordinate to the approved PHASE 14.3 master contract. It does not redefine or weaken:

- §7 — temporal and concurrency semantics;
- §14 — the 42-row synthetic acceptance matrix, especially rows 8–10, 18–20 and 33–35;
- §15 — known limitations;
- §16 — Stage D dependencies and non-goals;
- §17 — Definition of Done.

Stage D depends on the accepted Stage A Foundation, Stage B Business Invariants and Stage C Idempotency. Re-read their final reports before implementation. Preserve all 1191 published regression tests and the Stage A–C public contracts.

Source contracts inspected for this scope:

- `business_logic.py`: `ObservedExchangeEvent`, `ResourceIdentityCandidate`, `ObservedStateField`, `StateSnapshot`, `StateTransitionCandidate` and `_interval`;
- `workflow_correlation.py`: explicit workflow links and `_temporal_bounds`;
- `analysis_foundation.py`: private owning-run orchestration, typed operands, positive coverage and shared budgets;
- `idempotency.py` and `_idempotency_profiles.py`: trusted run binding, atomic evidence, bounded groups, typed closed profiles and semantic identity;
- `NormalizedExchange` and Core `Timing` models.

## 3. Hard architectural boundaries

1. One trusted Foundation owning run per analysis call. Reuse its native PHASE 13.1/14.1/14.2 evidence and typed resolver; do not rerun upstream analyzers per pair or candidate.
2. Do not accept an externally supplied bundle, manifest, resolver, precomputed analysis or caller-constructed trusted evidence as an authorization shortcut.
3. Use explicit `CoverageRequest` locators and positive source-specific coverage. Missing, ambiguous, truncated, sensitive, malformed or unbound operands never become candidates.
4. Keep one analysis within one trusted `ImportResult`, receipt and blob. Do not correlate different receipts/blobs or infer that equal resource IDs identify the same resource.
5. Require the exact supported resource, origin and tenant bindings already enforced by the accepted Foundation/Stage B path. Unknown or assumed tenant scope must abstain. Header-only tenant claims do not replace the positively cleared response member used by native workflow and lifecycle resource evidence.
6. Require an explicit epoch binding for cross-event state/version comparisons. A reset or different epoch must not be interpreted as a monotonic continuation.
7. Profiles are immutable, typed, versioned and closed-vocabulary. No arbitrary expression language, JSONPath engine, user callbacks or generic rule DSL.
8. Public output contains source references, safe selectors, typed relation labels and proof links only. Never serialize raw values, secrets, cookies, JWTs, request/response bodies, raw URLs, arbitrary profile metadata or raw-value digests.
9. No Core mutation, persistent storage, network access, DNS, subprocess, replay, active verification, Findings, CVSS or confirmed-vulnerability status.

## 4. Temporal relation model — mandatory shared primitive

Implement one Stage D temporal helper. Do not independently improvise time semantics in each rule.

### 4.1 Input validity

For each exchange use only its original HAR `started` timestamp and `duration_ms`. Require:

- strict ISO-8601 timestamp with an explicit UTC offset; reject `-00:00`;
- 1–6 fractional-second digits; missing fractional precision gives `unknown`;
- parseable timestamp normalized to UTC;
- finite, non-negative numeric duration in milliseconds; explicitly reject `bool`, NaN and infinity;
- no overflow when calculating interval bounds;
- a positively justified common exporter clock domain for both exchanges;
- same trusted blob and import context.

The current `NormalizedExchange` has `started` and `duration_ms`, but no `clock_domain_id`. Same blob/receipt is a necessary isolation boundary, not by itself proof that a merged HAR contains only one clock domain. Before enabling temporal candidates, verify whether the existing HAR 1.2 adapter contract and provenance can positively establish one exporter clock domain. If not, return `unknown` for cross-event temporal relations. Do not add a Core/HAR schema field or silently assume a single clock; any such extension needs separate approval.

### 4.2 Conservative bounds

For timestamp precision `p` fractional digits, start `s`, duration `d`, end `e = s + d`, use the exact master-contract margin:

`m = 10^(-p) seconds + 1 millisecond`.

Possible start is `[s - m, s + m]`; possible end is `[e - m, e + m]`.

### 4.3 Closed relation vocabulary

- `unknown`: invalid/missing time, insufficient precision, unknown clock domain, invalid duration or arithmetic overflow.
- `strict_exporter_order(A, B)`: `A.end + mA < B.start - mB`; reverse symmetrically when B is strictly before A.
- `robust_exporter_overlap`: both durations are strictly positive and `max(A.start + mA, B.start + mB) < min(A.end - mA, B.end - mB)`.
- `possible_overlap`: every other valid interval combination, including touching bounds, touching inner bounds, zero-duration intervals and overlap that is not robust.

`possible_overlap` is not a positive overlap proof and cannot satisfy the Race Condition temporal prerequisite. Equality at a boundary is never strict order or robust overlap. `strict_exporter_order` describes exporter-observed intervals only; it is not backend commit order, transaction serialization or causality.

The current `_interval` and `_temporal_bounds` helpers have different acceptance behavior. Stage D must implement and test the master contract directly rather than combine their outputs or silently inherit the more permissive behavior.

## 5. Rule-specific candidate prerequisites

### 5.1 Potential Race Condition

A candidate requires all of the following:

1. Two distinct mutation attempts from distinct source occurrences, not duplicate imports or two views of one attempt.
2. Exact same positively bound resource, origin, tenant and epoch; supported collection/route/method semantics.
3. A typed profile that declares the concrete conflict domain and invariant, including the relevant expected/base version.
4. `robust_exporter_overlap` in a verified common exporter clock domain.
5. Positive evidence that both attempts were accepted against the same conflicting precondition and produced distinct incompatible accepted outcomes/final-effect identities. HTTP 2xx, request overlap, response-body difference or a claimed operation ID alone is insufficient.
6. Complete source proofs for both attempts and no counterevidence that refutes a mandatory premise.

If only overlap is observed and effects are unknown, return `indeterminate` (for example `missing_effect`); do not emit a race candidate. A repeated alias of one canonical effect is not two effects. A third authoritative observation that refutes distinct final effects suppresses the candidate or makes the assessment contested, as justified by the evidence.

### 5.2 Potential TOCTOU

A candidate requires:

1. An explicitly mapped check and use belonging to the same declared operation; an arbitrary GET followed by PUT is not enough.
2. A supported, evidence-backed native workflow relation plus exact resource/tenant/origin binding. A matching trace ID, timestamp proximity or correlation key alone does not establish causality.
3. A positively observed check predicate or version.
4. A distinct, authoritative intermediate state change for the same resource and epoch after the check and before the use.
5. Positive evidence that the use was accepted on the stale check basis, contrary to the profile's explicit policy.

Without explicit check/use linkage and the intermediate mutation, TOCTOU is not emitted. If stale use is independently proven but check/use semantics are not, only the Stale State rule may apply.

### 5.3 Stale State

A candidate requires:

1. Same exact resource, origin, tenant and epoch.
2. An observed earlier version/state and a later authoritative version/state that supersedes it, using a profile-defined version relation. Opaque ETags must not be lexically ordered or coerced.
3. A mutation that submits the older version/precondition.
4. Positive evidence that the mutation was accepted despite a profile policy requiring the current version.

A cached v1 response after v2, replica disagreement, an absent authoritative mutation, or a rejected conditional request is not a stale-write candidate. These cases remain unknown/indeterminate or not applicable under the master matrix.

### 5.4 Conflicting State Transition

A candidate requires:

1. Same exact resource, origin, tenant, epoch and declared base version.
2. A profile that explicitly declares the relevant state values or transitions mutually exclusive.
3. Two distinct, positively observed incompatible state outcomes with complete source references.

Exporter ordering is not required to retain an observed conflict; unknown order does not erase the conflict. The output must not claim that two backend writes committed or that a particular transition happened last.

## 6. Profile and evidence design

Use closed immutable typed profiles with semantic identity. Each rule profile must declare only the roles it needs, such as:

- profile/rule identifiers and versions;
- collection, allowed mutation methods and exact route shape;
- resource and tenant references;
- epoch and base/current/expected version references;
- check/use relationship references where applicable;
- acceptance and canonical effect references for race/stale rules;
- finite mutually exclusive state/transition vocabulary for conflicting transitions;
- explicit clock-domain basis and its source-level support.

All role ordinals must be distinct where required, validated against the exact owned workflow/privacy configuration, and rejected on ambiguous or sensitive mappings. Do not accept free-form field names, arbitrary metadata, raw operands or caller-provided hashes as trusted identity.

Proposed public API, consistent with Stage C orchestration (final signature subject to review):

`srf.analyzers.analyze_concurrency(import_result, requests=(), *, profiles, profile, policy, options=None, limits=None)`.

Proposed result family: `ConcurrencyAnalysis`, typed profile references, temporal/group proofs, per-rule evaluations, candidate records, safe evidence references, diagnostics and bounded summary. Candidate kinds should distinguish `race_condition`, `toctou`, `stale_state` and `conflicting_transition`; final names are subject to API review.

Candidate IDs must bind versioned semantic profile/rule identity and source-linked occurrence/message evidence. Do not include receipt IDs, timestamps, raw values, value digests or arbitrary metadata in public identity. Reimport of the same blob/occurrences must preserve source-linked candidate IDs.

Candidate and proof emission is atomic: if any mandatory evidence reference cannot be emitted, suppress the whole candidate and report the appropriate exhaustion/indeterminate state. Retain both supporting and contradicting evidence. Unknown counterevidence is not proof of absence.

## 7. Completeness, uncertainty and counterevidence

- Require complete and correctly bound import membership, privacy status, coverage status and all mandatory operands for a candidate.
- Partial import, missing/truncated response, duplicate JSON key, malformed source ordinal, unresolved resource/tenant/epoch, sensitive locator, unknown clock or lost diagnostics must never be treated as a negative observation.
- A positive counterexample that refutes a mandatory premise suppresses the candidate. A supported candidate with unresolved relevant contradictory evidence may be `contested`; loss of a mandatory premise yields `indeterminate`.
- An unsearched alternative remains unknown. Do not claim exhaustive counterevidence search.
- Keep analysis status (`complete`/`partial`/`failed`) separate from rule outcome (`candidate`/`contested`/`indeterminate`/`not_applicable`/`consistent_with_observations`).
- No rule may use HTTP status, request order in the HAR array, response arrival order, a GET label, or a business-success assumption as a substitute for positive effect/version evidence.

## 8. Bounded execution and performance

Use existing Foundation limits as shared budgets, not independent allowances. Stage D may add closed limits for profile count, evaluations, groups, group members and candidates, but must reserve its planning visits, comparison work and output slots against the remaining aggregate budget before constructing indexes or advancing iterators.

- Deterministic bounded grouping by exact resource/tenant/origin/epoch/conflict scope.
- No unbounded all-pairs materialization. Use a deterministic bounded overlap/group strategy with explicit comparison caps.
- Bound source bytes, profile bytes, members per group, comparisons, evaluations, evidence references, diagnostics and candidates.
- Candidate plus all mandatory proof records are atomic. Budget exhaustion produces `partial`/`indeterminate` and explicit suppression counters; never publish partial proof as a candidate.
- Report reservations as conservative declared work allowances, not hard CPU/RSS guarantees.
- Benchmark fixture creation separately from analysis; run an additional `tracemalloc` pass and verify identical output.

## 9. Proposed file allowlist

New implementation files:

- `src/srf/analyzers/_concurrency_profiles.py`
- `src/srf/analyzers/_concurrency_temporal.py`
- `src/srf/analyzers/_concurrency_rules.py`
- `src/srf/analyzers/concurrency.py`
- `tests/test_concurrency_profiles.py`
- `tests/test_concurrency_temporal.py`
- `tests/test_concurrency.py`
- `scripts/benchmark_concurrency.py`
- `docs/reports/PHASE_14_3_4_CONCURRENCY.md` (created after implementation/verification).

One narrow export change is allowed in `src/srf/analyzers/__init__.py`.

Documentation release updates, after acceptance only: `CHANGELOG.md`, `docs/DEVELOPMENT_LOG.md`, `docs/PROJECT_STATUS.md` and `docs/HANDOFF.md`.

Do not modify `analysis_foundation.py`, `business_logic.py`, `workflow_correlation.py`, `idempotency.py`, `_idempotency_profiles.py`, `core/models.py`, HTTP/HAR models or adapters, earlier tests, golden fixtures or dependency declarations under this scope. If a required change falls outside the allowlist, stop and request a separate review.

## 10. Synthetic acceptance matrix and test plan

All tests must use synthetic fixtures and run offline. At minimum:

| Master contract case | Stage D expectation |
| --- | --- |
| 8 — mutation overlap, effects unknown / conflicting accepted outcomes | First variant `indeterminate`; second may emit Race candidate only with all §7 prerequisites |
| 9 — non-overlapping intervals | No Race candidate; retain directional strict exporter order only |
| 10 — v1, v2, stale mutation, explicit check/use variant | Stale candidate where accepted stale use is proven; TOCTOU only with explicit check/use and intervening mutation |
| 18 — contradictory evidence about finality | Retain counterevidence; `contested` or abstain when a mandatory premise is lost |
| 19 — cache/replica alternative without authoritative mutation | No stale-write candidate |
| 20 — redirect/external URL with sockets and DNS blocked | Same local outcome; no network access |
| 33 — only outer bounds overlap | `possible_overlap`, no Race candidate |
| 34 — bounds touch | `possible_overlap`, no strict order or robust overlap |
| 35 — epoch reset | No cross-epoch comparison; `not_applicable` or `indeterminate` according to the proven reset |

Additional negative/edge tests are mandatory:

- invalid/missing timestamps, absent fractional precision, `-00:00`, timezone offsets, 1–6 fractional digits, malformed dates and overflow;
- missing, negative, boolean, NaN and infinite duration; zero duration; exact touching and strict inequality boundaries;
- unknown/mixed clock domain, different blob/receipt, and same-blob merged-clock counterexample;
- distinct attempts versus duplicate import/repeated occurrence; same and different canonical effect identities; alias/reversal/third-observation counterevidence;
- same resource in different tenant/origin/epoch; unknown or assumed tenant; resource/tenant mapping mismatch;
- stale version accepted versus rejected; opaque version/ETag non-orderability; cache and replica alternatives;
- check/use absent, ambiguous, trace-only, mismatched operation, missing intermediate event and wrong event order;
- mutually exclusive and compatible states; same/different base version; same/different epoch;
- partial import, missing/truncated body, duplicate JSON keys, type mismatch, sensitive field, malformed selector/source ordinal and invalid profile identity;
- empty input, zero limits, dense groups, group/member/comparison/evidence/diagnostic/output budget exhaustion, deterministic truncation and atomic proof suppression;
- same blob reimport and semantic profile changes; full serialized output contains no synthetic secret markers;
- no Core mutation, no network/DNS/subprocess, no external bundle acceptance and no per-pair upstream rerun.

## 11. Acceptance gates

Before release, require all of the following:

1. User approves this scope and the open design decisions below.
2. All new Stage D targeted tests pass and all **1191** existing tests remain green.
3. Full `pytest -q -p no:cacheprovider` passes.
4. `ruff check .`, scoped `ruff format --check` for every changed Python path, `compileall`, `pip check` and `git diff --check` pass.
5. Contract-to-test traceability is included in the phase report; every supported rule has positive, negative, counterevidence, privacy, provenance and budget-boundary tests.
6. Synthetic benchmarks cover individual, mixed, dense and limited workloads at increasing input sizes; record wall time, traced wall time, peak Python bytes, comparisons, evaluations, candidates, indeterminate outcomes and suppressions.
7. Review changed-file allowlist, secret-pattern scan, no-capture policy, deterministic IDs, output privacy and no-network behavior.
8. Update documentation, create a separate named commit and request separate user approval before ordinary push. Verify local HEAD equals GitHub `main`; no force push.

## 12. Design gates that must be resolved before implementation

**G0 — Clock-domain evidence.** The current normalized exchange model has no explicit clock-domain ID. Establish whether the existing HAR 1.2 adapter/provenance guarantees a single exporter clock for the eligible source. If not, temporal relations remain `unknown`; any model/adapter extension is a separate scope.

**G1 — Positive effect semantics.** Define the exact profile-bound evidence that proves an attempt was accepted and that two outcomes are distinct canonical effects. HTTP status, different response bodies and request IDs alone are insufficient.

**G2 — Check/use linkage.** Define which exact native workflow relation plus profile mapping is sufficient to establish one check/use operation. Trace context or correlation equality alone is insufficient.

**G3 — Version and epoch semantics.** Approve closed supported version types/relations, reset behavior and mutually exclusive state vocabulary. Do not lexically order opaque ETags or coerce types.

**G4 — Counterevidence and completeness.** Specify which group observations can refute finality, acceptance, resource binding or temporal premises, and when unresolved alternatives yield `contested` versus `indeterminate`.

**G5 — Budget reservation.** Derive Stage D planning/evidence/output reservations from the current Foundation budget contract before any index/group allocation. Do not copy Stage C constants without a Stage D cost model.

**G6 — Source changes.** If the allowlist cannot support the required clock/effect semantics, stop and submit a separate source-contract proposal. Do not silently change Core, HAR or earlier analyzers.

## 13. Non-goals

- Proving server-side race execution, transaction commit order, database isolation level, lost update or causality from HAR alone.
- Treating request overlap, HAR array order, HTTP 2xx, GET/PUT sequence or trace IDs as proof.
- Active race testing, replay, concurrency injection, live traffic, DNS, network requests or target interaction.
- General BOLA/IDOR authorization conclusions, business success, ownership, confirmed Findings, severity or CVSS.
- Cross-blob/cross-receipt correlation, multi-clock normalization without source evidence, persistent state, SQLite or new adapters.
- Generic rule DSL, arbitrary JSONPath, unbounded pair generation or weakening existing privacy/coverage checks.

**Scope decision:** not yet approved for implementation. Resolve G0–G6 and obtain explicit user approval before editing source code.

## 14. Technical review against the accepted baseline (2026-12-05)

**Review baseline:** GitHub `main` / local `HEAD` `772bb320d8ef7a14563edc8d2b2fd4339026c37b`. This review is based on the master contract v1.0, the accepted Stage A–C source and reports, the HAR import contract and the current adapter/model implementation. No source code or tests were changed.

This addendum is more specific than earlier draft wording. Where an earlier section could be read less strictly, apply the findings below.

### 14.1 Verified implementation facts

1. `NormalizedExchange` contains `started`, `duration_ms` and `timings_ms`; it has no `clock_domain_id`, per-entry clock attestation or source-precision object.
2. `ImportRun` identifies the HAR adapter/format/parser version and import timestamp, but has no clock-domain provenance.
3. The HAR adapter copies `startedDateTime` into `NormalizedExchange.started` and `entry.time` into `duration_ms`. It does not positively establish a shared clock domain. The current importer does not populate Core `ProtocolMessage.timing`.
4. Core `Timing` has source, precision and uncertainty fields, but no clock-domain identity; it is not populated by this HAR path. The HAR import contract itself says unknown clocks and timing uncertainty must be preserved and that interval overlap does not prove a race.
5. Workflow correlation exposes `parent_child_operation` (based on `explicit_parent_operation_id`) and async relations. Correlation groups/trace IDs are not causal proof. `WorkflowCandidate` explicitly leaves capture coverage unknown and completeness unassessed.
6. Stage B already validates typed `value_ref`, `order_ref`, `epoch_ref`, `resource_ref` and `tenant_ref`; its monotonic rule supports authoritative sequence numbers and bounded integer/ordered enum semantics.
7. Stage C already has typed final-status, declared-authority, canonical-effect, alias and reversal roles, plus optional authoritative count/completeness. Its candidate remains observed-only with backend state unknown.
8. Stage C `_membership_complete` has a narrow exception for `unknown_interval`, because its window rule uses a separately declared authoritative relative server clock. That exception is specific to Stage C and cannot be reused for Stage D exporter-time rules.
9. The master contract §11 specifies the Stage D resource defaults and hard ceilings. Stage C's reservation formula is specific to Stage C and is not a substitute for a Stage D cost model.

### 14.2 G0 — clock-domain evidence

<badge>BLOCKER for temporal candidates</badge>

**Finding:** the current public HAR path cannot establish that two entries share one exporter clock domain. Same blob, receipt, adapter version, `log.creator`, matching UTC offsets, close timestamps or a single HAR file are not sufficient evidence. The master contract §7 explicitly says that multiple clocks may be merged into one blob and requires a positively established common exporter clock domain.

**Decision:** with the accepted baseline and current input contract, the public analyzer must return temporal relation `unknown` for cross-event comparisons. It must not emit Race Condition, TOCTOU or Stale State candidates that depend on cross-event exporter order/overlap. In particular, scenario 9 cannot report strict exporter order merely because two timestamps parse; it reports `unknown` until the common clock is established.

The temporal arithmetic helper can still be implemented and unit-tested against synthetic, internally trusted clock-domain evidence, but that does not make such evidence available to the public HAR analyzer. A test fixture must not create a public trust bypass.

**Required prerequisite for full Stage D:** a separately approved source-provenance contract that defines how eligible captures provide verifiable per-entry clock-domain evidence bound to the exact blob and entry positions. HAR 1.2 has no standard clock-domain field, so this cannot be solved by deriving an ID from the blob or by adding an unverified boolean/profile assertion. A sidecar/attestation or another supported provenance source would need its own trust, versioning, integrity and privacy rules. Do not change Core/HAR models under this Stage D scope.

### 14.3 G1 — accepted effects and conflict evidence

**Recommended resolution:** reuse Stage C's closed typed evidence pattern, but do not equate its idempotency conclusion with a concurrency conclusion.

For a Race candidate, each attempt must have profile-bound evidence of: (a) the same exact resource/origin/tenant/epoch; (b) the same expected/base version or precondition; (c) a response-side accepted/final outcome whose semantics are explicitly declared by the profile; and (d) a distinct canonical final-effect identity with alias and reversal guards. The pair must show incompatible accepted outcomes against that same precondition. A response status code, HTTP 2xx, different body, request ID, trace ID or declared authority label alone is insufficient.

`authority_ref` is a profile-declared source role, not independent proof that the backend is authoritative. Candidate confidence remains `limited`; limitation codes must retain observed-only, profile-semantics and backend-unknown boundaries. Missing finality or effect identity is `indeterminate`, not evidence of no conflict.

### 14.4 G2 — check/use linkage

**Finding:** native workflow links do not contain a dedicated check/use relation. The only potentially relevant native relation is `parent_child_operation` from an explicit `parent_operation_id`. A same-key correlation group, trace group, async poll or matching URL does not establish that one event checked a precondition for another event's use.

**Recommended resolution:** TOCTOU profile must explicitly label the check and use event roles and bind them through a validated `parent_child_operation` link whose source evidence is the use event's `parent_operation_id` referencing the check operation. The profile must declare that this exact parent/child relation represents one check/use operation. It must additionally bind the same resource, origin, tenant and epoch, the checked predicate/version, an authoritative intermediate state change, and the use's accepted stale basis. The check → intermediate change → use ordering must be strict under a verified common clock domain. Without all of these, no TOCTOU candidate.

This is a deliberately narrow supported subset, not a general claim that parent/child operations are always security checks.

### 14.5 G3 — version and epoch semantics

**Recommended resolution:** reuse Stage B's typed sequence/epoch discipline. Require explicit resource, observed tenant, epoch and version roles. For ordered comparisons, accept only bounded integers with a declared numeric domain/scale or a finite profile-declared ordinal enum, plus a positively observed authoritative sequence. Require exact type and namespace equality; never coerce.

Opaque ETags/version tokens may be compared for exact equality only. They cannot be lexically ordered, hashed into a public ordering surrogate or treated as newer/older without a separate authoritative sequence. A Stale State candidate therefore needs an older expected version plus independent evidence of a newer version in the same epoch and proof that the mutation was accepted under the stale precondition. A cache/replica disagreement or rejected conditional request is not a stale-write candidate.

Conflicting State Transition does not require a temporal order, but it does require the same exact resource, observed tenant, epoch and base version, plus a finite profile declaration that the two observed outcomes are mutually exclusive.

### 14.6 G4 — completeness and counterevidence

**Recommended resolution:** preserve Stage C's conservative membership/group-taint pattern, but do not inherit its `unknown_interval` exception for time-dependent rules. Temporal candidates require valid, complete timing evidence and G0 clock-domain proof for every relevant event. If any relevant member could be missing, duplicated, truncated, privacy-blocked or unbound, the affected group is indeterminate.

Use `confidence="contested"` with both supporting and contradicting evidence only when every mandatory candidate premise remains positively established and the conflict concerns the interpretation/finality of an effect. If counterevidence refutes a mandatory premise or makes it unresolvable, suppress the candidate and return `indeterminate`. Unknown counterevidence is never absence-of-counterevidence proof; the analyzer must not claim exhaustive search.

Non-temporal Conflicting State Transition may still be evaluated when its own operands and membership are positively complete, even if clock-domain evidence is unknown. Its output must retain unknown temporal order.

### 14.7 G5 — exact master budget envelope

Stage D must implement the master contract §11 defaults and hard ceilings below, subject to lower benchmark-justified defaults. These are aggregate run limits, not per-profile allowances:

| Resource | Default | Hard ceiling |
| --- | ---: | ---: |
| Profiles | 1 | 4 |
| Rules per profile | 16 | 64 |
| Events | 1,000 | 10,000 |
| Rule evaluations | 16,000 | 100,000 |
| State/pair comparisons | 8,000 | 64,000 |
| Active intervals per partition | 32 | 128 |
| Candidates | 256 | 2,048 |
| Evidence references, including counterevidence | 2,048 | 16,384 |
| Diagnostics | 64 | 512 |
| Transient-key bytes total / per value | 262,144 / 128 | 2,097,152 / 512 |
| Profile input bytes before parsing | 16 KiB | 64 KiB |
| Operand extraction attempts | 8,000 | 64,000 |
| Resolver source bytes inspected, including repeated passes | 4 MiB | 32 MiB |

Before `_own_run`, reserve the Foundation/upstream cost and Stage D's own worst-case visits, interval-index insertions, active-set comparisons, resolver reads, evidence and output slots against the shared aggregate budget. Use a Stage D-specific reservation model; do not copy Stage C's `n * (1 + 12 * profiles)` visit formula or its `StageBReservation` constants. Charge before allocation, parsing, insertion, comparison and publication. Use a deterministic bounded sweep; never materialize all pairs and truncate afterwards. A budget gap suppresses affected evaluations/candidates atomically and marks the result partial.

### 14.8 G6 — source allowlist and API compatibility

The current Stage D allowlist deliberately excludes the HAR adapter/model. That remains correct for this phase, but it means G0 cannot be fixed inside the existing allowlist. If full temporal candidate support is required, stop and approve a separate source-provenance extension first; only then revise the allowlist to include the narrowly required adapter/model/contract/tests. No Core/HAR source changes are authorized by this review.

**Output-contract discrepancy to resolve before coding:** master contract §9 describes a shared `StatefulSecurityAnalysis` / `StatefulSecurityCandidate` family with a union of invariant, idempotency and Stage D candidate kinds. The accepted Stage C public implementation instead exposes `IdempotencyAnalysis`. Do not silently refactor A–C or silently diverge further. Recommended default is a Stage D-specific `ConcurrencyAnalysis` mirroring Stage C's immutable, bounded, proof-linked shape, with a documented mapping to §9's common semantic fields; if a literally unified public model is required, that is a separate compatibility/refactoring decision and must be added to the allowlist explicitly.

### 14.9 Impact on acceptance and implementation order

- With the current baseline, the non-temporal Conflicting State Transition rule is the only Stage D rule that can potentially emit candidates without resolving G0.
- Race Condition requires G0 plus G1 and the typed invariant/base-version binding.
- Stale State requires G0 plus G1/G3 and an accepted stale mutation; cache-only or rejected requests remain non-candidates.
- TOCTOU requires G0 plus G1/G2/G3 and a positively linked check/use with an intervening authoritative mutation.
- Therefore, implementing only Conflicting State Transition is a partial Stage D, not completion of PHASE 14.3.4 and not acceptance of master scenarios 8–10.
- Full Stage D DoD is blocked until a verifiable clock-domain provenance source is approved and available to the public analysis path.

**Review conclusion:** G1, G3, G4 and G5 have implementable conservative resolutions within the existing architecture. G2 is implementable only as the narrow explicit parent/child check/use subset above. G0 is a hard prerequisite for temporal candidates. G6 requires an explicit API compatibility decision and a separate source-contract scope if G0 is to be resolved.

**User decision required:** approve a separate clock-domain provenance prerequisite before full Stage D, or explicitly choose a partial Stage D limited to non-temporal Conflicting State Transition while all time-dependent rules abstain. The recommended choice is to solve G0 first; do not weaken the master contract to make timestamps appear more trustworthy than the source proves.


## 14.10 PHASE 14.3.4a prerequisite

The user approved a Burp Proxy-only signed-sidecar prototype before Stage D implementation. See [PHASE 14.3.4a — Clock Domain Provenance Scope](PHASE_14_3_4A_CLOCK_DOMAIN_PROVENANCE_SCOPE.md) and [prototype report](reports/PHASE_14_3_4A_CLOCK_DOMAIN_PROVENANCE.md).

The Python Ed25519 verifier and separate Montoya Java extension have been implemented and built. Synthetic Java-to-Python signature verification and HAR import with Base64 request/response bodies pass; the full Python suite is 1207 passed. The extension has not yet been loaded into a running Burp installation, and its provenance is not integrated into Stage D.

The profile is strictly `strict_order_only`; callback-envelope overlap cannot prove Race Condition. The default profile allowlist remains empty. G0 is **not closed for real Burp traffic**. Ordinary HAR without a trusted sidecar remains temporally unknown. Master §7, Core models, existing HAR import behavior and Stage D analyzers remain unchanged.

## 14.11 Runtime hardening update

Revision 0.1.1 of the Proxy-only producer and explicit CLI HAR budget passed synthetic regression tests. First actual Burp export verified integrity and imported successfully with an explicit budget, but remained partial and temporally unknown. A second controlled runtime test is required. No Stage D integration or robust overlap claim is authorized.
