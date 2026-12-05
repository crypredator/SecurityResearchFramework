# PHASE 14.3.3 — Idempotency: implementation scope

**Status: Stage C implemented; final local checks passed; release authorized.**
**Published Stage B parent:** cb4452f2f9b1eba7d6a5187bf4e4c892904cadee.
**Baseline recheck (2026-12-05):** 1049 pytest passed (5.36 s), Ruff PASS; HEAD/main/origin/main and GitHub main matched; clean tree before preparation.

This is a narrow implementation scope derived from the approved PHASE 14.3 v1.0, especially sections 6, 8–12 and 14. It does not amend the master architecture or assert Stage C acceptance. Implementation will be performed directly by the assistant through the authorized local environment, without Codex. Simplicity is preferred only when it preserves security semantics, provenance, privacy and tests.

## 1. Scope and implementation blocks

C1. Immutable typed IdempotencyProfile, mapping validation, effective limits and safe semantic identity. Reuse the bounded configuration validation and canonical identity patterns of Stage B; no generic DSL.
C2. One owning Foundation run, exact positive coverage, operation/tenant/resource matching, request equivalence and robust TTL/window classification.
C3. Evaluate one-effect policy against canonical final effect identities, with explicit request-effect linkage, aliases/reversal checks, atomic candidates and proof-bearing verdicts.
C4. Integration, regression, bounded synthetic benchmark, local technical review and publication.

Prefer one public analyzer module and small private helpers only as needed. Candidate schema should reuse compatible Stage B concepts, without breaking published invariant models or duplicating the parser/privacy classifier. Do not refactor previous phases merely to share a few lines. No per-rule or per-pair upstream rerun. Keep explicit caller-supplied CoverageRequests in the MVP.

Suggested paths: src/srf/analyzers/idempotency.py, optional private profile helper, tests/test_idempotency.py, scripts/benchmark_idempotency.py and docs/reports/PHASE_14_3_3_IDEMPOTENCY.md. Exact decomposition is an implementation decision, not a file-count requirement.

## 2. C1: closed profile and trusted source boundary

Require explicit numeric profile/rule IDs and versions, exact mutation method and collection/operation/route semantics, namespaces for tenant, resource, idempotency key and effect, supported scalar mapping refs, nonempty declared request-equivalence fields, effect authority and finality semantics, alias/reversal semantics, TTL and time basis. No inferred defaults for semantic authority. Missing/unsupported observations yield indeterminate; malformed or prohibited configuration fails before dispatch.

Use immutable, bounded configuration snapshots and full structural equality with the owned Foundation bundle. Compute a versioned semantic identity over validated safe symbols, typed constants and normalized declarations (including all referenced workflow/lifecycle/privacy mappings). Do not use the Foundation numeric config ID alone. Do not hash arbitrary metadata or raw source values. Reject duplicate/ambiguous mappings, incompatible kinds/types/usages/namespaces, unsupported role reuse, invalid units, range/overflow and sensitive metadata without echo.

Reuse SourceCoverage.v1 usages without expanding them:
- idempotency_comparison: explicitly mapped unique request header, top-level request JSON scalar or structured request form parameter; string or supported integer for JSON only.
- effect_identity_comparison: top-level response JSON string or supported integer, exact canonical final record identity.
- resource_identity_comparison: separately mapped resource/tenant identifiers.
- state_comparison: compatible declared scalar JSON request/response semantics, finality, time and other guards. Use lifecycle observation linkage where required.
- Current integer policy requires sequence_number for non-state identity usages; other domains do not become permissible here. Preserve all name/value detector restrictions, original ordinals and completeness requirements. Idempotency-Key is not a blanket exception to privacy.

No cookies/JWT/session/bearer/trace IDs, arbitrary query/path-derived operands, raw form fallback, or external trusted bundles. Coverage must be current, complete, locator/usage-specific and owned by this invocation.

## 3. C2: same operation, retry and window

Treat mutation attempts as observations, not proof of backend execution. Require distinct occurrences and compatible exact method, declared route/operation, known origin, observed tenant, resource relation and separate cleared tenant/resource identities. Start with the narrow Stage B join: the same response JSON tenant member binds both workflow and lifecycle resource evidence; other joins abstain. Assumed or unknown tenant is insufficient. Resource identity is the target of the operation, not the identity of the created effect.

An operation declaration must distinguish endpoints/route forms, not only generic POST/PATCH categories. Reuse verified native route evidence. If baseline lacks an exact route-shape binding, abstain or propose the smallest tested native projection change; do not silently substitute collection equality or compare raw URL strings. MVP may restrict to an existing supported item-resource route with a positively verified route-shape contract. Collection-wide create operations, unsupported async linkage and arbitrary action routes remain out of scope until their source contracts are established.

Require equality of the typed key and all declared request-equivalence fields, with explicit semantics that the field set is sufficient for retry equivalence. Missing, partial, duplicated, conflicting or mismatched types abstain. Different positively observed request semantics under the same key are a distinct reuse observation, not proof of duplicate effect. A request without a key may record a supported repeat relation but cannot yield this candidate. No coercion or content-wide raw request hash.

TTL is explicit, bounded and in one declared unit (initially milliseconds). The window is half-open [start, start+TTL). Do not assume the first captured request is its start. The initial proposed supported source is an authoritative, profile-declared response record bound to the attempt, exposing a stable window identity/start and attempt-admission tick in the same explicitly declared clock domain. Use bounded typed integer ticks and explicit uncertainty limits; no implicit server-clock inference from HAR start/duration. If the source cannot positively establish those semantics, return indeterminate. Unknown TTL, incompatible clock, absent start, invalid range, ambiguity or overlap with a boundary are indeterminate. With conservative start bounds [Slo, Shi] and attempt bounds [Tlo, Thi], membership requires Tlo >= Shi and Thi < Slo+TTL. Both attempts must be proved in the same window, including compatible anchor/domain. A confirmed expiry or different window is not_applicable to that pair; expiry alone never establishes a second window anchor. Check overflow before arithmetic. No concurrency engine in C.

## 4. C3: two final effects, not two responses

A profile declares a one-effect-per-compatible-key-window policy. Require positive source evidence of an authoritative final business record for each attempt, canonical effect identity, terminal outcome, same effect namespace, and explicit semantics linking the record to the particular request. A same-exchange response or HTTP 200 alone does not establish a final effect. MVP requires an explicit mapped authoritative request-effect binding and finality; prove it with positively covered scalar operands/guards, not only response existence.

Canonical identity must mean a stable business effect record, not a response/request ID, URL, polling receipt or trace ID. Same canonical effect => consistent_with_observations for the observed pair, never exactly-once guarantee. Distinct canonical identities plus all required scope/window/retry/finality premises and a declared canonical identity/alias contract => candidate. Different aliases of one canonical effect are not independent effects. Unresolved aliases, pending/202, polling, incompatible terminal outcomes, cancellation/compensation/reversal or missing effect evidence must not produce a duplicate-final-effect candidate. Explicit positive counterevidence that refutes a required premise suppresses it; absence of observed reversal is not proof of no reversal. Restrict to explicit final record semantics and covered alias/reversal guards, abstain where those are unavailable. A complete authoritative one-effect observation refutes the two-effect hypothesis for its stated window.

A candidate is an offline hypothesis about observed business representations, not proof of duplicate backend writes or charges. Use limited confidence unless genuinely independent corroboration is established; retain known competing evidence or abstain when it removes a mandatory premise. Unsearched counterevidence stays unknown. No CVSS, severity, automatic Findings or active replay.

## 5. Output, privacy and budgets

Four verdicts: consistent_with_observations, candidate, indeterminate, not_applicable. Run status separate. Provide positive proof of every asserted relation, exact source roles, current receipt/blob/occurrence/message/selector/original ordinal, coverage proof references, operation/resource scope and window/effect basis. Use safe closed diagnostics. Link candidate evaluations to complete candidate proof, not a duplicated or truncated proof. Source-linked ID includes versioned semantic profile/rule configuration, candidate type idempotency and canonical evidence roles/IDs. Receipt is run provenance, not candidate identity. Reimport of identical blob must not create new effects or candidate IDs.

No raw keys, resource/effect/tenant values, request fields, time operands, URLs, profile secrets, or value fingerprints in output, IDs, logs, repr or exceptions. Keep private exact typed equality and indexes within one owning run; release references on all paths. No memory-zeroing claim.

Reuse Foundation comparison, transient, coverage, evidence, diagnostic and aggregate reservation budgets. Add only needed Stage C profile/evaluation/group/candidate caps (use master defaults/ceilings). Reserve before planning/indexing/sorting/expanding work; count semantic comparisons and bounded group visits. Group by verified scope, typed key, request semantics and confirmed window privately; use deterministic bounded representative comparisons, never materialize all pairs. State which comparisons were evaluated; do not imply exhaustive equivalence if truncated. Count actual suppressed candidates/proofs and unfinished evaluations; do not invent unenumerated pair counts. Atomic supporting and known contradicting evidence must fit together or suppress the candidate. A known coverage gap in a mandatory premise is not evidence of consistency. Proven independent local facts may survive partial runs only if their dependencies and losses are resolved.

## 6. C4: acceptance

Keep all 1049 published tests (including 77 Stage B and 88 Foundation). Add compact parametrized synthetic regressions for master rows 6, 7, 11, 16, 30–32 and applicable common rows 4–5, 12–15, 17–18, 20–27, 29, 36–40, 42:
- Same key/window and same canonical effect; two distinct final canonical effects; same effect with different aliases; pending/202 and repeated polls; missing key; changed semantic request; different exact route/method/resource/tenant/origin/namespace; unknown and assumed tenant; header/body tenant conflict.
- Unknown TTL/start/clock; confirmed expiry; same-window proof; half-open end equality; uncertainty straddling boundary; invalid/overflow tick; unknown alias/reversal/finality, compensation and refuted request-effect linkage.
- String/integer mismatch, duplicate keys and original ordinal gaps, incomplete bodies, shared payload conflict, forged coverage/configuration, sensitive values and metadata, stable repeated-import ID and changed semantic identity.
- Budget before second operand/comparison/indexing and atomic proof emission, dense group determinism, no network/DNS or Core mutation; privacy assertions over serialization/repr/errors/logs.

Benchmark 100/500/1000 synthetic exchanges, dense key/window group, and budget exhaustion. Include entire analysis orchestration, not import, plus separate tracemalloc pass; assert exact expected synthetic outcomes and report effective limits. Full pytest, targeted pytest, Ruff, scoped format, compileall, pip check, git diff check including new files, secret-pattern review and exact changeset required. No real capture, credentials or sensitive evidence in Git.

At each local checkpoint record actual completed code/tests and exact next operation; do not repeat baseline scans without reason. Final technical review must verify actual code, proofs and limitations. No publication until acceptance checks pass; release using normal push to main and verify SHA. No independent audit claim for self-reviewed code. No PHASE 14.3.4, active requests, persistent storage, UI, new dependencies or broad previous-phase rewrite in Stage C.

## 7. Next operation

Implement C1 typed profile and validation first, including closed mapping roles and safe semantic identity. Verify the proposed clock, route and final-record source bindings against native Foundation evidence before enabling any candidate path. If these contracts cannot be expressed safely in the current API, stop at an explicit blocker rather than weakening them.

Stage C is prepared, not implemented or accepted. Stage B remains the published code baseline. Real HAR compatibility, production accuracy and independent review remain open.

## 8. Implementation checkpoint (2026-12-05)

Stage C Idempotency implemented; local technical verification 1191 full / 142 targeted tests, all 1049 prior tests retained; Ruff, scoped format, compileall, pip check, diff check and seven synthetic workloads passed. Mixed 1000 exchanges (100 applicable, 1700 locators) 3.9293 s, peak Python bytes 35143317 excluding import. Fully applicable 500/1000 capacity workloads abstain because of existing coverage/request limits. Closed explicit profiles, exact locators, narrow item routes/tenant binding/authoritative relative clock/final record semantics, conservative group taint, complete shared proofs and atomic evidence limits. No author-independent review, actual HAR validation or measured production accuracy. Next separately scoped PHASE 14.3.4 Concurrency. [Final Stage C report](reports/PHASE_14_3_3_IDEMPOTENCY.md) supersedes preparation-only markers above. Release authorized; verify remote main. No Stage D implementation.
