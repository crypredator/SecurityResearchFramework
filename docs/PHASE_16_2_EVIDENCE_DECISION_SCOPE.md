# PHASE 16.2 - Evidence Correlation and Security Decision Foundation

Date: 2026-12-07. Published baseline: a033dba497263e5b29e710b1304211bfecec6e7d (1303 passing tests at the last acceptance). Status: architecture scope prepared; implementation and acceptance pending.

## Product correction

The original PRODUCT_STRATEGY, REQUIREMENTS, ROADMAP, CORE_OBSERVATION_MODEL and VULNERABILITY_COVERAGE_MATRIX define a local-first post-capture platform with LEVEL 1 passive analysis, LEVEL 2 guided offline verification and separately authorized LEVEL 3 active verification. Confirmed Vulnerabilities require applicable policy, evidence of violation and impact, alternative explanations and an explicit analyst assessment. LEVEL 3 is not a prerequisite for the first offline vertical slice and is not authorized by this scope.

PHASE 16.1 is a GUI foundation, not product completion. Preserve existing Core, analyzers, pipeline, GUI and their contracts. Do not equate 1303 tests, counts, or stage completion with vulnerability detection accuracy.

## Requirements traceability

| Original requirement | Implemented baseline | Gap / acceptance gate |
|---|---|---|
| Reliable HTTP import and source identity | Core and HAR adapter | Existing regression and real capture smoke tests; other adapters pending |
| HTTP/API observation and semantic distinctions | Inventory, semantic, identity hints, sensitive data | Observations are not access decisions |
| Context and business correlation | Stateful, workflow, coverage, invariants, idempotency, limited concurrency | Explicit rules; ownership, ACL, policy and effective subject not established generally |
| I01 BOLA/IDOR | Identity hints only | First bounded policy/evidence decision vertical slice, below |
| I02/I03/I04 and D01 | Limited input/response/identity/sensitive evidence | Separate class-specific policy and effect evidence needed |
| B03/B04 and stateful rules | Explicit profile-driven candidates | Materialization and class-specific impact, not automatic promotion |
| Evidence Correlation | Core Evidence, Observation, Claim; source binding in analyzers | Missing engine for scoped fact-to-claim materialization |
| Findings and Reporting | Core Finding and AnalystAssessment, link validation | Missing decision workflow, safe export and reproducible report |
| Protocol and infrastructure | HAR metadata only | Specialized protocol, intermediary and cache evidence deferred |
| Guided verification | No integrated workflow | Identify missing evidence; ingest additional local sources and re-evaluate |
| Controlled active verification | Disabled, no executor | Separate future authorization and scope contract, not part of this phase |
| Desktop workflow | HAR import and Dashboard | Evidence, decisions, profiles and reports after first working vertical slice |
| Product accuracy | Synthetic unit tests and smoke measurements | Labelled positive/negative/inconclusive scenarios, precision/recall, false confirmations and effort measurement |

## First vertical slice: I01 controlled synthetic owner-only read

Implement a bounded offline evaluation of one already recorded HTTP GET exchange, in one case, one origin, one tenant and one declared protected object. The first implementation is limited to a controlled synthetic application with a known owner-only read policy, explicit absence of delegation and explicit owner-provided context accepted by the analyst. No network actions, replay, discovery, hidden endpoint enumeration, credential validation, automated exploitation or inference of effective identity from claims. Do not label arbitrary HAR traffic as vulnerable based on ID mismatch.

Inputs:
- One complete, structurally valid ImportResult with its exact blob/receipt binding, one selected canonical request/response pair and explicitly bound local origin/tenant/resource context. Partial input is inconclusive for this first subset; no weakening of existing analyzers.
- A bounded, versioned typed owner-context document from the controlled fixture, provided as original local bytes, with explicit capture blob/receipt and occurrence/message binding, owner and effective subject, resource identity, policy version, scope, absence of delegation and expected protected projection. Its authority must be explicitly accepted by the analyst; file hash establishes integrity/identity, not authenticity. A self-asserted request header, JWT claim, caller-supplied success boolean or a bare ID is not independent authority. No arbitrary trust in external precomputed verdicts.
- One exact response JSON member locator for resource identity and one exact response JSON member locator for a protected state value of that object (synthetic non-secret scalar). Require the documented policy to protect that state. Validate origin, operation, canonical request/response membership and exact resource/state equality to the accepted context; distinguish received data from request intent. The protected value is checked locally, not emitted. A 200 response or a matching ID alone is insufficient.
- Reuse SourceCoverage.v1, PrivacyPolicy.v1 and existing bounded exact locator resolver. Use resource_identity_comparison and state_comparison only for their declared semantics. Do not use privacy allow as authorization. Revalidate exact requests and typed policy, require positive coverage, unique matching locators, no ambiguity/contradiction, and use only values resolved in the same owned bounded evaluation. Public coverage records are not reusable authorization tokens. Do not broaden source types or change accepted contracts. If a necessary supported resolver interface cannot be reused without violating its contract, record blocker and stop, not an unsafe fallback.

Evaluation:
- Determine owner-only policy applicability and expected access from accepted context, not a supplied decision boolean. Require authoritative effective-subject/resource/owner/tenant binding for this exact exchange and explicit no delegation. Equality is exact typed comparison, no coercion.
- Positive protected-state delivery to a different effective subject where owner-only policy denies it -> evidence_satisfied, conditional on explicitly accepted owner context. Impact is disclosure of the specific protected state, not access to arbitrary other data or backend compromise.
- Authorized owner delivery -> refuted for this specific allegation and exchange only. Denied/empty/missing/truncated/mismatching response, unknown authority, wrong origin/tenant/resource, unknown delegation, conflict, failed budget or incomplete evidence -> inconclusive (or invalid_input/invalid_config as appropriate), never evidence_satisfied.
- No automatic Confirmed Vulnerability. A separate explicit analyst action with policy, exact evidence, rationale, verified impact and decision is required to create a Core AnalystAssessment and Confirmed Vulnerability. No promotion via flags, confidence scores or status codes. Retain alternative explanations and missing proof codes. A positive result can become a Potential Finding with traceable evidence.

Materialization:
- Register the accepted owner-context artifact separately using existing ResearchCase.register and record_occurrence, preserve raw-byte digest and distinct provenance, no overwriting the HAR receipt. Keep the original ImportResult immutable. Use a fresh derived ResearchCase with Core Evidence, direct Observation, inferred Claim and Potential Finding and validate its links. No invented source IDs; exact message IDs for HTTP observations, additional occurrence for independent context. Use deterministic versioned IDs for stable derived facts/candidates without hashing individual secret values. Do not overwrite or duplicate existing entities; fail closed on conflicts.
- Separate assessment action must consume a current validated decision and its exact claims/evidence, re-evaluate against owned inputs (or equivalent validated in-process binding); no acceptance of externally constructed evidence_satisfied objects. Use existing Core validators; do not bypass through model_construct/model_copy. Return new immutable case. Assessment is explicit, never manufactured by the engine.
- Local native objects may contain context and are not safe to export. Exclude native case, raw owner document, profiles, locators with unsafe names, identifiers and values from serialized summaries and logs. Fixed codes, counts and non-sensitive rule/version identifiers only. No raw HAR, PII, tokens or local paths.

Boundaries:
- Max 1000 input exchanges and existing normalized-input/preflight ceilings; owner document <= 16 KiB, one selected exchange, two exact source requests, one decision and bounded derived evidence/claim outputs. Use native source/coverage limits or lower. Explicit local comparison/resolver work caps; no retry or unbounded traversal. No aggregate CPU/RSS guarantee.
- Public API names proposed: evaluate_owner_only_read(import_result, *, context_bytes, accepted_context, requests, policy, options=None) and assess_owner_only_read(...). Exact typed inputs may be refined within this scope; acceptance must bind the owner artifact digest and the selected case, not a blanket Boolean. No new dependencies, Core/GUI/HAR/earlier analyzer modifications, persistence or network.
- Allowed implementation files: src/srf/engines/evidence_decision.py, src/srf/engines/_decision_models.py, src/srf/engines/__init__.py, ACTIVE_CHECKPOINT.md. Do not write tests or execute checks in Codex (strict implementation only). ChatGPT performs independent review, fixes, tests and acceptance. No commit/push in Codex.

## Acceptance (reviewer only)

Positive: controlled fixture A/B, known owner A, effective subject B, explicit owner-only policy and protected response state actually observed for that object -> evidence_satisfied; no confirmation before explicit assessment; after assessment one valid confirmed Finding linked to both sources. Negative: authorized owner, wrong object/tenant/origin, HTTP 200 without protected state, mismatched state, missing/ambiguous locator, duplicate JSON key, malformed/truncated response, unaccepted or mismatched context, stale/mismatched receipt, unknown delegation, forged decision, contradictory evidence, limits, and privacy marker checks. Reimport stability and deterministic safe projection. Network forbidden during tests. Verify Core link validation and no earlier regression. Measure the decision against labelled synthetic ground truth; distinguish evidence_satisfied from analyst-confirmed verdicts. Do not claim real-world accuracy from this small matrix.

## Revised development order

16.2 evidence/decision foundation and first I01 offline vertical slice; 16.3 additional authorization and data-exposure rules (I02/I03/D01, only after first proof); 16.4 business-logic finding materialization; 16.5 guided verification and additional local evidence workflow; 16.6 Findings/Evidence GUI and advanced profile usability. 17 optional controlled active verification separately scoped and authorized; 18 impact/reporting; 19 labelled practical benchmark; 20 packaging/release. Scope and phase labels are proposed project decisions, not completed features. Other matrix classes, protocol/infrastructure analysis and temporal rules remain explicit backlog, not silently deleted. Initial MVP release criteria are a reproducible offline workflow from imported evidence through a supported rule to a reviewed finding and sanitized report, plus measured accuracy on the declared supported classes, not blanket matrix coverage.

## Local acceptance clarifications (2026-12-07)

The implemented initial scope requires a fresh single-blob/single-receipt complete case with empty prior semantic collections, and an observed HTTP 200 response (other 2xx abstain). Four direct observations preserve separate request, resource member, protected member and owner document provenance; the conditional policy violation is an inferred claim. Separate explicit assessment re-evaluates owned inputs and returns a new immutable case with one finding of the same stable identity, now confirmed. The previous potential case remains unchanged. These restrictions are conservative subset decisions, not general ownership inference. 46 targeted / 1349 full tests passed; see reports/PHASE_16_2_EVIDENCE_DECISION.md. Publication pending.
