# PHASE 16.8B - Pure Evidence Requirement Assessment Algorithm

Date: 2026-12-10
Status: pure evaluator implemented and independently accepted; trusted registry adapter remains pending.

## 1. Ownership

Codex implements only src/srf/knowledge/rule_evidence.py at Extra High reasoning effort. It may read AGENTS.md, this contract, src/srf/knowledge/rule_evidence_models.py, src/srf/knowledge/rule_registry.py and the existing tests. It must not edit tests, models, registry, adapters, docs, configuration or any other file. No commits or pushes.

ChatGPT owns the API/model design, all tests, source review, registry trust adapter, integration, static checks, full regression, documentation, checkpoint and authorized GitHub release. Codex does not accept its own work. If a defect is found, issue a narrow corrective prompt. Synthetic data only. No HAR, private captures, credentials, real target details, network, filesystem access in the algorithm, active requests or expanded sandbox permissions.

## 2. Scope and non-goals

Implement one deterministic, pure, bounded evaluator of already-normalized requirement/alternative assertions. It decides whether the declared requirements and alternatives are sufficiently assessed to enter a separate native review.

It does NOT:
- parse HTTP/HAR, infer authorization, determine business policy, classify raw evidence, verify evidence provenance or authenticate a source;
- create, promote, confirm or refute a Finding;
- call, dispatch or authorize any native decision engine;
- establish that a target is safe or vulnerable;
- infer missing assertions, temporal relations, cross-account identity or backend effects;
- perform file, database, network, process, clock, random or environment I/O.

The state fields are normalized outputs from a future trusted local adapter. The pure evaluator does not independently prove those states. Its EvidenceBinding equality check is defense in depth, not a substitute for adapter provenance validation.

## 3. Existing model/API contract

Models are already authored in src/srf/knowledge/rule_evidence_models.py; do not redefine or change them.

The seven compiled built-in descriptors currently use descriptor revision 2; native implementation IDs retain their v1 suffix. Tests use synthetic identities.\n\nExact public signature:

    def evaluate_rule_evidence(request: RuleEvidenceInput) -> RuleEvidenceAssessment:
        ...

Accept only type(request) is RuleEvidenceInput; otherwise raise RuleEvidenceError("invalid_input"). Never echo input values in exceptions.

### RuleEvidenceSpec

- rule_id, positive revision, descriptor_digest
- non-empty requirements and alternatives are required for readiness; empty tuples are accepted by the model so the evaluator can return UNSUPPORTED.
- post_readiness_gates are copied unchanged to the result and never evaluated by this algorithm. In particular, explicit_analyst_assessment is a post-readiness human gate, not a prerequisite for readiness.

The registry Requirement and Alternative Literal vocabularies are closed. Native IDs are defined by NativeId in rule_registry.py. Unsupported IDs/specifications must return UNSUPPORTED.

### EvidenceBinding

Exact tuple of opaque SHA-256 identities: case_id, scope_id, context_digest. Every assertion must match the request binding exactly. A mismatch never contributes supporting or blocking evidence; report only a context_mismatch link with empty evidence IDs.

### RequirementAssertion

- code: requirement
- state: satisfied, unsatisfied, unknown, conflicting
- exact binding
- opaque evidence_ids

satisfied and unsatisfied require at least one evidence ID. unknown and conflicting may have zero or more.

### AlternativeAssertion

- code: alternative
- state: excluded, possible, established, unknown, conflicting
- exact binding
- opaque evidence_ids

excluded, possible and established require at least one evidence ID. unknown and conflicting may have zero or more.

All input/output fields are strict frozen DomainModel types. No raw evidence values are permitted.

## 4. Limits

Use the constants from rule_evidence_models.py:
- at most 32 required assertions/requirement codes;
- at most 16 alternative assertions/alternative codes;
- at most 32 evidence references per assertion;
- no unbounded recursion, loops, generated code, regex, I/O or external dependencies.

Reject unsupported or malformed inputs conservatively. Never silently truncate.

## 5. Exact truth table

Evaluate every declared requirement and alternative. Each code may have at most one assertion. Input order must not affect output.

### Required assertions

| Input condition | Classification |
|---|---|
| no assertion for a required code | missing prerequisite; NOT_READY unless another unresolved condition has higher precedence |
| satisfied with evidence IDs and matching binding | supporting evidence |
| unsatisfied with evidence IDs and matching binding | blocking evidence; NOT_READY |
| unknown | unresolved; UNKNOWN |
| conflicting | unresolved; UNKNOWN |
| binding mismatch | unresolved context mismatch; UNKNOWN; exclude all supplied IDs |

### Alternative assertions

| Input condition | Classification |
|---|---|
| no assertion for a declared alternative | unresolved alternative; UNKNOWN |
| excluded with evidence IDs and matching binding | supporting evidence |
| established with evidence IDs and matching binding | blocking explanation; NOT_READY |
| possible with evidence IDs and matching binding | unresolved; UNKNOWN |
| unknown | unresolved; UNKNOWN |
| conflicting | unresolved; UNKNOWN |
| binding mismatch | unresolved context mismatch; UNKNOWN; exclude all supplied IDs |

### Unsupported input/specification

Return UNSUPPORTED with fixed diagnostics and no evidence links when any of these occurs:
- unsupported native rule_id;
- empty requirement set or empty alternative set;
- duplicate codes in the specification;
- duplicate assertion code (even if byte-for-byte identical);
- assertion code not declared by the specification;
- malformed nested object/type or exceeded bound that reaches the function.

Unknown vocabulary is rejected by strict model validation before function entry; do not broaden it.

Defensive boundary for Pydantic model_construct() or other validator-bypassing construction: the evaluator must revalidate exact model types and field values before using them. Malformed models raise only RuleEvidenceError("invalid_input"). Ordinary evaluator collection/evidence limits that can be represented in the output return UNSUPPORTED with LIMIT_REACHED. The special post_readiness_gates case above its declared 32-item bound raises invalid_input: the output contract requires preserving that tuple unchanged, while RuleEvidenceAssessment has the same 32-item bound, so no valid assessment can represent it without truncation or weakening the output model.

### Result precedence

1. Any unsupported condition -> UNSUPPORTED.
2. Otherwise, any context mismatch, unresolved/conflicting/unknown requirement, possible/unknown/conflicting/missing alternative -> UNKNOWN.
3. Otherwise, any missing or verified-unsatisfied requirement, or any established alternative -> NOT_READY.
4. Only when every required assertion is satisfied and every declared alternative is excluded -> READY_FOR_NATIVE_REVIEW.

Unknown/unresolved evidence takes precedence over known blockers. Do not turn uncertainty into NOT_READY or READY.

NOT_READY means only that this evidence package cannot proceed to native review; it is not a negative vulnerability verdict, proof of safety, or a refutation. UNKNOWN means unresolved or conflicting evidence. READY_FOR_NATIVE_REVIEW is readiness only, not a finding or analyst confirmation. No other state may be mapped to a vulnerability verdict.

## 6. Output requirements

Return the exact RuleEvidenceAssessment model:
- preserve rule_id, revision, descriptor_digest, binding;
- set status and fixed diagnostics;
- supporting_evidence: only matching-binding satisfied requirements and excluded alternatives;
- blocking_evidence: only matching-binding unsatisfied requirements and established alternatives;
- unresolved_evidence: matching-binding unresolved states; for mismatched binding use state context_mismatch and empty evidence_ids;
- sorted missing_requirements and missing_alternatives;
- copy post_readiness_gates unchanged;
- finding_created and dispatch_enabled must remain False.

Determinism:
- sort diagnostics lexicographically and deduplicate them;
- sort all evidence links by (kind, code, state, evidence_ids);
- sort missing code tuples;
- return only READY_FOR_NATIVE_REVIEW as the sole diagnostic for a ready result;
- never include raw assertion objects, source strings, payloads, exception text or arbitrary user input.

Diagnostics are exactly the Literal values in RuleEvidenceDiagnostic; do not invent new codes:
READY_FOR_NATIVE_REVIEW, REQUIRED_ASSERTION_MISSING, REQUIRED_ASSERTION_UNSATISFIED, REQUIRED_ASSERTION_UNRESOLVED, ALTERNATIVE_ASSERTION_MISSING, ALTERNATIVE_POSSIBLE, ALTERNATIVE_ASSERTION_UNRESOLVED, ALTERNATIVE_ESTABLISHED, CONTEXT_MISMATCH, DUPLICATE_ASSERTION, ASSERTION_OUTSIDE_SPEC, EMPTY_REQUIREMENTS, EMPTY_ALTERNATIVES, UNSUPPORTED_RULE_SPEC, LIMIT_REACHED.

## 7. Required independent acceptance

ChatGPT-authored tests/test_rule_evidence.py already encodes the initial truth table and adversarial cases. Do not edit or weaken it. ChatGPT will extend tests after review to include the full Cartesian state combinations and native registry adapter.

Codex must implement only the pure module. Before acceptance, ChatGPT will independently verify:
- exhaustive truth table and precedence;
- missing, duplicate, extra and conflicting assertions;
- case/scope/context mismatch and zero contribution of foreign evidence;
- empty/duplicate/unsupported rule specs and unknown native IDs;
- deterministic output under input permutations;
- evidence references required for verified states;
- exact type checks and fixed errors without echoing inputs;
- no I/O, native imports/dispatch, Finding creation, network, clock or subprocess;
- finding_created is False and dispatch_enabled is False for every status.

No detection-accuracy, precision/recall, production coverage or superiority claim follows from passing unit tests.

## 8. Next integration boundary

After Codex supplies the pure algorithm, ChatGPT implements a separate trusted adapter. It must resolve the exact (rule_id, revision, digest) from the local RuleRegistry, compare against the compiled built-in descriptor, require compiled_native_catalog, reviewed_builtin, exact native_rule_id, existing_evidence_gate and dispatch_enabled=False, and reject imported metadata-only records. It then projects the immutable descriptor into RuleEvidenceSpec and accepts only locally verified, case/scope/context-bound assertions. This registry trust check is not implemented by Codex and must not be bypassed by constructing a RuleEvidenceSpec directly.

Native decision engines remain unchanged and authoritative. Explicit analyst assessment stays a separate later step. No automatic dispatch or finding promotion is introduced in 16.8B.


## 9. Independent acceptance record (2026-12-10)

Codex changed only src/srf/knowledge/rule_evidence.py as requested. ChatGPT independently reviewed the implementation, corrected the test's stale revision expectation (built-in descriptor revision is 2), added Pydantic model_construct bypass cases, fixed Ruff formatting/import issues, and exported the evaluator and fixed error from the public knowledge package.

Special bound clarification: post_readiness_gates must be copied unchanged and the output model has the same 32-item bound as the input spec. If a caller bypasses Pydantic and injects more than 32 gates, the evaluator raises only RuleEvidenceError("invalid_input") because no valid output can preserve the oversized tuple. Other evaluator collection/evidence limits that can be represented in RuleEvidenceAssessment return UNSUPPORTED with LIMIT_REACHED.

Independent results: 49 focused tests passed; rule_evidence.py line coverage 122/122 (100%); full project regression 2320 passed, 0 failed, 0 skipped in 36.43 seconds. Ruff, format check, compileall and pip check passed. The full regression includes the focused tests. No new dependencies, target traffic, HAR, private captures, network access or native engine dispatch.

Acceptance is limited to the pure deterministic readiness algorithm. It does not authenticate evidence provenance, bind assertions to an actual registry record, evaluate vulnerability predicates, create Findings or prove detection accuracy. The separate compiled rule identity adapter is implemented in PHASE 16.8C. Evidence provenance and authorized-scope binding remain separate and unimplemented.


## 10. PHASE 16.8C integration note

evaluate_registered_rule_evidence() now resolves exact compiled built-in rule metadata and rejects imported or mutated records. It does not validate evidence-reference membership or scope authority. See docs/specs/PHASE_16_8C_TRUSTED_RULE_ADAPTER.md. Direct callers of the pure evaluator remain responsible for supplying normalized assertions from a trusted upstream source.
