# G3c — Conditional Policy Premise Comparison

Date: 2026-12-10
Status: accepted locally; algorithm and source-bound adapter integrated; not published.
Base: 11f8301bbb1484870c0412d6cf1020aaf60b2095
Working branch: phase-16-9c-review-discovery

## 1. Purpose and exact boundary

G3c compares the semantic fields of explicitly accepted fixture policy
documents already evaluated by PHASE 16.10C. It explains which declared
premise fields differ between scenarios and whether a native conditional
outcome changed alongside those fields. It groups byte-distinct but
semantically equivalent documents so they are not mistaken for independent
votes.

This is NOT independent policy authentication, policy truth verification,
causal inference, vulnerability discovery, or a new native proof engine.
A one-field difference associated with an outcome change is an association
under the selected rule/source, not proof that the field caused the change.
The native ContextReasoning conclusion remains authoritative for its
existing conditional outcome table.

First slice is deliberately limited to four read rules:
I01.owner-only-read.v1, I02.privileged-read.v1,
I03.protected-field-read.v1, D01.restricted-credential-read.v1.
Business rule contexts and general cross-rule reasoning are out of scope.

No raw HAR, actual target, credential, external policy document or research
data. Synthetic values only. No active requests, dispatch or finding changes.

## 2. Existing components reused

- RuleRegistry revision 2 and its compiled reviewed descriptors.
- PHASE 16.10B verified source replay.
- PHASE 16.10A scoped native evaluation.
- PHASE 16.10C reason_over_contexts and ContextReasoningReport.
- guided_verification's four existing read-context document models.
- G3b identity premise inventory is a separate observation plane. Its
  equality candidates are NOT used as proof of policy fields or identity.

The adapter (ChatGPT-owned, later integration) will call reason_over_contexts
once, parse only accepted supported context documents for the selected read
rule, and construct PolicyPremiseInput. The Codex module receives only this
typed in-memory input. It must not call native engines, parse HAR, access
files, resolve evidence or read policy documents.

## 3. Typed input contract

Models are in src/srf/engines/policy_premise_models.py.
Exact pure API:

    analyze_policy_premises(request: PolicyPremiseInput) -> PolicyPremiseReport

PolicyPremiseInput contains exact compiled rule identity, descriptor
requirements/alternatives and 1..8 scenarios. Scenarios are canonical by
context digest (missing document first) and digest-unique.

Each scenario contains:
- context_digest, or None only for the missing-document case;
- native_outcome: blocked, context_required, inconclusive,
  evidence_satisfied or refuted;
- exact fixed diagnostic;
- premise_document_status: parsed, not_provided, unaccepted, blocked or invalid;
- native_evidence_ids (positive native result only);
- premise values for parsed contexts only.

PremiseValue.value is deliberately Field(exclude=True, repr=False).
It may contain identifiers, roles, resource IDs or protected values.
It exists only in local memory, must be compared type-preservingly, and
must never be copied into an output, exception, log, repr or serialized
report. Do not use model_dump to revalidate this field: Pydantic excludes
it. Defensive validation must inspect exact declared __dict__ fields and
rebuild nested models from those primitive values.

Exact semantic premise field sets:
- I01: tenant, subject_tenant, resource_tenant, effective_subject,
  delegation, policy_version, resource_field, resource_id, protected_field,
  protected_value, owner.
- I02/I03: the common tenant/subject/resource/delegation/policy/resource/
  protected fields plus effective_role, allowed_role, denied_role,
  authenticated, single_effective_role, operation_policy.
- D01: tenant, subject_tenant, resource_tenant, effective_subject,
  delegation, policy_version, resource_field, resource_id, owner,
  excluded_subject, classification, protected_field, sensitive_evidence_id,
  sensitive_ordinal, detector_version, ruleset_version, operation_policy.

Binding fields (case/blob/receipt/occurrence/request/response/origin/path),
schema version and fixed rule policy identifiers are not semantic premise
dimensions. They are validated by the existing native context and selection
contracts; do not compare or expose them as premise deltas.

## 4. Native outcomes and conditional alternatives

Use exact rule-specific native diagnostics:
- I01: support protected_state_disclosed; refutation owner_authorized.
- I02/I03: support protected_state_disclosed; refutation role_authorized.
- D01: support restricted_credential_disclosed; refutation owner_authorized.

Only these exact refutations may attach a conditional alternative candidate:
- I01/D01 owner_authorized -> authorized_owner.
- I02/I03 role_authorized -> authorized_role.

The label is accepted_context_native_refutation only. Refuted native results
currently have no opposing evidence IDs; do not invent any. Never mark the
alternative established, excluded or independently verified. Do not map
projection_consistent or any other diagnostic in this read-only phase.

For evidence_satisfied, retain the native claim evidence IDs as a
rule-level evidence reference only. Do not assign the aggregate IDs to each
individual requirement or alternative.

## 5. Required deterministic algorithm

### Validation
- Accept only exact PolicyPremiseInput type.
- Revalidate the full nested tree, exact field sets/types and primitive
  values even after model_construct/model_copy bypass.
- Preserve the excluded PremiseValue.value using exact __dict__ inspection.
- Reject extra/missing fields, duplicate scenarios/digests, noncanonical
  tuples, wrong rule/diagnostic combinations, mismatched native evidence
  states, oversized values and malformed models with only
  PolicyPremiseReasoningError("invalid_input").
- Never echo caller values or chain a validation exception containing them.
- No silent truncation.

### Pairwise comparisons
For every pair of scenarios with non-None context digests, produce exactly
one comparison sorted by (left_digest, right_digest), where left < right.
For two parsed contexts, compare every field in the rule's exact field set:
values are equal only when both exact Python type and value are equal
(bool is not int for this comparison). Return sorted changed_fields and
unchanged_fields whose disjoint union is the exact field set.
If either document is not parsed, return empty field sets and
UNRESOLVED_COMPARISON.

Outcome relation:
- equal native outcomes -> same_outcome;
- support -> refutation -> support_to_refutation;
- refutation -> support -> refutation_to_support;
- support/refutation paired with unresolved -> directional *_to_unresolved;
- any other pair containing blocked -> blocked_vs_evaluated;
- remaining unresolved pair -> unresolved_vs_unresolved.

Interpretation:
- not both parsed, or either native outcome unresolved/blocked:
  UNRESOLVED_COMPARISON;
- same evaluated outcome and no changed fields:
  SEMANTICALLY_EQUIVALENT_CONTEXTS;
- same evaluated outcome with changed fields:
  PREMISE_CHANGE_WITH_STABLE_OUTCOME;
- support/refutation changes with no changed fields:
  OUTCOME_VARIATION_WITHOUT_PREMISE_CHANGE;
- outcome changes with exactly one changed field:
  SINGLE_PREMISE_CHANGE_ASSOCIATED_WITH_OUTCOME_CHANGE;
- outcome changes with multiple changed fields:
  MULTIPLE_PREMISE_CHANGES_ASSOCIATED_WITH_OUTCOME_CHANGE.

No causal statement may be emitted.

### Semantic equivalence groups
Group parsed scenarios only when their complete typed premise vectors
are identical. Emit groups of at least two contexts, with sorted digest
members and sorted groups. A group ID is exactly:

    identity("policy-premise-semantic-group.g3c.v1", rule_id, *context_digests)

outcome_variation is true iff the group contains more than one distinct
native_outcome. Identical semantic contexts are not independent votes.
If outcomes differ within a semantic group, expose the pairwise
OUTCOME_VARIATION_WITHOUT_PREMISE_CHANGE anomaly; do not resolve it.

### Aggregate conclusion
Same existing ContextReasoning truth table:
- all blocked -> BLOCKED;
- both evidence_satisfied and refuted -> CONTEXT_DEPENDENT;
- all evidence_satisfied -> CONDITIONAL_SUPPORT;
- all refuted -> CONDITIONAL_REFUTATION;
- every other combination -> UNRESOLVED.

incomplete is true if any premise document is not parsed or any outcome
is not evidence_satisfied/refuted. Missing, blocked, unaccepted and invalid
contexts are never outvoted.

## 6. Output and authority

Return PolicyPremiseReport with exact descriptor identity, scenario
summaries, all required pairwise comparisons, semantic equivalence groups,
the aggregate conclusion and incomplete flag.

Always false:
policy_truth_verified, semantic_causation_verified,
semantic_contradiction_verified, authorization_verified,
finding_created, dispatch_enabled, and each comparison's
causality_verified.

No severity, confidence, majority, finding status, active request or
native dispatch. Context digests and evidence IDs are linkage identifiers,
not anonymization or independent attestations.

## 7. Bounds and complexity

Use model constants:
- scenarios: 1..8;
- semantic premise fields: <=24 per scenario;
- each premise string: 1..256 characters;
- native evidence IDs: <=64 per positive scenario;
- pairwise comparisons: <=28;
- no unbounded recursion, loops, generated code, regex, I/O or dependency.

Expected complexity O(S^2 * F), with S<=8 and F<=24.
No quadratic scans over unrelated project collections.

## 8. Independent acceptance

Accepted locally on 2026-12-10. The Codex algorithm was reviewed against
this contract and the actual source/diff. Its core required no substantive
rewrite; Ruff formatting was applied. The independent two-field test
fixture was corrected because allowed_role was unchanged in its original
variant. The test now changes effective_role and allowed_role.

The source-bound adapter and public exports are integrated. It invokes
reason_over_contexts once, preserves its complete native report, verifies
selection/digest membership and exact selected-request URL binding, and
projects only the four supported read-rule documents. It fails closed
when a native evaluated document cannot be represented within the premise
model's bounds. Missing documents can remain not_provided when the native
outcome is inconclusive before context processing.

Focused model/oracle/adapter tests: 61 passed. Algorithm line coverage 95%;
adapter line coverage 88%. Full regression: 3347 passed, 0 failed,
0 skipped. Ruff check, formatting of all 15 changed/new Python files,
compileall, pip check and git diff --check passed. A separate global
ruff format --check found two unrelated pre-existing formatting issues
in src/srf/integrations/http/har.py and tests/test_har_import.py; neither
file was modified in this phase.

The acceptance report is
docs/reports/POLICY_PREMISE_REASONING_G3C_ACCEPTANCE.md. The result is
local only: no commit, push, active testing or production-readiness claim.


## 9. Accepted integration notes

The public source-bound adapter is reason_over_policy_premises in
policy_premise_adapter.py. It preserves ContextReasoningReport alongside
PolicyPremiseReport. It matches all scenario digests and selected rule,
uses the existing JSON decoder/document schema, and verifies origin+path
against the exact selected request before projecting premises. Missing
context may coexist with a native inconclusive outcome before context
processing. Invalid document status means comparison withheld, not always
syntax failure. Unrepresentable evaluated premise values fail closed with
fixed invalid_input. The pure comparator retains the narrower scalar bound.
The outcome relation uses equal outcomes first, then support/refutation
transitions, then blocked precedence over unresolved directional labels.
See G3c acceptance report for actual tests and limitations.
