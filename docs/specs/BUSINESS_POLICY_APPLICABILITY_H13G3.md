# H13g3 — Explicit business-policy applicability for H12 windows

Date: 2026-12-15. ChatGPT-owned bounded adapter and decision table.
Baseline: local HEAD 924aab57a237a583261c999a4a7013497aea40aa.
H12/H13g1/H13g2 focused baseline: 151 passed before this stage.
Alpha remains NO-GO.

## 1. Purpose and boundary

Evaluate whether an explicitly supplied, locally accepted business-policy
description allows or disallows the exact observed H12 transition or repeat
pattern. This is a separate conditional proposition. It must not alter H12
questions, native proof conditions, discovery, finding status, suppression,
verification scheduling or dispatch.

Supported H12 relations only:
- transition_outside_advertised_set
- repeated_equal_request_observed_increment

The policy description is caller-supplied and analyst-accepted. Its authority,
completeness and truth are not independently established. A declared
not-allowed result is not proof of an actual backend effect or vulnerability;
a declared allowed result must not suppress the original H12 question.

No active requests, credential use, execution, persistence or network access.
Synthetic HAR fixtures only. No time-based policy window: H12 supplies a
strictly ordered sequence of observations, not a verified common clock or
elapsed-time basis. Intervening reads may have effects and remain unverified.

## 2. Public API

New module: src/srf/engines/business_policy_applicability.py

Exports:
- AcceptedBusinessPolicy
- BusinessPolicyScenario
- BusinessPolicyWindowMember
- BusinessPolicyOutcome
- BusinessPolicyReport
- review_business_policy_applicability

Signature:
review_business_policy_applicability(
    source: ImportResult, *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    question_id: str,
    scenarios: tuple[BusinessPolicyScenario, ...] = (BusinessPolicyScenario(),),
) -> BusinessPolicyReport

The function must replay exact raw HAR bytes, require a complete import and
fully matched observed-request scope, rebuild ResearchReview, and select one
exact current H12 question from inventory.invariants.questions. Missing,
stale, unsupported or tampered selection is rejected before policy evaluation.
The source ResearchCase is never modified.

## 3. Exact H12 window binding

The policy document and report retain every ordered member in the selected
H12 window, each with:
- occurrence_id
- request_id
- response_id
- role: main or intervening

Derive the chronological order from H12's already accepted exporter bounds.
Require every selected member to exist, have its exact request/response pair,
have strict non-overlapping bounds, and belong to the exact H12 question.
Preserve main and intervening roles. Do not silently omit, merge, reorder or
substitute intervening observations. Maximum window size is 13 (five main
members plus at most eight intervening members).

The H12 target mutation is the penultimate main member. For transition
questions the main sequence is GET / PATCH-or-PUT / GET. For repeat questions
it is GET / POST / GET / POST / GET. Verify the selected mutation URL/method
and exact request-body SHA-256 from the replayed source. Both repeat mutation
bodies must remain byte-identical as already required by H12.

## 4. Accepted policy document

Internal strict JSON schema:
business-policy-window.h13g3.v1

Limits:
- UTF-8 JSON, 1..16384 bytes per document.
- Duplicate object keys rejected.
- Unknown fields, coercion and unsupported enum values rejected.
- At most eight independent scenarios.
- Each document binds exact AcceptedScope, H12 question_id, relation,
  target_occurrence_id, ordered full window members, mutation method, exact
  mutation URL and mutation_request_digest.
- operation_key and policy_version are bounded non-empty labels.
- policy_complete is an explicit boolean.
- subject_scope: operation_wide or per_authenticated_subject.
- resource_scope: exact_route_operation or exact_resource.
- temporal_basis is fixed to ordered_h12_members_only.

A complete document may be conditionally evaluated only for
subject_scope=operation_wide and resource_scope=exact_route_operation.
Per-subject scope is unresolved because same_authenticated_subject is
unverified. Exact-resource scope is unresolved because resource_identity is
unverified. Do not infer either from matching URL, payload or tenant labels.

### 4.1 Transition rule

Discriminated rule:
{kind: transition, allowed_transitions: [{from_state, to_state}, ...]}

- At most 64 unique exact string pairs; each value is non-empty printable
  text bounded to 64 characters. No normalization or case folding.
- Empty list is valid only when policy_complete=true and means no transition
  is declared allowed by this supplied policy.
- Reconstruct the exact observed (before_state, after_state) from the H12
  three-member source window; confirm mutation requested state equals after.
- Exact pair present in the complete list => DECLARED_ALLOWED.
- Exact pair absent from the complete list => DECLARED_NOT_ALLOWED.
- Missing/ambiguous state, mismatched rule kind or incomplete policy =>
  UNRESOLVED.

### 4.2 Repeat rule

Discriminated rule:
{kind: repeat, max_identical_mutations_per_window: 1..2}

H12 has exactly two byte-identical mutation submissions in this relation.
- Limit 2 => DECLARED_ALLOWED.
- Limit 1 => DECLARED_NOT_ALLOWED.
- Incomplete policy, mismatched rule kind or missing exact H12 evidence =>
  UNRESOLVED.

This is a declared submission entitlement for the exact sequence window,
not a claim that two backend effects occurred. Do not count observed ledger
deltas as verified commits or infer same actor/resource identity.

## 5. Acceptance and outcomes

AcceptedBusinessPolicy binds AcceptedScope, SHA-256 of exact document bytes
and literal authority analyst_accepted_business_policy_description.
A scenario without bytes is unresolved. A document without matching accepted
digest/scope is unresolved. Each scenario is independently evaluated.

Outcome statuses:
- DECLARED_ALLOWED
- DECLARED_NOT_ALLOWED
- UNRESOLVED

Aggregate conclusion:
- all allowed -> CONDITIONAL_ALLOWED
- all not allowed -> CONDITIONAL_NOT_ALLOWED
- both allowed and not allowed -> CONTEXT_DEPENDENT
- any other combination without opposed resolved outcomes -> UNRESOLVED

Fixed diagnostics only; never echo policy labels, state values, URLs, request
bodies, credentials or raw document content. Report may retain exact H12
member IDs, target method, target URL digest, mutation-body digest, submitted
document digests, fixed diagnostics and replay metadata.

## 6. Required unverified premises and fixed-false flags

Always preserve H12 unverified premises and alternatives. Add at least:
- accepted_policy_description_truth
- policy_authority
- same_authenticated_subject
- resource_identity
- backend_effect_and_causality
- capture_completeness
- intervening_event_noninterference
- clock_domain_and_elapsed_time
- actual_repeat_effect_count

The report must hard-code and validate False for:
policy_truth_verified, policy_authority_verified, subject_identity_verified,
resource_identity_verified, backend_effect_verified, causality_verified,
intervening_event_influence_verified, proof_sufficiency_verified,
native_proof_created, finding_created, suppression_allowed and
dispatch_enabled.

No new native proof, finding, suppression, scheduler, discovery registry,
GUI workflow or persisted migration in H13g3. The original H12 question
remains unchanged and visible regardless of policy outcome.

## 7. Frozen controls and acceptance

Pre-implementation fixture:
scripts/business_policy_h13g3_extension.json
SHA-256: a970077fa6712ce4d6196023cad6c588d76cd82e2ccd3f71ec5ca3b5f22e5bda

Fourteen frozen controls cover exact allowed/disallowed transitions, an
empty complete transition set, incomplete policy, subject/resource scope
abstention, repeat limits 1/2, interleaved windows with 1/8 intervening
members, opposed policy descriptions and missing policy context. Expected
labels are test-only and must never enter the production evaluator.

Independent tests must additionally cover:
- Fresh replay, scope mismatch, stale/foreign question and tampered members.
- Exact ordered-window binding; omitted, duplicated, reordered or replaced
  intervening occurrence/request/response member.
- Body digest and method/URL mismatch; repeated payload inequality.
- Transition exactness, duplicate pairs, invalid state values and limits.
- Repeat rule mismatch, bool-as-int, values outside 1..2 and type coercion.
- Duplicate JSON keys, extra keys, invalid UTF-8, document/scenario limits.
- Unaccepted or wrong-scope digest; accepted empty/missing documents.
- Opposed contexts, deterministic output, report tampering and source
  immutability.
- No network, no raw state/policy/body leakage and no authority escalation.

Acceptance gates: targeted H12/H13g1/H13g2 compatibility; new H13g3
Unit/Negative/Adversarial/Boundary tests; focused integration; full
configured regression; Ruff check/format, compileall, pip check and
git diff --check. Preserve all prior failures/skips and distinguish the
configured test environment from default Tk stability.

## 8. Ownership

This is bounded schema validation, exact evidence binding and a deterministic
decision table; no complex inference algorithm is required. ChatGPT owns
implementation, tests, integration, review and documentation. No Codex task.
