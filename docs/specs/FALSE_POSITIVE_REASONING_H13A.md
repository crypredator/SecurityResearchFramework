# H13a - Question-level evidence obligations (design)

Date: 2026-12-11. H12 accepted locally; Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
H1-H12 worktree is not published. Preserve all existing changes.

## Purpose and boundary

Discovery questions are not confirmed vulnerabilities or false positives.
Existing engines/false_positive_review.py handles replayed conditional
reasoning with independently supplied contexts. H13a must not replace it.
Add an opt-in metadata-only question-level obligation projection, without
changing detectors, scheduling, default GUI, finding or verification APIs.
No authority, suppression, dispatch, risk score, or inferred policy.

## Contract

Proposed entry point: project_question_obligations(review: ResearchReview).
Require exact ResearchReview type and structural membership checks from
project_cross_evidence. A caller-supplied report is not raw authentication.
Fresh build_research_review is the intended input. No second native pass.
Emit one row per exact source question, not per merged CrossEvidenceRow:
H1 object/tenant, H2 delivery, H7 identity, H8 capability, H9/H12 invariant.
Bind question ID, kind, family, exact ordered main and intervening
occurrence IDs, target ID and corresponding message IDs. Retain acceptance
binding and upstream incompleteness. Preserve every premise, evidence gap
and alternative from the original question. H12 additionally retains
intervening_event_influence and intervening_read_may_have_side_effects.
No raw values, URLs, credentials, field names, bodies or user-supplied prose.
Keep alternatives UNASSESSED. No cross-question/transitive inference.

Classify unresolved obligations by investigation route, not truth:
- LOCAL_REVIEW_AND_CONTEXT: actual_delivery, actual_delivery_or_execution,
  assertion_authenticity, identifier_namespace, resource_namespace,
  resource_identity, principal_like_response_identifies_caller,
  target_assertion_meaning, property_semantics,
  operation_or_property_semantics, classification, capture_completeness,
  backend_effect_and_causality, intervening_event_influence.
- INDEPENDENT_CONTEXT_REQUIRED: subject_entitlement, tenant_membership,
  applicable_policy, business_policy, same_authenticated_subject;
  independent_object_policy_context, independent_tenant_policy_context,
  independent_classification_and_delivery_policy.
- UNKNOWN_ROUTE: future unrecognized premise; never default to resolved.
Local review may narrow a mixed obligation, not necessarily resolve it.
Even a complete import cannot establish capture completeness or backend
causality. Same visible credentials cannot establish authenticated identity.

## Acceptance gates

Exact deterministic question coverage and exact source memberships, including
all intervening rows; no removal, promotion, or relabeling as benign.
Empty input, incomplete report, missing/misbound membership, duplicate IDs,
tampered reports and unexpected premise tokens fail safely or remain unknown.
No native findings, traffic or source mutation. Synthetic fixtures only.
Frozen V1-V10 unchanged; H12 V9 5/7 and V10 6/8 preserved.
Identical accepted reports produce exact equal output. Across separate
imports of identical HAR policy worlds, compare semantic rows by capture
position; receipt-bound IDs must not be conflated. No inferred truth.
Measure obligation coverage and analyst review burden, not detection recall.
Test every family, route, alternatives and H12 span; regression and tooling.
H13a is routine deterministic projection; no Codex required.

## Deferred H13b

Only explicit source-bound contradictory evidence may conditionally refute
a specified premise; define precise proposition, proof scope and conflict
handling before implementation. Missing evidence and plausible alternatives
do not refute. Native conditional review remains separate; arbitrary policy
worlds cannot be distinguished from identical bytes. Complex inference,
if needed, receives separate narrow Codex contract after independent tests.
Independent controlled application evaluation remains an Alpha blocker.
