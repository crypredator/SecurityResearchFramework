# H1b — bounded automatic policy review questions

Status: preparation; algorithm not yet implemented.
Base: 924aab57a237a583261c999a4a7013497aea40aa.
H1a accepted locally; preserve all its changes.

## Purpose
First narrow slice of Automatic Hypothesis Discovery. A review question
is an invitation to establish independent policy context, not a vulnerability,
foreign object, authorization mismatch, protected delivery or applicable
compiled rule. The reduced input is created by prepare_question_context
from one fresh H1a report. It retains all rows, G1 membership kinds/IDs,
typed A1 references and opaque relevant G3b membership IDs. No raw target,
credential, value or policy content is passed to the algorithm.
Existing native review leads and all other observation memberships remain
in the input; no replacement queue or automatic suppression.

## Exact pure API
Create only src/srf/analyzers/hypothesis_question_discovery.py:

    discover_policy_questions(context: QuestionContext) -> QuestionReport

Use hypothesis_question_models.py and its question_contract, question_id.
No registry lookup, native analysis, file/network/clock/random/subprocess
access, dispatch, findings or confidence/severity. No new dependencies.

## Defensive validation
Exact types, exact declared fields, no model_extra, reject missing/extra
fields and unchecked model_construct/model_copy updates. Reconstruct the
complete nested models from checked primitive fields, including AcceptedScope,
QuestionFeatureRow, HypothesisFeatureRow, GraphMembership and
ResourceObservation. Check tuple sizes before traversal, digest lengths,
closed enum values, exact bool/int types; reject malformed fields without
echoing caller input. Enforce all model validators, aggregate membership
caps and unique messages/references. No silent truncation. Raise only
HypothesisQuestionError("invalid_question_context") for invalid input,
outside the exception handler to avoid retaining sensitive exception chains.
This is not authentication of caller-constructed metadata.

## Normative eligibility and abstention precedence
For every input row exactly once, in canonical occurrence order:
1. response_status is None -> transport_unknown, no questions.
2. method != GET OR status != 200 OR redirect_observed is True
   -> unsupported_transport, no questions.
3. representation != available -> representation_unavailable, no questions.
4. Object question anchors: every reference with role user_reference or
   resource_reference, plus every graph membership with kind structural.
   Tenant question anchors: every reference with role tenant_reference;
   no structural anchors for tenant. Owner hint alone is not an anchor.
   Native task, business_data, effect_evaluation, or identity_candidate_ids
   alone are not anchors for these questions.
5. If neither anchor set has members -> no_supported_anchor, no questions.
6. Otherwise -> review_questions. Emit exactly one ReviewQuestion for
   each supported kind, sorted by kind (object_policy, tenant_policy).
   Use all exact relevant reference/structural IDs in canonical order.
   question_id(acceptance, occurrence_id, kind) defines identity.
   question_contract(kind) supplies the exact unverified_premises,
   unassessed_alternatives, evidence_gap. All remain unverified/unassessed.
   Never attach a compiled rule, risk or finding.

Deduplicate only within (occurrence_id, kind). Never merge different
occurrences even if URL, references or identity candidates coincide.
A native task covering the same occurrence neither suppresses a distinct
question nor becomes independent corroboration. Input remains in report,
including existing native task membership, unsupported and unselected rows.
Unknown/unsupported/no-anchor is not a benign verdict.
Upstream incomplete does not suppress observed local questions; propagate
it exactly. No global proof or source isolation claim.

## Output
Return QuestionReport(context=validated_context, evaluations=all_rows,
incomplete=context.upstream_incomplete). Preserve all authority flags false.
No omitted rows; maximum 2048 evaluations and 4096 questions. Linear in
retained memberships plus canonical sorting. Report validator checks binding
and shape, not independent source attestation or full normative eligibility;
independent tests check exact selection and full anchor completeness.

## Deliberate limitations
This version does not add BFLA, BOPLA or sensitive-delivery detectors.
G1 retains native task IDs but not all native lead details. Function policy
cannot be reconstructed from a role assertion, endpoint name or status 200.
Sensitive delivery requires its existing native evidence and independent
classification/policy checks. Extend these via a separate bounded contract
when suitable typed source evidence is available. No guessing endpoints,
secret use or active requests. V6 remains a seen baseline; do not claim
improved discovery before evaluation on a new frozen corpus.

## Responsibilities
ChatGPT owns models, projection, independent oracle and later integration.
Codex creates the single pure algorithm file only; read AGENTS.md, this
spec, model definitions and independent oracle. Do not edit/run tests,
change other files, commit or push. Recommended High reasoning if
available: narrow deterministic rules but strict nested boundary validation
and complete accounting; no need for Ultra or Very High by default.


## Integration and responsibility clarification (2026-12-11)

The returned algorithm is reviewed locally; the pending independent oracle
was renamed to tests/test_hypothesis_question_discovery.py for automatic
regression collection. Fresh public API: build_policy_question_review in
hypothesis_question_review.py. It prepares the source-bound context once,
invokes the comparator and checks exact returned context binding. Existing
queue and GUI unchanged. The earlier recommendation to delegate this small
deterministic selector and its validation to Codex was excessive. Future
assignments follow AGENTS.md's tightened algorithm-only budget boundary:
ChatGPT implements validation, routine filtering/grouping and all tests;
Codex receives only genuinely complex core logic and the compact contract,
not the independent oracle. No removal or weakening of safety checks.
