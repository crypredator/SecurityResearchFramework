# H2 — native-sensitive delivery and property policy review

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Local prerequisite: H1a/H1b and V7 accepted, not published.

## Contract
Public build_extended_policy_review(source, *, manifest, acceptance) returns
ExtendedPolicyReview containing the unchanged H1b QuestionReport, a
bounded DeliveryPolicyContext, and additional review-only questions.
All previous public APIs remain unchanged. No default GUI/queue changes.

The private shared composition runs the native pipeline once. Before
discarding native results, project admitted scoped sensitive_response_pattern
catalog entries against the exact sensitive stage, receipt/blob identity,
native evidence IDs, response direction, occurrence and response message
membership, and discovery data-class label. Duplicate native IDs fail
closed; unresolved admitted anchors are counted and omitted. Do not recover
excluded/omitted catalog signals or widen accepted scope.

Anchor fields: signal ID, native evidence ID, occurrence ID, response
message ID, closed data class, and boolean native JSON-property hint.
The hint requires native body evidence with a field name and nonempty
slash-prefixed JSON pointer. It does NOT prove the pointer resolves, that
a property is protected, or that delivery was authorized. No pointers,
selectors, field names, values, URLs, credentials or severity copied.
No credential validation or use.

For each eligible H1a row (GET/200, no observed redirect, available bounded
JSON object/array), emit at most one sensitive_policy question anchored
to all retained delivery signals, and at most one property_policy question
anchored to the subset with JSON-property hints. Other transport rows
retain anchors but no new questions. Request-only evidence cannot qualify.
A shared anchor is not independent corroboration. No path/role name guesses.
Canonical question IDs bind case/receipt/blob/snapshot/scope/occurrence/kind.
Report validates exact projection and response membership. Incomplete iff
base report incomplete or unresolved admitted anchors exist. Inherited
scope/coverage gaps remain visible. Arbitrary model construction does not
authenticate evidence. All authority flags false; no finding creation,
dispatch, compiled applicability or new proof gate.

Bounds: existing catalog cap 2000 anchors, at most 2 questions per scoped
occurrence, up to 2048 occurrences. Existing parser and source limits.
Routine projection/integration implemented by ChatGPT, no Codex.
No new detector. No comprehensive BOPLA/BFLA coverage; property questions
require existing native sensitivity hints, so arbitrary protected fields
remain unassessed. Function policy requires independent policy context.

## Evaluation
V7 is already seen; diagnostic replay only, no tuning, independent
detection improvement claim or alteration of frozen corpus. Keep original
benchmark runner unchanged. Existing native observations are not replaced.
Next consolidate workflow integration and independently supplied policy
context for remaining BFLA/BOPLA gaps, then evaluate once on a new corpus.
No live target testing or publication without explicit authorization.
