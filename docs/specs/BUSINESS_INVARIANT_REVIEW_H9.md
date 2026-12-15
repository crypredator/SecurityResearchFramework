# H9 — Business invariant review questions

Date: 2026-12-11. Prerequisite H8 accepted locally; Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.

## Contract
One fresh existing ResearchReview native pass. Reuse H7/H8 transient
eligible GET response frames and C1 exact target, method, status,
message and padded exporter interval inventory. H9 does not change
C1/C2 or prior discovery/verification rules. Strict global observed
chronological order: unknown or touching/overlapping intervals suppress
questions. Scope gap suppresses questions. Only adjacent full-capture
windows qualify, no skipped intervening operations. Same exact URL
(including query), origin, ordered visible request headers and cookies.
Across GET/mutation exclude only Content-Type and Content-Length
from context equality; two repeated mutations require complete exact
visible header/cookie context equality. No claim of same authenticated
subject. Read request body must be omitted or empty, with no form params.

Mutations are observed POST/PATCH/PUT HTTP 200/201 no redirect, with
strict nonempty JSON object request, no form params and strict object
response with positive application success flag (native semantic
interpretation). Missing or conflicting signals abstain. No request
generation, replay, dispatch or credential use. JSON bounds inherited
from C1 (64 KiB/body, 8 MiB cumulative extra mutation parsing, depth 16,
2048 nodes); H7/H8 read frames already bounded. Max 2048 source rows.
Only exact integer amounts/counts 0..10^12, booleans excluded.
No currency conversion or floating-point comparison.

## Relations
repeated_equal_request_observed_increment: ordered GET/POST/GET/POST/GET
window. Three read objects contain amount, entries, currency (three
uppercase ASCII letters). Both mutations have identical exported JSON
bytes and full request metadata; amount is a positive bounded integer,
optional currency matches snapshots. Same currency in all reads;
both successive amount deltas equal the request amount and both entry
deltas equal one. This is a question about a possible repeated effect,
not proof of duplication, idempotency, actual execution or causality.
Legitimate repeats and unrelated aggregate changes remain alternatives.
No conclusion on unequal or unsupported request bodies.

transition_outside_advertised_set: ordered GET/PATCH-or-PUT/GET window.
First read contains state and explicit allowed_next_states list of at
most 64 unique nonempty printable strings (each <=64 chars); empty
list allowed. State changes, requested state equals observed final
state, and final state absent from advertised list. Missing map, matching
allowed transition or incompatible values yield no question. Advertised
allowed states are not authoritative business policy. No inference that
a normal state change is anomalous; no endpoint/state-name heuristics.

## Models / integration
Metadata-only BusinessInvariantReport, exact ordered 3/5 occurrence,
request and response IDs with target mutation at penultimate position.
ID binds scope and ordered membership, not raw payload values. Closed
relation and unknown policy/identity/causality/capture premises; all
authority flags false. H9 report schema and local ResearchReview/
ScopedInventoryReview h9.v1, no persisted migration. Cross-report
validation checks exact existing full window order and message membership,
method/role/response status and scope/count consistency. This is
structural validation, not raw-source authentication. H9 questions
displayed in Cross-evidence as full groups, no truncation for navigation,
no independent signal count or automatic native verification. Manual
review still uses existing one/two-position Verification Workspace,
which cannot verify a five-position H9 group directly. No new proof gate.
Unassessed frame/mutation counts retained, incompleteness propagated;
unsupported representations and missing patterns do not prove safety.

## Evaluation
Separate scripts/evaluate_business_invariants_v9.py; V9 source and freeze,
prior evaluators unchanged. Compare exact target questions and workload,
retain full source-window burden separately. Seen authored benchmark
not external or representative. No real-world detection precision/recall
claim. Workflow V9 has no explicit allowed_next_states list and remains
unmarked; do not tune state vocabulary to the fixture. Additional authored
positive/negative workflow fixtures and adversarial tests required.
Routine implementation by ChatGPT without Codex.
