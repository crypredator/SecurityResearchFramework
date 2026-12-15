# H7 — Cross-response identity assertion contrasts

Date: 2026-12-11. Local prerequisite H6 and V9 baseline.
Alpha release remains NO-GO. Published base 924aab57a237a583261c999a4a7013497aea40aa.

## Discovery contract
Add a narrow response-side candidate generator to build_research_review.
One fresh native pass, original H1/H2 questions unchanged. Use accepted
scope and source-bound H1 transport rows; reject mismatched occurrence
and message bindings. A full capture scope gap suppresses contrasts.
Only GET/200, no observed redirect, strict bounded JSON, available
representation, known exporter time bounds and valid origin/context.
No application failure, ambiguous application flag or conflicting
success/error signal (reuse semantic response interpretation).
Top-level objects only. No path or endpoint name inference.

A principal-like assertion has top-level user_id, tenant_id and role,
without id or owner_id; all three must be valid typed identifiers and
role must be a string. This does not establish self-identification.
A target object has valid id and owner_id; tenant target has tenant_id;
targets must not contain user_id or role. Type-sensitive exact equality,
no coercion; printable nonempty strings <=128 chars with no edge
whitespace, signed 64-bit integer, bool excluded. Compare owner to
user and tenant to tenant only when both share value type. Different
values emit a specific review question, equal/incompatible values do not.

Group by canonical origin, exact ordered captured header names (case
folded to lowercase) and values, and ordered captured cookie name/value/
domain/path. No cookie/token validation, use or replay. This is visible
metadata equality, not same authenticated subject; absent standard
credential markers separately labelled. Query/body/custom authentication,
context switching, directory projections, delegation, namespaces and
cache can defeat the interpretation. No inferred identity from URL.
For each exact group, all assessed principal-like assertions must agree
on the entire typed triple; malformed or conflicting assessed anchors
cause abstention. Unassessed rows counted and incompleteness propagated;
they are not assumed to agree. Earliest completed equivalent anchor
with canonical occurrence tie-break; padded exporter intervals strictly
separated, no all-pairs expansion. At most one owner and one tenant
question per target. No negative conclusion from missing question.
The narrower schema is an intentional first slice, not broad semantic
recognition of arbitrary application contracts.

## Evidence and bounds
2048 scoped rows, <=4096 questions; 64 KiB/body, 8 MiB cumulative JSON,
depth16/nodes2048, <=128 header+cookie entries and 16384 chars per
visible request context. No raw identifiers, credentials, URLs or
identifier-value digests in returned model. Exact accepted-scope and
source pair IDs, closed relation, explicit unknown premises and
alternatives. Source metadata consistency and nested question shape
validated; no independent source authentication. No risk/authority,
findings, confirmation or dispatch; existing native rules unchanged.

ResearchReview and ScopedInventoryReview local schema version h7.v1
retains separate ResponseIdentityReport (no H5 persistence migration).
Policy queue adds target-specific labels, Cross-evidence retains exact
anchor/target pair with its own contrast ID namespace; no independent
signal count or transitive expansion. Verification selection stays
manual, existing evidence/policy gates retained. Not a new proof engine.

## Evaluation
Unchanged V9 source and manifest. Separate evaluator
scripts/evaluate_response_identity_v9.py compares old H1/H2 target
question kinds vs union with H7, deduplicated by occurrence/kind;
background target workload and added source-pair burden separate.
Seen authored fixture improvement only; not independent real-world
recall. Additional negative/adversarial tests required.
No Codex for deterministic bounded projection and grouping.
