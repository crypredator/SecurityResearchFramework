# H8 — Capability and property permission assertion contrasts

Date: 2026-12-11. Prerequisite H7 accepted locally; Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.

## Purpose
Extend Discovery Engine with specific function/property policy questions
from explicit captured response assertions. No role-name or route-name
guessing; no change to verification rules, authorization or finding gates.

Reuse H7 bounded private transient response frames once for both H7 and
H8: same accepted scope, exact message bindings, GET/200/no redirect,
strict JSON, known exporter intervals and origin/header/cookie context.
Exclude negative, conflicting and ambiguous application-status signals.
Full capture scope gaps suppress new contrasts. No network or replay.
All raw JSON and request-context values remain local transient data.
One native pipeline pass. Existing H7 semantics preserved.

## Contracts and candidate generation
Function anchor: role string and one or more top-level can_<operation>
boolean fields, at most 64; operation token lowercase ASCII letter
followed by lowercase letters/digits/underscore (max 64 chars).
No operation or id in anchor. All capability maps and role assertions
within the exact visible context must agree; malformed/conflicting maps
abstain. Target must explicitly name operation and enabled=true
(exact boolean), and target role if present must match. Exact matching
of operation token to can_ suffix, false flag only. No substring
matching or use of path. This contrasts an advertised disabled
capability with an enabled operation representation, not proof of
operation execution or server-side access policy.

Property anchor: explicit property_permissions boolean map (1..64
fields), resource_type string and typed resource_id; target has same
exact typed id and resource_type, no resource_id. Field names exact,
reserved metadata excluded. False mapped property must be present
with non-null/nonempty value; numeric zero and boolean false valid.
No inference that generic can_view_internal relates to internal_note.
No claim permission map necessarily represents read authorization.
All maps for same resource/context must agree. Malformed resource
binding blocks affected context property questions; mixed anchor
shapes abstain. Namespace/identity still unverified.

Both use earliest completed equivalent anchor with strictly separated
exporter intervals, no all-pairs expansion. One question per
target/kind, field ordinal pairs retained (anchor property ordinal is
within property_permissions, target ordinal is top-level). No actual
field names, values, URL, credentials or value-derived identity hashes
returned. Explicit unknown premises and alternatives: UI feature flags,
operation description rather than execution, public/redacted projections,
delegation, context switching, stale policy. Exact observed header/cookie
metadata is not authenticated subject continuity. No proof of restricted
property semantics. Unsupported/missing/unassessed frames may conceal
contradictory claims. No negative conclusion from missing question.

## Integration
CapabilityReport in ResearchReview/ScopedInventoryReview schema h8.v1
(local in-memory schema, no persisted migration). Scope, exact response
message memberships, question identity, typed nested fields, ordinal
bounds, counts and false authority flags validated. H7/H8 contrast IDs
distinct, exact two-occurrence membership in Cross-evidence, target
question labels in Policy Review. No independent votes, severity score,
new native rule or automatic finding/dispatch. Existing native
Verification Workspace remains manually selected with explicit policy
context. All old H1/H2/H7 question semantics retained.

## Evaluation
Frozen V9 model, oracle, manifest and original runners unchanged.
Separate evaluate_capability_contrasts_v9.py compares H7 versus
H7+H8 target/kind unions and source pair burden. Additional fixtures
exercise explicit property map contracts and negative/adversarial
controls. Seen, author-created V9 is not independent or representative.
Original V9 BOPLA case lacks explicit resource/field permission binding:
remains missed by design. No claim of comprehensive BFLA/BOPLA detection.
Routine bounded matching implemented by ChatGPT without Codex.
