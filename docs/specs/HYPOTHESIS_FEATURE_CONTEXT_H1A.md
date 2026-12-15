# H1a — bounded hypothesis feature context

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa

## Purpose
Prepare metadata for later review-question selection. No automatic
hypothesis generator, vulnerability inference, compiled rule selection,
new proof gate, risk scoring or active requests in H1a.

## Public API
prepare_hypothesis_features(source, *, manifest, acceptance)
returns HypothesisFeatureContext. Classify accepted scope first and
build one fresh G3b report; one shared native pass. Retain the report
unchanged and exactly one canonical row per in-scope occurrence,
including graph isolates and references not linked to equality groups.
Existing queue, GUI, and G3 APIs unchanged.

Row metadata: occurrence, request and optional response message IDs,
closed method enum, exact valid status 100..599 or None, derived status
class, redirect observed (scope decision has redirect metadata),
representation availability and three membership lists. Require one
request and at most one response; exact request binding to scope and
application row. Reject mismatched scope or source; no silent drop.
Response metadata comes from the same fresh import. No arbitrary
constructed report is authenticated by model validation.

Membership indexes: exact G1 direct observation IDs, A1 reference IDs,
and G3b candidate IDs only when a member in one of the two relevant
roles belongs to this occurrence. Retain the nested typed objects,
not copies of raw content. No transitive closure, candidate association
with unrelated roles or independent corroboration claim. Canonical unique
memberships recomputed by report validator. Message IDs globally unique.
Bounds inherited from G1/A1/G3: 2048 occurrences, 4096 graph observations,
2000 references, 2000 identity candidates. The relation memberships are
bounded by upstream incidence, not a Cartesian product.

## Representation state
Unknown status (missing response or invalid HTTP code) => unknown.
Only GET/200 with no redirect decision is eligible in this first slice.
Other known methods/statuses/redirects => not_applicable. Eligible
responses are available only for bounded, strictly parsed JSON objects
or arrays, including empty containers; otherwise unavailable. Use
existing semantic_response._json_body, no duplicate JSON parser.
64 KiB per response, 8 MiB cumulative JSON budget, max depth 16,
max nodes 2048. Canonical occurrence order allocates the budget.
No raw response keys, content, selectors, URLs, credentials or identity
values added to output. Availability does not imply useful data,
sensitivity, business success or access authorization.

Incomplete iff G3b is incomplete or at least one representation is
unknown/unavailable. Inherited incompleteness does not disappear.
All five authority flags exactly false. Opaque identifiers are
correlatable, not anonymous. Full native input still not isolated
by scope; scope filtering applies to output. Repeated scope/JSON
preparation remains; no overall runtime improvement claim.

## Next
H1b must define narrow review-only eligibility and exact evidence gaps
on a reduced typed input. Do not select candidates solely because a
reference exists or a role claim appears. An independent synthetic
oracle and paired controls must be specified before implementation.
Use Codex for genuinely complex correlation as required by AGENTS.md.
H1a is not a detection improvement and is not yet a release feature.
