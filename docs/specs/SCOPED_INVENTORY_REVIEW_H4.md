# H4 — Scoped inventory and business review integration

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Local prerequisite: H3 accepted.

ResearchReview schema becomes research-review.h4.v1, retaining existing
queue and policy reports plus ScopedInventoryReview. No persisted H3
schema migration is implemented. Public standalone analyzer APIs unchanged.
The private composition bundle retains G2 application metadata, B1
BusinessDataReport and C2 BusinessEffectReport, with no second native
pipeline, B1 or C2 invocation. Application grouping projection is repeated
locally; no overall runtime improvement claim.

ScopedInventoryReview checks same accepted scope, exact occurrence/request
membership, scoped counts, exact B1/C2 direct G1 graph memberships and
combined incompleteness. ResearchReview checks common scope and transport
response message bindings. Existing report validators and native proof
gates remain unchanged. No independent evidence authentication.

GUI review session retains inventory, cleared together with prior queue
and policy report on replacement attempt. New Scoped Inventory section
shows three tabs: observed captured requests, business data categories
and state comparisons. Observed rows include capture position, closed
method, local origin/path display (query omitted; path may contain
private identifiers), exact operation group count and HTTP status.
Counts use G2 exact URL including query and exact method grouping, not
normalized endpoint identity. No claim to unseen endpoints or hidden
administrative routes. No URL guessing, network request or active dispatch.
Full native analysis still inspects local capture; output scope enforced.

B1 rows show category and field count, not values. C2 rows show operation,
before/after positions if resolved, exact outcome/reason. Snapshot equality
or difference does not prove causation, backend effect or invariant violation.
Abstentions remain visible. Explicit selection of one or two observed
requests opens existing Verification Workspace; C2 resolved pair opens
the before/after positions, abstained pair cannot open. No automatic rule
selection, context acceptance or evaluation. Existing native relationship,
idempotency and exclusive-projection checks remain conditional on supplied
independent policy, accepted scope and replay of original HAR.

Tests verify exact standalone report equivalence, one native pass, scope
gap abstention, import and report substitution, graph membership/accounting,
failure invalidation, existing three business verification paths and actual
Tk manual/pair navigation. No new detection algorithm or Codex needed.
