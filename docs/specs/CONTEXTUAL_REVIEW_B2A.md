# Contextual Review B2a - occurrence projection and incremental budget

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: standalone public companion API, no default GUI/queue changes.

## Purpose

V3 showed that adding every B1 observation would greatly increase
review workload. Separate inventory from an explicitly bounded optional
review selection. This is a deterministic projection baseline, not
security risk ranking or semantic correlation across exchanges.

## API

build_contextual_review(source: ImportResult, *, manifest: ScopeManifest,
acceptance: AcceptedScope, extra_budget: int = 0) -> ContextualReview

Require exact int budget 0..512 before any analysis. Reclassify the
source against accepted scope, execute StructuralReview and B1 once
each, require common acceptance binding. Check every projected
occurrence is in scope. For A2/B1 observations, check exact source
request and response message IDs. The input is a local import, not
authenticated raw-source attestation. No arbitrary caller-provided
reports accepted by the public builder.

## Projection

One row per distinct occurrence in the union of native task membership,
retained A2 observations and retained B1 observations. Keep exact native
task IDs (including all memberships of multi-occurrence tasks), A2/B1
observation IDs and the original embedded reports. No merging of
semantic identities, task destruction or cross-occurrence inference.

Every prior native/A2 occurrence is EXISTING_REVIEW regardless of budget.
B1-only rows sorted by occurrence ID; first extra_budget are
OPTIONAL_REVIEW; remainder INVENTORY_ONLY. All retained observations
remain inspectable. Budget is per import, not a global count of tasks,
time or analyzer execution. No risk or confidence ordering. Selection
is arbitrary deterministic ID order, not a representative sample.
Inventory exclusion is not a negative classification, nor a suppression
of existing findings. Repeated evaluation on same import is deterministic.

Validate exact row projection, counts and acceptance binding. Preserve
upstream incomplete flags; inventory is deliberately retained rather
than omitted, but upstream omissions cannot be recovered. Bounded by
2048 rows and 512 extra selections. All risk-ranked, finding, authorization
and dispatch flags false. This is an opt-in companion; existing Review
Queue, StructuralReview, B1 models and default GUI unchanged.

## Next gate

Evaluate richer evidence features and rank optional workload without
using opaque hashes as a risk score. Establish matched independent
controls, information availability, prioritization metrics and baseline
comparisons before implementing B2b. Multi-category and validated
value-shape semantics are also open. No automatic finding promotion,
active testing, or release claim.
