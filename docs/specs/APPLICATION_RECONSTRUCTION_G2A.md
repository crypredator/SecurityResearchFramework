# G2a - observed application target and reference reconstruction

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: standalone metadata composition.

## Purpose

Connect G1 evidence dependencies to observable request targets and
operations and existing A1 reference hints. Reuse A1, G1 and scope;
do not duplicate identity, resource or business detection. This is
not the full application security graph. No policy, entity resolution,
authorization, causality or vulnerability inference.

## Public API

reconstruct_application(source: ImportResult, *, manifest: ScopeManifest,
acceptance: AcceptedScope) -> ApplicationReconstruction

Classify accepted scope first. Build fresh G1 and collect fresh A1
reports. Require exact shared acceptance. Preserve both reports.
A1 uses the existing native pipeline over the entire local import
and filters its output to accepted scope, not input isolation.
Existing G1 also invokes the native pipeline through B2a; this
composition does not yet share those computations. No runtime
improvement claim. No new dependencies.

## Observed entities and membership

Exactly one row per in-scope occurrence, including G1 isolates.
Require exact request message ID and nonempty bounded captured URL
and method. Target group by exact captured URL string; operation
group by exact pair (URL, method). Both groups use minimum member
occurrence ID as local anchor. No raw target or method hash and no
normalization, URI template inference, query sorting or path merge.
Emit standard method enum; other captured method tokens are OTHER
but remain distinct groups when raw methods differ. Raw URL and
custom method tokens are only used transiently. Group anchors are
capture-local, not globally stable resource identities.

Reference report retains exact A1 observation IDs, occurrence and
request message IDs, role, source and trust label. Check membership
against the exact request on the same row. Do not equate any claimed
tenant, user, resource or owner reference with a verified subject or
ownership. No equality inference between A1 reference values;
A1 intentionally does not retain those values. G1 incidence remains
unchanged; no inferred edges or connected component merging.

## Validation and limits

Max 2048 scoped rows through existing import scope bound. G1 and A1
retain own bounded limits. Canonical occurrence ordering, exact G1
membership, unique request IDs, minimum-member target and operation
anchors, operation groups contained in one target, known method
groups unique per target. Counts exact. Incomplete = G1 incomplete
or A1 incomplete. Failure on unprojectable in-scope request, not
silent omission. Reports and opaque IDs can be correlatable; this
is metadata minimization, not anonymity or authenticated attestation.
All authority flags exactly false. Models validate structural
consistency, not the truth of arbitrary constructed reports. Use
fresh-source builder for analysis.

## Next gate

G2b: shared native pipeline context to avoid redundant work, typed
evidence relations that preserve trust/source distinctions, and
reference/identity candidate semantics only with explicit evidence
contracts. Evaluate end-to-end single-HAR utility, not target
counts as vulnerability metrics. No default queue, GUI or proof
changes. Complex policy/semantic reasoning remains future work;
reassess Codex only when justified. No active testing.
