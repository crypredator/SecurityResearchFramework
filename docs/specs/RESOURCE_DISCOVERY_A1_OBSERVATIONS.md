# Resource Discovery A1 - native reference observations

Date: 2026-12-10
Production baseline before local changes: c448ecc68f274434bbb872f5300d9083cd5c05d7

## Motivation

The frozen discovery holdout exposed missing observation coverage. The
existing passive catalog projects identity equality relations, not every
individual request reference. A reference can be useful for manual review
without any equality relation, and equality is not an ownership proof.
This adapter preserves existing hints without expanding the native
identity analyzer's collection/field vocabulary.

## Public API and model

collect_resource_observations(source: ImportResult, *, manifest:
ScopeManifest, acceptance: AcceptedScope) -> ResourceObservationReport

Recompute scope using the existing accepted-import contract before
calling the bounded baseline pipeline once. Use only its identity stage
when complete or partial. Project the four existing native semantic
roles: user_reference, tenant_reference, resource_reference and
resource_owner_hint. Retain the native signal ID, exact occurrence and
request message IDs, fixed role/source/trust labels and a deterministic
observation ID. Validate source/trust pairing and that each projected
native signal references the same request as the corresponding scope
row. No output fields containing raw URL, locator, selector, field
name, credential, or reference value. Do not copy native case objects.

IN_SCOPE requests only. OUT_OF_SCOPE and UNKNOWN references count as
excluded. Unresolvable request/occurrence links, incompatible trust
and repeated signal IDs count as unresolved. Keep the first valid
unique signal in native order. Cap admitted observations at 2000;
count further valid scoped signals as omitted. Canonical output order
is lexicographic observation ID. No arbitrary cross-exchange joins.
The identity stage status and scope counts remain visible. Incomplete
when import/identity status is incomplete or any excluded/unknown
exchange, unresolved/excluded/omitted signal exists. Empty complete
report means no supported native references, not no vulnerability.

Every observation remains REVIEW_ONLY. All ownership, authorization,
evidence provenance, finding, dispatch and isolation flags are false.
Accepted scope is a local declaration, not legal or server authority.
The native analyzer is a trusted internal dependency; metadata is
not an independently reconstructed signal proof. This report does
not verify raw capture bytes or field values. Identifiers are
correlatable and not guaranteed anonymous.

## Integration and limits

Standalone public auxiliary API. Existing pipeline preflight bounds
execution; scope acceptance limits exchanges to 2048 and default
baseline pipeline to 1000, with its existing normalized byte cap.
The native pipeline can inspect the whole local capture; this is
output filtering, not data isolation. This standalone adapter
currently executes all baseline stages, so a later integrated
discovery path must reuse one pipeline run rather than call it again.
Review Queue, native detection algorithms, identity vocabulary,
verification rules and GUI remain unchanged.

## Next design gate

A separate bounded structural-observation algorithm may identify
resource-shaped request/response references beyond fixed collections.
It must distinguish structural coincidence from resource identity,
ownership, tenant boundaries and effective authorization. Do not
expand all numeric path segments into security leads, or tune only
against the now-seen v1 corpus. Establish exact matching semantics,
privacy/resource caps, matched benign controls and independent tests
before assigning the complex implementation to Codex. No active
requests or finding promotion. The new algorithm and its integration
are not implemented by A1.
