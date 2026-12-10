# Final integration - Evidence inspection and metadata report

Date: 2026-12-10
Status: accepted bounded desktop integration.

Review Queue offers an explicit action to open selected HTTP exchange
positions in the existing verification workspace. Positions come from the
exact task occurrence identities, not arbitrary matching URLs or IDs.
No automatic rule applicability or confirmation is inferred. Existing
scope acceptance, replay and conditional review requirements remain.

Positive native outcomes retain the original bounded Evidence descriptors
from the same evaluated native case, ordered by evidence ID. This is
local-only data, excluded from model serialization and repr. Ordinary
model validation checks exact evidence identity order, selector length
(up to 4096 characters), transformation count (up to 16) and individual
transformation text length (up to 4096 characters), and HAR partition
membership. Existing 64-evidence reference limit remains; descriptors
are not silently truncated. Negative and unresolved outcomes have no
invented descriptors. Metadata-only serialized reports may be parsed
without local evidence; they do not supply source authority. This is
retention of native descriptors, not independent selector resolution
or semantic transformation replay.

GUI displays evidence origin, ID, occurrence, selector, representation,
and transformation history alongside outstanding requirements. Selectors
may contain private identifiers and are intended only for local inspection.
The explicit Copy metadata JSON action returns the current conditional
review metadata, excluding local descriptors, raw HAR, context documents
and analyst notes. Export is disabled while busy or without a current
result; input sync and existing invalidation apply. Clipboard history and
cloud sync are controlled by the operating system. Digests and identifiers
are not guaranteed anonymous; review metadata before sharing. No file
persistence, automatic upload, or complete bug bounty submission package.

No new detection rule, active request, independent policy proof, generic
semantic provenance, or automatic confirmation. Existing multi-context
API remains separate from single-context GUI. Analyst notes remain local
and nonpersistent. No new dependencies.

Next: representative labelled benchmark and release readiness. The
integrated workflow is ready for controlled evaluation, not a claim of
competitive accuracy or commercial release quality. Keep independent
policy, legacy native assessment API and source coverage limitations visible.
