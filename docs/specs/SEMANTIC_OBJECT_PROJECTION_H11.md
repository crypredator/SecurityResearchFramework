# H11 — bounded structural semantic object projection

Date: 2026-12-11. Prerequisite H10 accepted locally. Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.

## Structural contract

Reuse the existing accepted scoped GET/200 response frames and bounded
strict JSON parser. Preserve source, time, origin, context and application
signal gates. Follow only an unambiguous single object envelope chain:
data, result or payload; any siblings must be recognized application
status fields (ok, success, error, errors). Evaluate existing semantic
status gates at every traversed level, including the final object.
Negative, ambiguous, conflicting or limited application status prevents
the semantic projection. Do not flatten arrays, multiple candidates,
arbitrary dictionaries or objects with unrelated sibling fields.
Unrecognized shapes retain their original root rather than being merged.
At most 16 ordinal steps; inherited JSON byte/depth/node limits.
An object-only ordinal resolver preserves insertion-order source location.
No semantic equivalence, namespace, role, identity or policy is inferred
from envelope names. This is the first bounded structural layer, not a
general universal semantic inference engine.

Transient SemanticObject retains the original parsed object reference and
ordinal path with repr disabled. H7/H8 consume projected frames; H9
continues to consume original roots. No new native analysis pass, network
access, external transmission or additional raw-value serialization.

## Permission maps and binding

H8 additionally recognizes an explicit permissions object containing
1..64 exact lowercase operation tokens mapped to strict booleans. Anchor
record may contain an optional valid role string and recognized status
fields, but no other fields. Do not infer missing role. Match explicit
false permission to an identical operation token and enabled=true target.
If target role is present, it must match an explicit anchor role.
Mixed legacy and map shapes abstain; inconsistent claims in the same
visible context abstain. Equivalent legacy/map claims may agree, with
earliest completed equivalent anchor determining relation/ordinal layout.
No role/path/fuzzy alias matching. New relation
false_permission_enabled_operation is not evidence of actual execution
or authoritative server policy. All existing alternatives and unknown
premises remain.

Identity/capability questions retain anchor_object_path and
target_object_path (strict bounded integer ordinals). Field pairs
remain relative to projected records, and first ordinal is relative to
the explicit permissions/property_permissions map for map relations.
Source response IDs and accepted-scope binding unchanged. New IDs bind
non-root paths and the new map relation; existing root-only legacy IDs
preserved. Validate same-occurrence path consistency in reports; this
does not authenticate arbitrary serialized source claims. H11 local
report schema versions; no persisted migration. Existing Cross-evidence
and ranking continue using exact source memberships. No new finding,
confidence score, authority, independent corroboration or dispatch.

## Evaluation and exclusions

Re-run frozen V9 and V10, no corpus/runner changes. V10 was already
seen during design; measure improvement, not independent generalization.
Do not infer arbitrary aliases (subject, owner, organization), flatten
nested resource/property associations or relax H9 adjacency. Those
remain separate gaps. Preserve prior negative controls except an old
unsupported pure data-envelope test, replaced with ambiguous two-envelope
negative fixture and new positive envelope tests. Include independent
path-resolution, malformed maps, conflicting status, source binding,
strict ID and property tests. No Codex for routine structural projection.
