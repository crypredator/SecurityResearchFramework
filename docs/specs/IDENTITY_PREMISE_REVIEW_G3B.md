# G3b — identity premise and reference coverage review

Date: 2026-12-10
Published base: 11f8301bbb1484870c0412d6cf1020aaf60b2095

## Objective
Provide exact role-specific evidence membership and explicit unknowns
for future policy reasoning. Reuse G3a and the existing scoped context
reasoning engine rather than invent a parallel proof gate. This is a
deterministic metadata projection, not a new detector or policy solver.

## API
build_identity_premise_review(source, *, manifest, acceptance) returns
IdentityPremiseReview. One fresh G3a review, one shared native pass.
All prior reports preserved; existing public APIs unchanged.
No active requests or new dependencies.

## Semantics
For each retained native equality candidate, project only the two
roles named by its relation kind, retaining all corresponding signal
IDs. Shared occurrence IDs are the exact intersection of left and
right occurrence sets. A nonempty intersection means at least one
same-occurrence observation, not that every member is co-observed.
An empty intersection means distributed_only, not semantic inequality.
Unrelated roles in the native equality group remain in G3a but are
not counted as relevant membership for this candidate.

For each retained A1 reference, list exactly those retained candidates
in which its native signal ID occurs in one of the two relevant roles.
No_retained_relevant_candidate is an inventory coverage label, not a
mismatch, foreign resource, access violation or risk indicator.
A1 and G3a may have omitted/excluded/unresolved records; preserve their
accounting and incompleteness. Do not equate missing equality with
different identity. No cross-product, identity merge or graph closure.

Authenticity, identifier namespace, subject/resource binding and
applicable policy all remain unknown. No inferred policy premises or
independent corroboration. Existing context_reasoning and compiled
native proof gates remain authoritative for conditional verification.
No raw values, URLs, selectors or credentials added by this adapter.

## Validation
Exact canonical projection recomputed by report validator.
Candidate count <=2000, role member and occurrence lists <=256;
reference count <=2000, per-reference candidate list <=2000.
Fresh inputs share native signal identity; arbitrary constructed
metadata reports are not authenticated evidence. All authority flags
false. Tests exercise same versus distributed occurrences, role-relevant
membership, references without a retained candidate, scope omissions,
invalid report fields, single native pass, offline behavior and API.
No claim of detection gain.

## Next
Move from metadata inventory to actual conditional reasoning using
explicit independent policy premises, existing evidence gates and
paired synthetic controls. First specify applicability and contradiction
semantics and independent oracle. Reserve Codex for genuinely complex
new inference as required by AGENTS.md. Do not create a replacement
proof engine or infer policy from traffic equality. Future authorized
pilot remains a separate validation stage.
