# H7 cross-response identity assertion contrasts — local acceptance

Date: 2026-12-11. Published base 924aab57a237a583261c999a4a7013497aea40aa.
Local branch phase-16-9c-review-discovery. Alpha remains NO-GO.

## Implementation
New response_identity_contrasts.py projects accepted scoped response-side
assertion contrasts from the existing H1 transport context. Eligible
top-level JSON objects only, GET/200, no redirect, known strictly separated
exporter intervals, no negative/conflicting/ambiguous application signal.
Principal-like user_id/tenant_id/role assertions compared with owner_id of
an identified object and/or tenant_id of a target response. Exact typed
comparison only, same canonical origin and ordered visible header/cookie
metadata. All assessed anchors in that group must agree; malformed or
conflicting assessed anchors abstain. Scope gap suppresses contrasts.
Earliest completed equivalent anchor; bounded linear grouping, no pair
explosion. Unassessed rows counted; no inference that unseen rows agree.
No endpoint-name heuristics, authenticated identity, rule applicability,
verified provenance, independent corroboration, finding or dispatch.
Absent standard credentials explicitly distinguished. Same visible
metadata is not proof of same subject. Directory/projection, namespace,
delegation, tenant switching, caching and unobserved context remain
unassessed alternatives. No raw identifiers/credential values returned.

ResearchReview and ScopedInventoryReview local schema h7.v1 retain
ResponseIdentityReport. H1/H2 unchanged, original proof gates unchanged.
Policy Review shows exact target question labels and Cross-evidence
retains exact pair memberships and separate contrast IDs. No additional
native pass. No persistence migration; local in-memory report.
Model validators check question structure, scope, ID, pair and exact
message membership. Not a source-authentication mechanism.

## Frozen V9 comparison
Separate scripts/evaluate_response_identity_v9.py; V9 runner, model,
oracle, manifest, and older corpus bytes unchanged. Same 16 model runs,
15 distinct captures, 50 exchange instances. Local offline only.
| Metric | H1/H2 | H1/H2 + H7 |
|---|---:|---:|
| Exact positive target question | 2/7 | 3/7 |
| Positive targets with any question | 2/7 | 3/7 |
| Fixed targets with any question | 0/7 | 0/7 |
| Unique question-bearing exchanges | 4/50 | 5/50 |
| Question-bearing background exchanges | 2/34 | 2/34 |

+1 exact positive target (tenant), +14.29 percentage points, +50%
relative. Two response contrast questions and two exact source pairs:
object faulty (already marked by H1), tenant faulty (new target).
Two extra pair memberships are review burden, not independent evidence
or measured analyst time. Hidden-policy pair identical passive output.
No finding or dispatch. V9 is seen, author-created, not representative
or independently labelled. No claim of general real-world recall or
precision. BFLA, BOPLA, workflow and billing still not covered by exact
questions. Field vocabulary is intentionally narrow. No tuning to
specific endpoint names; further diverse validation needed.

## Acceptance
34 new tests, 67 focused passed (12.17 s), 156/166 executable lines
covered (94%, 10 uncovered). Initial Ruff line length/import issues
corrected. Checked equal/unequal typed identifiers, malformed/conflicting
anchors, repeat anchors, context/header/cookie separation, scope gap,
time overlap/reversal/unknown, transport and application failure, parse
limits and resource limits, raw-value omission, strict false authority,
nested model revalidation, cross-report binding and V9 gain. Full
regression 3520 passed, 1 skipped, 0 failed (55.43 s). Tk skip:
invalid command name tcl_findLibrary. Ruff full, format 43 changed/new
Python files, compileall, pip check, git diff --check passed.
V1-V9 exact corpus/freeze hashes verified unchanged. CRLF warnings only.
Commander used locally; delayed results recovered. No Codex, actual HAR,
live requests, dependency changes, manual visual review, external audit,
commit or push. No new proof engine.

## Next
Capability and permission reasoning: inspect observed explicit capability
contracts and typed operation relationships before candidate inference.
Do not equate role/path/name strings with policy or assume a generic
false capability forbids every operation. Use diverse negative controls
and quantify exact target question gain against frozen V9, separate
observations from authorization. Then business invariant reasoning.
