# H12 — bounded interleaved business-event correlation

Date: 2026-12-11. Prerequisite H11 accepted locally. Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.

Extend existing H9 review-only relations, not their proof conditions.
Keep global accepted-scope coverage and strictly separated known exporter
intervals. Candidate scan starts at an eligible observed mutation, looks
back for the required same-target members and forward for the next one.
Only exact same target/context members may contribute to the existing
three/five-event predicates. A same-target unexpected operation is not
skipped. Across the window permit at most eight intervening observations
(13 total members at most). Each intervening observation must have a
different exact URL target group, same visible context excluding
Content-Type/Length as in H9, an eligible GET/200 object response, no
redirect, omitted/empty request body and no form params. H11 semantic
application-status gate must allow the read. No new parser/native pass.
Unknown, denied, malformed, missing, overlapping, context-changing,
mutation or otherwise ineligible events block the candidate. Keep
original H9 numeric, exact repeated payload and transition predicates.

Important: an eligible intervening GET is NOT proven noninterfering.
It may have side effects or affect the same underlying resource.
The relation is an observed-pattern question only, with interference
unverified, existing causality/identity/policy gaps, and additional
review question/alternative in Cross-evidence. No policy relaxation,
confirmed finding, credential use, execution, dispatch, risk score,
or independent evidence votes.

Metadata-only ordered main occurrence/request/response IDs remain
separate from ordered intervening occurrence/request/response IDs.
H12 question ID binds intervening IDs when present; H9 contiguous IDs
unchanged. Strict false interference flag. Cross-report validator
checks exact full global chronological span, no omitted row, bounded
length, original member roles and exact messages, intervening read
roles and different target groups. This checks structural membership,
not authentication or body truth of arbitrary serialized models.
Cross-evidence and scheduling include every main/intervening member;
GUI labels intervening positions and unverified influence. Existing
Verification Workspace remains limited to one/two positions. Local
H12 report schema, no persisted migration. O(N log N) sort plus
bounded O(N * 13) candidate scan, no all-pairs expansion.

Evaluate frozen V9/V10, no oracle labels enter analyzer and no corpus
changes. V10 is seen, authored and nonrepresentative. Replace one old
negative fixture asserting all interleaving blocks with failed-read
barrier; new tests assert positive context retention and negative
barriers. No Codex for routine bounded sequence matching.
