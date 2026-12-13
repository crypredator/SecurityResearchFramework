# R3c independent review agreement accounting — technical acceptance

Local Commander; baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
9b2ba768d4196f8f23798d358f7d81fdeaac4705.

## Implemented

src/srf/storage/review_agreement.py provides score_review_pilot and a
local CLI for the exact twelve-case, two-reviewer R3c pilot. Manifest
is UTF-8 JSON, 1..16 KiB, exact fields schema_version (integer 1),
cases (12 objects, each exactly case_id and packet_version), reviewers
(two distinct neutral labels). Unique case IDs; existing R4 label
validation; duplicate JSON fields rejected. Records are existing
ManualReviewRecord instances / R4 JSON files, 0..24. Reject duplicate
case/reviewer pairs, wrong versions, unlisted cases/reviewers and invalid
records; never overwrite or silently count them. Caller establishes
authority and selects local files; no directory traversal or collection.

Outputs: per-reviewer rating/disposition counts, explicit missing records,
paired/expected/missing criterion and disposition counts, exact agreements
per criterion and overall, local case-index/reviewer-slot missing entries,
disagreement indices and rating pairs. No case IDs, reviewer labels or
paths projected; results still potentially sensitive. UNKNOWN can agree
with UNKNOWN but is not PASS. Dispositions are derived from ratings,
not authenticated original judgments. Numeric threshold met only if
all 12 cases paired, >=87/96 criterion matches and >=11/12 derived
disposition matches. Independent gate always HOLD pending human
validation; even full numerical agreement cannot certify independence,
critical misses, rationale, ambiguity resolution or release readiness.

## How to run

Follow docs/specs/REPORT_REVIEW_R3C.md and INDEPENDENT_REVIEW_HANDOFF.md.
Coordinator creates a frozen manifest outside Git, including exactly 12
case IDs/versions and the two actual reviewer labels. Schema illustration
(incomplete, not a valid pilot manifest):
{"schema_version":1,"cases":[{"case_id":"case-01","packet_version":"v1"}],"reviewers":["reviewer-a","reviewer-b"]}
Use all 12 actual case entries; labels must match the existing rating
records. Keep the separately frozen evidence bytes, hashes, author
rationales, written reviewer passages, conflicts and adjudication
locally; this manifest is not a substitute for them.

After collection, explicitly provide manifest and rating file paths:
python -m srf.storage.review_agreement manifest.json rating01.json rating02.json
Add the remaining explicitly selected files as arguments (up to 24).
No-record invocation reports missing pairs, not a successful evaluation.
Exit 0 means accounting completed; exit 1 invalid input/read failure;
exit 2 invalid arguments. No automatic writing or sharing. Do not treat
a synthetic test's numerical scores as real reviewer results.

## Acceptance

31 new synthetic arithmetic/validation/CLI tests; initial focused
108 passed in 0.52s. Final combined focused R2-R10+ASA+ERI+GUI+R3c
569 passed in 8.01s, zero failures or skips. Module coverage 96%
(124 statements, 5 missed; 58 branch outcomes, 2 partial; unmeasured
lines 205,227,230-231,235). Actual subprocess CLI tested.
Scoped Ruff, Format, Compileall, Pip Check and tracked Git Diff Check
PASS (existing line-ending warnings). No full-project regression.
Source SHA256:
041b5195f01fec4818aad0297bb42a5c57a1e60810dcd0b83c792d6fc83091ff
Test SHA256:
cd03d29410eff051b454b26b5c1cc266ed161de32a0f83a07a2c14244b7abc28

## Gate

No actual independently authored report set, reviewer submissions or
adjudication identified in the checked project records; none created
or impersonated by ChatGPT. Existing external TOML subset result remains
unchanged (19 cases, 34 supported scalar matches). No expanded TOML run
in this cycle: it cannot resolve the independent report-quality gate.
No new independent vulnerability-discovery holdout or accuracy result.
R3c coordination, collection instructions and numeric accounting now
ready for actual external submissions. Empirical acceptance remains
HOLD. No further accounting infrastructure required for the fixed pilot.
Local Product Integration scoped PASS remains unchanged. Final Regression
& Acceptance separate and not started; Alpha NO-GO. No new dependencies,
Codex, external target requests, real research data, commit or push.
