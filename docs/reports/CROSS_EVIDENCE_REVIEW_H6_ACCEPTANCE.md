# H6 direct cross-evidence review acceptance

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Status: accepted locally; not published.

Added cross_evidence_review.py and cross_evidence_view.py, integrated
Cross-evidence tab in Scoped Inventory. Derives exact occurrence groups
from existing ResearchReview without native pass, new parser or schema
change. Revalidates consolidated report and exact G1/A1 membership.
Preserves typed ID namespaces and original singleton/pair/triple groups.
Native anchor and H2 signal IDs deduplicated within the same group.
Overlapping groups are not merged; no global independent evidence count.
No related-signal or G3 transitive expansion. Unresolved premise labels
and unassessed alternatives displayed. GUI checks exact source message
membership, permits explicit one/two-position verification navigation;
triple groups are not silently truncated. State observations retains
before/after navigation. No automatic context acceptance or dispatch,
risk scoring, finding promotion, evidence authentication or new detector.

5 new tests: actual shared native/H2 anchor deduplication, exact nontransitive
groups, empty/scope/import rejection, same-scope graph membership
substitution and Tk navigation. First compatibility run 36 passed,
1 Tk menu.tcl skip. Commander focused start_process timed out with no
response; verified no Python test process and unformatted test file before
retry. Recovered and final focused 42 passed in 7.13s, new modules
159/165 executable lines (96%). Six uncovered lines remain; structural
projection branch and two GUI source rejection paths not covered in focused
run. Full regression 3472 passed, 0 failed/skipped in 53.95s.
Ruff full, all 34 changed/new Python files format check, compileall,
pip check and git diff --check passed (CRLF warnings only).
Exact V1-V7 hashes verified unchanged. No manual GUI inspection,
actual HAR, active testing, external audit, new dependencies or Codex.
Commander used locally; no external source transfer or publication.

Next: consolidated synthetic Alpha benchmark and end-to-end workflow
validation before Alpha packaging. No claims of independent vulnerability
detection recall or complete hidden API coverage. Real-app evaluation
and external audit remain outstanding.
