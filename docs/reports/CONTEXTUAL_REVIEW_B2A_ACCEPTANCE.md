# Contextual Review B2a acceptance

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: accepted locally, opt-in projection baseline.

ChatGPT implemented contextual_review.py, public exports and 15
independent tests. GitHub plugin independently read main SHA, matching
local HEAD. Context7 checked Pydantic documentation for unchecked
model_copy updates and nested validation (served v2.14.1; local
installed v2.14.4). Builder uses fresh internal reports rather than
accepting caller-created reports. Commander used for local edits/tests.
No Firecrawl research or cloud scan; no new dependencies or Codex.
This is straightforward projection and budgeting, not a ranking engine.

One row per exact occurrence, original native task membership plus
A2/B1 references. Preserve all prior review and retained observations.
Default budget 0 leaves B1-only entries as inventory. Explicit budget
0..512 selects by occurrence ID, not risk. Common acceptance and exact
source occurrence/request/response membership checks; upstream
incompleteness preserved. No findings, authorization or dispatch.
See docs/specs/CONTEXTUAL_REVIEW_B2A.md.

## Diagnostic on seen V3 (not independent validation)

Budget per HAR | Existing | Optional | Inventory | Violation | Benign | Unknown
--- | --- | --- | --- | --- | --- | ---
0 | 5 | 0 | 14 | 3 | 2 | 0
1 | 5 | 4 | 10 | 4 | 3 | 2
2 | 5 | 7 | 7 | 4 | 4 | 4
512 | 5 | 14 | 0 | 7 | 8 | 4

Four synthetic HARs, 32 exchanges, 11 modeled violations.
All 19 retained marked occurrences visible in every run. Workload
5/32, 9/32, 12/32, 19/32 respectively; review recall 3/11, 4/11,
4/11, 7/11. This is a budget diagnostic, not measured analyst time,
true security ranking or representative accuracy. Budgeted inventory
can include modeled violations; no suppression or safety verdict.

## Verification

Focused: 15 passed in 3.04 s, 88/93 executable lines (95%).
Full regression after public exports: 3057 passed, 2 skipped,
0 failed in 37.19 s. Two GUI skips from Tk initialization:
tcl_findLibrary unavailable and tk.tcl/classicTheme.tcl read failure.
Ruff, scoped format (three Python files), compileall, pip check,
git diff --check passed. No manual visual GUI inspection. No
active traffic, real HAR, external code transfer or publication.

Next B2b design: defensible evidence features, multi-category/value
shape semantics and evidence-aware prioritization with separate
benchmark; do not tune only on seen V3. Existing defaults unchanged.
No commit or push without separate AGENTS.md authorization.
