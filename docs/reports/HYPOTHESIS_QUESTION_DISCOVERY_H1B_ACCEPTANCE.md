# H1b — bounded policy review question discovery acceptance

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Status: accepted locally; not published.

Reviewed the actual Codex 200-line source against the H1b contract.
The core selector is straightforward; much of the file is defensive
validation. No substantive algorithm changes required; ChatGPT formatted
the file and ran all checks. Delegating this routine selector and its
validation to Codex was unnecessarily expensive. User explicitly
tightened the budget boundary. AGENTS.md now requires ChatGPT to own
validation, routine filtering/grouping/deduplication, adapters, tests
and acceptance; Codex only receives a compact genuinely complex
algorithm contract and minimal interfaces, not acceptance tests.
No further Codex run requested. Existing safety checks preserved.

Initial independent oracle 30 cases plus 21 prior H1a/H1b context tests
passed (51 total, 3.38 s). Renamed pending oracle to
tests/test_hypothesis_question_discovery.py for automatic regression.
Added hypothesis_question_review.py and public build_policy_question_review.
Fresh source-bound context prepared once, one native pipeline, exact
returned context binding. No default queue or GUI changes. Eight added
integration/adversarial tests: exact scope and source membership,
no source mutation or raw markers, one native pass, cross-import
substitution rejection, scope rejection before native dispatch,
aggregate graph/reference budgets, malformed digests and primitive
types, inconsistent graph kinds, exact type and field-set guards.
59 focused passed in 3.48 s; algorithm 114/114 and adapter 12/12
executable lines (100% line coverage, not exhaustive correctness).
All 30 original oracle cases are now in normal pytest collection.
Full regression 3408 passed, 2 skipped, 0 failed in 51.28 s.
Two GUI skips: Tcl/Tk desktop session unavailable, tcl_findLibrary.
Ruff full, ten-file format, compileall, pip check, git diff --check
passed; CRLF warnings only. V1-V6 exact working-tree hashes unchanged.
No manual GUI check, independent backend oracle, external audit,
active target requests, real HAR, new dependencies, commit or push.
Commander used for source inspection, edits and tests. No external
code upload or new Codex execution during acceptance.

Scope: exact GET/200, no redirect, eligible JSON container, exact
object/tenant anchors, one question per occurrence/kind, all rows
retained. REVIEW_ONLY and UNKNOWN applicability; no finding creation,
verified policy, identity or authorization. BFLA/BOPLA/sensitive
delivery extensions and independent performance evaluation remain
pending. H1b does not fix the V6 function-policy miss. Next: new
frozen paired synthetic evaluation of question coverage/workload
and separate bounded extension design. Routine evaluation is
ChatGPT-owned, no Codex.
