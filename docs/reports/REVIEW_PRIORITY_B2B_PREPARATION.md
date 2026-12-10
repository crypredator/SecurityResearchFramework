# Review Priority B2b preparation

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: models and context accepted; algorithm pending Codex.

ChatGPT prepared review_priority_models.py, review_priority_context.py,
five focused preparation tests and the independent pending acceptance
suite tests/acceptance_review_priority.py, plus exact technical contract
docs/specs/REVIEW_PRIORITY_B2B.md. Context includes retained B1
observations, existing-review membership, exact target cohort IDs
(minimum occurrence ID, not hash of URL), category and source refs.
No raw URL or field values in output. The proposed greedy ordering
maximizes local context diversity heuristically, not risk or
independent corroboration. Existing review remains untouched.
Firecrawl reviewed public OWASP API3:2023 guidance; distinction between
property presence and unauthorized access retained. The ordering is
an SRF design decision, not an OWASP algorithm. Commander used for
local edits/checks. No external scan or transfer of research data.

Focused preparation tests: 5 passed in 2.20 s, 116/118 executable
lines (98%); context 24/26 (92%), models 92/92 (100%).
Full regression: 3064 passed, 0 failed/skipped in 42.92 s.
Ruff (one import order corrected), scoped format (four Python files),
compileall, pip check and git diff --check passed.
The pending algorithm suite is intentionally not auto-collected and
was not executed. No algorithm coverage or detection improvement claim.
No manual GUI inspection. Earlier benchmark hashes unchanged.
Local HEAD unchanged; existing uncommitted changes preserved.
No commit/push, dependency changes, active requests or real HAR.

Next: Codex Astra 6.2 Very High creates only
src/srf/analyzers/review_priority.py per contract. ChatGPT independently
reviews, accepts, integrates, and benchmarks equal per-HAR budgets
against B2a ID order on a separate frozen workload. Multi-category,
validated-value semantics and actual evidence correlation remain open.
No automatic default GUI activation or release claim.
