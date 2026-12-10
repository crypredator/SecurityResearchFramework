# Review Priority B2b independent acceptance

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: accepted locally; opt-in integration complete; efficacy benchmark pending.

ChatGPT read actual Codex implementation review_priority.py and checked
working-tree status. Defensive reconstruction and bounded input validation
match the technical contract. Greedy choice uses pre-selection counts,
seeded by existing review, with stable occurrence-ID final tie-break.
Deferred inventory, exact reason fields, budget prefix invariance and
upstream incompleteness preserved. No independent proof or risk claim.
Initial independent acceptance: 34 passed in 13.44 s, 74/76 executable
lines (97%). One E501/format issue corrected by ChatGPT without changing
algorithm semantics; no further Codex assignment required.
Acceptance module moved to normal collection tests/test_review_priority.py.

## Integration

ChatGPT added prioritized_review.py and public build_prioritized_review
API with five integration tests. A single fresh zero-budget B2a report
is preserved as inventory; its private projection helper constructs the
B2b context. The selected/deferred plan is separate. Exact acceptance,
business observation/category/message membership, prior review membership,
completeness and budget checked. All prior tasks including non-B1 native
or structural tasks remain available. No existing default Review Queue,
GUI, proof gate or finding promotion changed. No attestation of arbitrary
caller-constructed reports. Target cohorts mean exact URL-string equality,
not resource, subject, response or authorization equivalence.

## Checks

Combined algorithm/context/integration tests: 44 passed in 13.86 s.
Algorithm 74/76 lines (97%), integration 33/34 (97%).
Full regression after public exports: 3103 passed, 0 failed, 0 skipped
in 48.24 s. Ruff, scoped format (eight Python files), compileall,
pip check and git diff --check all passed. GUI regression passed;
no manual GUI inspection. V1/V2/V3 hashes unchanged. GitHub plugin
independently verified remote main SHA matching local HEAD. Commander
used for local code, tests and docs. No cloud audit, active traffic,
dependency change, real HAR, private-data transfer or commit/push.

## Plugin policy and next gate

At user request, appended a connected-plugin usage policy to AGENTS.md:
consider applicable tools each phase, document actual use and blockers,
keep private data local, require explicit permission for sensitive
external transfer and active testing. No forced irrelevant tool usage.

B2b correctness is established only within the tested algorithm contract.
No measured improvement over B2a yet. Next freeze a new synthetic
workload with repeated target/category cohorts, matched benign and
unknown controls, then compare equal per-HAR budgets, diversity,
violation review recall, burden and deferred counts. No external
representative benchmark or release readiness claim. More expressive
multi-category and validated-value semantics remain open.
