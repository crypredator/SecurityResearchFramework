# R8 - local direct dependency policy review: focused acceptance

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Added dependency_policy_review.py and test_dependency_policy_review.py.
Implemented bounded TOML parsing, direct requirement membership comparison
with parser-produced R6 snapshots, exact-byte dual R2 receipts, conservative
not_evaluated statuses for markers/extras/direct references and standalone
CLI with aggregate default and explicit local details. No new dependency.
Optional and transitive dependencies, resolver behavior, deployment state
and security conclusions remain outside the contract.

42 new synthetic tests include PEP 440 comparisons, missing declarations,
unsupported cases, duplicate declarations, invalid input and bounds, privacy,
receipt mismatch and actual CLI subprocess. First focused run 42 passed in
0.93s; Ruff found two long lines and one import-order issue. Corrected
formatting and redundant exception type. Final combined focused R2-R8:
298 passed in 5.97s, zero failures/skips. Coverage for new module only:
125 statements, 1 missed; 38 branch outcomes, 1 partial; 99% measured
combined coverage. Line 196 main guard exercised in subprocess but not
captured by parent coverage. Scoped Ruff check/format, compileall, pip check
and tracked git diff --check PASS; existing line-ending warnings.
No actual user inventory assessed, full regression, GUI integration,
independent benchmark, publication, Codex or Desktop Commander. Local
Commander used. R3c empirical evaluation blocked; Alpha NO-GO.
This is a local own-project declaration consistency feature, not a new
vulnerability detector or evidence of improved discovery precision/recall.
Next: consolidate functional workflows and review practical usability.
