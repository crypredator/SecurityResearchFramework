# R9 - integrated local dependency change review

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
R7-R8 publication verified at b567908a6d47cc4dac4137a413f753e1726e5ff2
before R9 development.

New standalone module src/srf/integrations/dependency_review_cli.py
combines R7 inventory comparison and R8 direct dependency constraint
review against one fixed, explicitly supplied manifest. Inputs must
satisfy existing bounded local R6-R8 contracts. Uses existing readers,
no automatic collection or network access. The same manifest bytes
are used for both comparisons. Declaration order/index identifies
individual requirements, including duplicates. Counts cover every
observed before/after status pair. Optional details show status
changes with declaration index, name and constraint. A version
change can leave a requirement status unchanged. NOT_EVALUATED
remains distinct from satisfied and mismatch. No claim of historical
manifest identity, deployment state, causality or security verdict.

Usage:
python -m srf.integrations.dependency_review_cli pyproject.toml before.json after.json

Exact --details flag additionally includes sensitive local declarations.
Default output contains aggregate counts and receipt/declaration equality
flags, not paths, package names, versions or hashes. Aggregates may
still be sensitive; output is local-only, not an authorized public export.
Caller must choose authorized local files. Existing bounded receipt checks
are not atomic snapshots or locality guarantees. Errors exit 1 or 2 with
fixed messages and no partial stdout. Exit 0 means successful comparison,
not policy compliance.

11 new synthetic cases include integrated transitions, duplicate
declarations, equal inventories, unchanged status despite version text
change, invalid inputs, opt-in details and actual subprocess entrypoint.
Final combined focused R2-R9 run: 309 passed in 6.67s, no failures/skips.
Coverage of new module 96%, 41 statements, 1 missed (line 89),
8 branch outcomes, 1 partial. Subprocess main guard exercised but not
captured by parent coverage. Scoped Ruff check/format, compileall,
pip check and tracked git diff --check PASS; existing line-ending warnings.
No actual user inventory assessed, full regression, GUI integration,
independent benchmark, new dependencies or active target requests.
Local Commander used. No Codex or Desktop Commander. R9 local only.
R3c remains blocked; full Alpha NO-GO. This feature supports local
software maintenance; it is not a new vulnerability detector.
