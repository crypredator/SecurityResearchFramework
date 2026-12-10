# G3c Conditional Policy Premise Reasoning — acceptance

Date: 2026-12-10
Status: accepted locally; not published.
Published base: 11f8301bbb1484870c0412d6cf1020aaf60b2095.

Reviewed actual Codex algorithm (192 lines before formatting) and Git diff.
Exact nested model reconstruction, bounded scalar/tuple validation, typed
equality, canonical pairs and semantic groups, existing outcome table,
conditional alternatives and fixed invalid_input diagnostics conform to
the core contract. No substantive algorithm changes; Ruff formatting only.
Corrected independent multiple-change test fixture: allowed_role was admin
in both original scenarios; use operator for both updated role fields.
The assertion still requires exactly two changed fields.

Recovered previously interrupted adapter and public exports rather than
replacing them. A temporary redundant file created during recovery was
removed; no preexisting user work deleted. Adapter calls reason_over_contexts
once and preserves full native report, descriptor and exact outcome/evidence
bindings. Added selection and complete digest membership checks; exact
origin+path match to selected request before premise projection, including
inconclusive contexts. Reuses native document models and unique JSON
decoder. No raw premise values retained in output. Missing document with
native inconclusive outcome can remain not_provided; blocked remains
blocked. For inconclusive documents, invalid means unprojectable, not
necessarily syntactically invalid. A native evaluated document outside
G3c's narrower scalar bounds fails closed with fixed invalid_input rather
than synthesizing an outcome. No independent truth or causal proof.
The public API is reason_over_policy_premises; pure comparison accepts
typed synthetic inputs, not independently authenticated evidence.

Focused: 61 passed in 2.82 s, algorithm 86/91 lines (95%), adapter 78/89
(88%), combined 164/180 (91%). 22 additional integration/adversarial tests
in test_policy_premise_adapter.py, including all four native rules, actual
owner counterfactual, byte-equivalent documents, invalid origin/path/schema/
message binding, blocked/unaccepted/missing, unsupported rule, source replay,
metadata mismatch, eight contexts/28 pairs, bool/int distinction and fixed
errors. Not exhaustive; 16 lines remain uncovered. Initial model+oracle
37 passed; recovered two additional missing-document checks (39 passed).
Full regression: 3347 passed, 0 failed, 0 skipped in 51.08 s.
Ruff full, format all 15 changed/new Python files, compileall, pip check,
git diff --check passed (CRLF warnings only). Automated GUI tests passed;
no manual GUI inspection. V1-V5 hashes unchanged. Commander local and
GitHub connector independently verified HEAD/main same published SHA.
No active testing, real HAR, new dependencies, external audit, commit/push.

Next: freeze independent synthetic applicability/discovery benchmark
and define bounded automatic hypothesis discovery contract; avoid
treating G3c conditional comparisons as measured discovery improvement.
No comparative superiority or production release readiness established.
