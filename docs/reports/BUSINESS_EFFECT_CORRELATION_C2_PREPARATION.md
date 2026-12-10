# Business Effect Correlation C2 preparation

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: output models and acceptance suite prepared; algorithm pending.

ChatGPT prepared business_effect_models.py, independent model tests,
pending tests/acceptance_business_effect_correlation.py, and the normative
contract docs/specs/BUSINESS_EFFECT_CORRELATION_C2.md. C1 source code
unchanged. C2 evaluates every retained mutation-method response exactly
once using adjacent snapshots within exact-target groups, strict
non-overlapping exporter intervals, global capture/scope gap abstention,
whole-cohort unknown/overlap abstention, and barriers. Outcomes describe
literal captured state-string equality or difference, never backend
effect, causality, authorization, invariant violation or vulnerability.
All evaluations retained within the 2048 input-row cap. Model validators
check counts, IDs, membership and local triple validity, not complete
global algorithm correctness or raw-source attestation.

Added C1 preflight diagnostic tests and real synthetic missing response,
missing status and invalid status HAR cases. First focused run: 40
passed, one failed because artificially removing an already imported
response violated Foundation preflight. Replaced that invalid fixture
with genuinely imported incomplete/invalid synthetic HAR cases, without
weakening preflight or changing C1 production code. Final focused:
43 passed in 2.40 s (35 C1 and 8 output-model tests), 217/226 executable
lines (96%); C1 146/154 (95%), C2 models 71/72 (99%).
Some projection/preflight error and invalid resolved-model branches
remain uncovered. Pending algorithm suite not executed or auto-collected.
It includes 25 local neighbor combinations, touching intervals,
whole-cohort overlap, capture gaps, malformed nested models, maximum
capacity and offline checks. Algorithm file confirmed absent.

Full normal regression 3149 passed, 2 skipped, 0 failed in 50.94 s.
Both skipped GUI tests due to unavailable Tcl init.tcl. Ruff, scoped
format (four Python files), compileall, pip check and git diff --check
passed; Git reported CRLF normalization warnings only. No manual GUI
inspection. GitHub plugin independently read main SHA, matching local
HEAD. V1/V2/V3/V4 frozen hashes unchanged. Commander local work.
No other plugin needed on this preparation phase; no external audit,
active requests, real HAR, new dependency or publication.

Next: user-provided model list identifies GPT-6.2 Astra; recommended
Very High reasoning if available in Codex. Codex creates only
src/srf/analyzers/business_effect_correlation.py per normative contract.
ChatGPT independently reviews, accepts, integrates and benchmarks.
No efficacy or release readiness claim. No commit/push without
explicit permission under AGENTS.md.
