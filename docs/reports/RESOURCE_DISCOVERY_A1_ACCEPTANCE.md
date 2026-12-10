# Resource Discovery A1 acceptance

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: accepted local standalone auxiliary adapter; not integrated discovery.

ChatGPT implemented resource_observations.py, public exports and 14
independent tests without Codex. The adapter runs the bounded baseline
pipeline after explicit scope classification, retaining existing native
individual user/tenant/resource/owner reference signals with exact
request and occurrence membership. Fixed source/trust labels, deterministic
IDs, 2000-observation limit and visible incomplete/excluded/unresolved/
omitted counters. No raw selectors or values, findings, ownership,
authorization, dispatch, semantic proof or source isolation claims.

Focused tests: 14 passed in 1.77 s with coverage, 94/95 executable
lines (99%). Full regression: 2916 passed, 0 skipped, 0 failed in
37.09 s; GUI test previously skipped ran in this session. Ruff,
scoped format, compileall, pip check and git diff --check passed.
Initial formatting diagnostics were corrected by Ruff format before
final checks. Existing prior benchmark modifications remain local.

Diagnostic run on all four frozen holdout v1 imports: identity stages
complete, zero matching reference observations in every application,
no incomplete reports from this adapter. This is not a detection gain.
The old corpus is already seen and must not be used as an independent
holdout for future tuning. Existing native collection/field vocabulary,
Review Queue and verification rules unchanged. No active requests,
new dependencies, real HAR, external reviewer or manual GUI inspection.

Next: bounded structural resource observation algorithm with explicit
matching semantics and separately authored controls. See
docs/specs/RESOURCE_DISCOVERY_A1_OBSERVATIONS.md.
No commit or push without separate AGENTS.md authorization.
