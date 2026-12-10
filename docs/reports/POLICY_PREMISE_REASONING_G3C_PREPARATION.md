# G3c — Conditional Policy Premise Comparison preparation

Date: 2026-12-10
Status: contract/models/independent tests prepared; Codex algorithm pending.
Local branch: phase-16-9c-review-discovery
Local HEAD: 11f8301bbb1484870c0412d6cf1020aaf60b2095
origin/main (Commander ls-remote): 11f8301bbb1484870c0412d6cf1020aaf60b2095
GitHub connector independently confirmed the same main SHA.

Recovery:
- Read the uploaded project master-prompt attachment (the local root
  SRF_MASTER_PROMPT.md path is absent).
- Read AGENTS.md and ACTIVE_CHECKPOINT.md, ROADMAP, PROJECT_STATUS,
  DEVELOPMENT_LOG and HANDOFF.
- Read PHASE 16.8B/8C/8E/8F, 16.10A/B/C, 16.11B and G3a/G3b contracts.
- Verified current uncommitted G3a/G3b files and branch. No destructive
  Git operations, commit or push.

Architecture decision:
Existing 16.8B/8C evidence readiness, 16.8F source linkage, 16.10C
conditional context reasoning and native read rules already exist. Do not
create a parallel policy proof engine. G3c is a bounded comparison of
semantic premise fields across explicitly accepted fixture contexts for
I01/I02/I03/D01. It groups byte-distinct semantically equal documents,
reports field deltas and native outcome transitions, and maps only the
exact owner_authorized/role_authorized native refutations to conditional
alternative candidates. It never authenticates policy truth, proves
causation, infers vulnerability, or promotes findings. G3b identity
equality candidates remain observations only.

Created:
- docs/specs/POLICY_PREMISE_REASONING_G3C.md
- src/srf/engines/policy_premise_models.py
- tests/test_policy_premise_models.py (16/16 passed)
- tests/test_policy_premise_reasoning.py (independent oracle; not run yet
  because Codex algorithm file does not exist).

Algorithm-only Codex target:
src/srf/engines/policy_premise_reasoning.py
Public pure function:
analyze_policy_premises(request: PolicyPremiseInput) -> PolicyPremiseReport
The models exclude raw premise values from serialization/repr. Codex must
revalidate nested values through exact __dict__ field inspection; model_dump
omits the sensitive value by design. No native engine calls, registry access,
I/O, network, finding creation or dispatch. ChatGPT owns adapter and exports
after independent algorithm review.

Checks before Codex:
- Model tests: 16 passed.
- Full regression excluding only the pending algorithm oracle:
  3302 passed, 0 failed, 0 skipped, 51.61 seconds.
- Ruff check: passed.
- Ruff format check: 11 Python files already formatted.
- Compileall: passed.
- pip check: no broken requirements.
- git diff --check: passed (existing CRLF conversion warnings only).
- GitHub connector and Commander remote main SHA match local base.
The algorithm oracle was deliberately not executed because the assigned
implementation is pending. No claim of G3c algorithm acceptance.

Plugins:
Remote Desktop Commander used for repository inspection, edits and tests.
GitHub connector used for independent main SHA verification.
Context7 not needed: this phase reuses Pydantic APIs already present in
the repository. Firecrawl not needed; no public research requested.
Daybreak/Codex Security not invoked: this is not an authorized security
audit task. No active testing, real HAR, credentials, new dependencies,
external source upload, commit or push.

Next:
Run Codex Astra 6.2 Very High on the narrow one-file algorithm contract.
After return, ChatGPT reviews the real source and diff, fixes small issues,
runs all algorithm oracle tests plus negative/adversarial tests, builds the
adapter around reason_over_contexts, exports the public API, then full
regression/static checks and acceptance documentation. Keep G3a/G3b and
G3c changes local; no publication without explicit authorization.
