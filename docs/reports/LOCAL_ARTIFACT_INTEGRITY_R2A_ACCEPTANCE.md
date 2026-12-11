# R2a - local artifact integrity primitive: focused verification

Date: 2026-12-11. Status: focused checks PASS; full R2 not accepted.
Local HEAD and remote main: 924aab57a237a583261c999a4a7013497aea40aa.
Pre-existing dirty worktree preserved; no commit or push.

## Implemented
Standalone src/srf/integrations/artifact_integrity.py, stdlib only.
Explicit immutable bytes and caller-declared source/config/dependency kind.
Exact SHA-256 and length retained in immutable local receipt; comparison
against a separately trusted receipt, no authenticity claim.
Default/hard per-call limit 8 MiB; caller may reduce the cap.
Fixed validation errors, no raw payload or path retained; public_summary
excludes digest and length. Local receipt is not a public export DTO;
generic serializers may expose its fields. No file collection, parsing,
execution, network, credentials, inference or production integration.

## Verification
25 focused synthetic tests passed (0.14s), no failures or skips.
Scoped Ruff check and format (2 files), scoped compileall, pip check PASS.
git diff --check PASS on tracked changes; existing CRLF warnings only.
New untracked files are not included in that git diff check.
No full regression rerun, coverage measurement, independent external
review, manual GUI, Codex, dependencies, real data or active requests.
No claim of discovery effectiveness, source authenticity, semantic proof,
full file import, global resource bounds, or full R2 acceptance.
The R1 full regression count remains historical, not a new test result.

## Next
Review a bounded, user-selected local file input adapter and privacy
boundary independently; keep this primitive disconnected from
automated target analysis and verification workflows.
