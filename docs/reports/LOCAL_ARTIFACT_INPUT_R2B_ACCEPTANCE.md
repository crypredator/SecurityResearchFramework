# R2b - bounded local file integrity adapter: focused verification

Status: focused checks PASS; full R2 not accepted.
Local HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Pre-existing dirty worktree preserved; no commit or push.

## Implemented
src/srf/integrations/local_artifact_input.py: explicit caller-owned open
binary FileIO handle only. Regular file, readable, offset zero, bounded
read, EOF and before/after metadata consistency checks. Returns existing
R2a receipt, no retained content/path; public summary unchanged.
Default/hard per-call payload limit 8 MiB. No filesystem discovery, path
opening, content interpretation, execution, network or engine integration.
Caller owns handle selection, locality, authority and lifetime. Metadata
checks do not guarantee a stable snapshot against concurrent mutation.
Generic serialization of local receipt may disclose digest and size.

## Verification
32 new tests; R2a + R2b 57 passed in 0.34s, zero failures or skips.
First combined run 52 passed/5 failed due to global os.fstat mocking
interfering with pytest; isolated mocks to adapter namespace, unchanged
assertions. Ruff line length/format corrected. Final full-repository
Ruff check, four-file format, compileall src/tests/scripts, pip check,
tracked git diff --check PASS; existing CRLF warnings.
Untracked files are not included in the tracked diff check.
No full pytest regression, coverage, external audit, manual GUI, Codex,
new dependencies, real data, active requests or production engine changes.
No semantic inference, independent authenticity or discovery claim.

## Next
Review privacy-safe local receipt handling and explicit user selection
boundary independently; keep the standalone utility disconnected from
automated target assessment or execution. Full R2 and Alpha remain open.
