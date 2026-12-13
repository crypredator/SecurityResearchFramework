# ERI local evidence report — final scoped acceptance

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
9b2ba768d4196f8f23798d358f7d81fdeaac4705. Local Commander used.

## Implemented report contract

New src/srf/integrations/local_review_report.py produces a local draft
from a trusted ASA/ERI packet and the four explicitly supplied original
materials. It calls replay_packet and includes indexed observations only
when both material/contract pairs reproduce. Input or result mismatch
withholds all observations and declared disposition, adding a missing
reproducible_packet context item. Invalid inputs retain existing errors.
The report explicitly records caller-supplied origin, unverified
authenticity, ownership, contract authority, authorization and independent
origin; missing source/configuration relationship, runtime behavior,
effective settings and contract completeness; pending human privacy
review and sharing approval not established. Assessment is unresolved;
report disposition is HOLD, including when all declarations match.

No raw values, names, paths or hashes are projected; output can still be
sensitive. Replay checks consistency, not independent corroboration or
authenticity. Trusted in-memory input only, no untrusted deserialization.
No automated publication, report approval or security finding.

Existing local_review_packet CLI now accepts exact --report, mutually
exclusive with --details. Default projection unchanged. The report
mode builds and reproduces a fresh packet from the same selected bytes;
it is not a historical replay against a previously saved record.
Example:
python -m srf.integrations.local_review_packet module.py source-contract.json settings.toml config-contract.json --report

## Diagnostic report review

Actual synthetic sample: direct annotated Python declaration matches;
TOML declared value differs from explicit expectation. Both pair replays
reproduced. Observations identify Python requirement 0 match and TOML
requirement 0 value_mismatch. Declared disposition review_required.
The output contains all previously missing C2/C4/C6 contextual fields.
C2: unknown authority explicitly stated, not established.
C4: relationship, runtime, effective settings and completeness unknown.
C6: local projection potentially sensitive, review pending, sharing
approval not established. C1/C3/C5/C7/C8 remain qualified by indexed
observations, separate status and explicit unresolved assessment.
This is a self-review of a synthetic draft, not independent rubric
acceptance or an authenticated authority/privacy determination.
Human review remains pending; do not score as independently approved.

## Acceptance

15 new synthetic tests, including input drift in each role, result
mismatch, no automatic approval, privacy projection, fresh output,
actual report CLI subprocess, conflicting options and rejected input.
Initial report-only focused run 69 passed; Ruff import order fixed.
Extended focused run 73 passed in 0.66s. Final combined focused
R2-R10+ASA+ERI: 530 passed in 7.62s, zero failures or skips.
Coverage: report 15 statements/2 branch outcomes, 100%; packet 73
statements/18 branch outcomes, 98% (subprocess main guard unmeasured).
Scoped Ruff, Format, Compileall, Pip Check and tracked Git Diff Check PASS.
Final shell command exited 1 solely because Get-FileHash array splatting
was incorrect; all preceding checks had exit 0. Separate corrected
hash command succeeded. Existing CRLF warnings.

Final SHA256:
local_review_packet.py f71f69475f8f02105009cbed979fe5e823f39f15c8ab96b452e6ed9c5f4a1869
local_review_report.py 7c316c1bb70e224c24881060066d097f1c09675a58327e7d1d58b5eff2bd3751
test_local_review_report.py 810d5791f7b11b7c6473a3e0efd4762853f02ec28322eeac8558f9aeca239cc5

## Handoff boundary

Standalone ERI declaration packet and report-draft scope accepted.
No native HAR evidence-decision integration, main GUI integration,
full-project regression, independent evaluation, real materials,
new dependencies, Codex, external target requests, commit or push.
ASA/ERI changes remain local. Broader ERI is not established by this
acceptance. Next evaluation milestone: Independent Benchmark for the
local declaration/report workflows, NOT STARTED; R3c independently
authored corpus and two blinded reviewers still unavailable. No claim
of vulnerability discovery accuracy or product readiness. Alpha NO-GO.
