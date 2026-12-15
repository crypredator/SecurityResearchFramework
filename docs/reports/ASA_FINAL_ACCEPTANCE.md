# Advanced Semantic Analysis — ASA-4/ASA-5 scoped acceptance

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy remains
9b2ba768d4196f8f23798d358f7d81fdeaac4705. Local Commander used.

## ASA-4 — reproducibility and evidence integrity

New src/srf/integrations/local_contract_workflow.py exposes reproduce_review
for trusted, locally produced ASA-2/ASA-3 review objects and explicitly
supplied immutable source/configuration and contract bytes. Exact receipt
types/kinds are checked. INPUT_MISMATCH means byte length/digest differs or
input exceeds the applicable shared budget; RESULT_MISMATCH means input
receipts match but recomputation differs; REPRODUCED means the recomputed
review equals the previous review. Invalid types/receipts are rejected.
Previous object is trusted local input, not an arbitrary untrusted
deserialized record. No signature, independent origin, authenticity,
authority, temporal provenance or runtime behavior is established.
No persistent evidence storage or automatic trust elevation.

## ASA-5 — unified local workflow

review_material combines ASA-1 structure and ASA-2 declaration comparison
for Python; TOML mode invokes ASA-3. Default aggregate projection excludes
identifiers, source text, literals, paths and receipt digests. Explicit
details add requirement indexes, status and fixed source reason codes.
No output is automatically saved or transmitted. Counts remain potentially
sensitive. Selected-file CLI uses R2 regular-file metadata and bounded
read checks followed by a second bounded read with receipt comparison.
Caller establishes authority, local path choice and exclusive control.
Not an atomic snapshot, filesystem sandbox or locality guarantee.

Usage:
python -m srf.integrations.local_contract_workflow python module.py contract.json
python -m srf.integrations.local_contract_workflow toml settings.toml contract.json
Optional exact --details for local indexed observations.
Exit 0 means successful review, not compliance. Exit 1 input/read failure;
exit 2 argument failure. No partial stdout on ordinary invalid input.
Replay is an in-memory API, not a persisted review record/CLI replay command.
Existing ASA-1..3 input contracts and limitations remain in force.

## Acceptance

19 new synthetic tests, including exact replay, input drift, altered
outcomes, receipt validation, projections, actual subprocess in both
modes, rejected inputs and changed second read. Initial focused run:
169 passed in 1.02s. Final combined focused R2-R10+ASA1-5 run:
457 passed in 6.74s, zero failures or skips. Workflow coverage 98%
(88 statements, 1 missed; 26 branch outcomes, 1 partial; subprocess
main guard not captured by parent coverage). Ruff/Format/Compileall
for all eight ASA source/test files, Pip Check and tracked Git Diff
Check PASS; existing line-ending warnings.
No actual user source/configuration or HAR, new dependencies, Codex,
Desktop Commander, external target requests, full-project regression
or independent benchmark. No main GUI integration, commit or push.

Workflow SHA256 286770dc9065eb68ccbc818bedbbfd501ad2f9ccc7ce37c61d56428d9bab651c
Test SHA256 a096152e2192236f8f95c955ca0ca8ea861c22a4148b4bf1dbce9960be129ad3

Disposition: ASA-1..5 scoped standalone local contract-review foundation
accepted. This is not a general semantic inference or vulnerability
discovery engine; no accuracy improvement claim. Product integration,
independent evaluation, full regression, R3c and Alpha release remain
open. ASA changes local only. Next phase boundary: Evidence & Reasoning
Integration, not started. Preserve distinction between observations,
declared contracts, reproducible results and verified real-world facts.
