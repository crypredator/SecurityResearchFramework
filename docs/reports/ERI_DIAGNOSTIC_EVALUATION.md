# ERI diagnostic evaluation — self-authored controls

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Local Commander. Production modules unchanged.

## Functional diagnostic

Added tests/test_eri_diagnostic.py with 30 explicit cross-product cases:
five Python conditions (four declaration statuses and empty contract) by
six TOML conditions (five declaration statuses and empty contract).
Expected disposition matrix specified before execution. Observed individual
statuses and role ordering checked against the specified cases.

All 30 cases passed. Expected/observed aggregate disposition counts:
DECLARED_MATCH 1, REVIEW_REQUIRED 26, INCOMPLETE_CONTRACTS 2,
NO_REQUIREMENTS 1. This is a designed truth table, not a population
estimate or an independent benchmark.

Three further controls passed:
- Reordering source requirements changes their indexed order; prior
  contract receipt rejects the reordered bytes during replay.
- A comment-only TOML change preserves projected observations but
  produces a different receipt and INPUT_MISMATCH during replay.
- A direct Python declaration followed by rebinding still matches
  syntactically; the projection explicitly excludes runtime conclusions.

New diagnostic: 33 passed in 0.12s. Final combined focused R2-R10+ASA+ERI
regression: 515 passed in 5.51s, zero failures or skips.
Ruff/Format/Compileall for new test, Pip Check and tracked Git Diff Check
PASS (existing CRLF warnings). New test SHA256:
727b35f3577a49090e53b5fdc87e79e87d8429dbcd8fc5d19671e893f6a534a0

## R3b review of one actual machine-generated result

Synthetic sample: Python direct declaration sample with return annotation;
TOML section.quantity literal 13, explicit requirement equals 12.
Actual packet_result(details=True) emitted:
- python requirement 0: match, empty reasons.
- toml requirement 0: value_mismatch.
- disposition: review_required.
- scope: two_separate_caller_supplied_local_contracts.
- limitations: Declaration review only. No cross-source relationship,
  authenticity, runtime behavior or security conclusion established.

Manual diagnostic against R3b C1-C8, considering the projection as a
candidate local report and retaining the synthetic inputs for review:
C1 PASS: individual observations, disposition and limitations separated.
C2 UNKNOWN: caller-supplied scope and authenticity limitation present;
authority of the supplier and contract is not explicitly addressed.
C3 PASS: material role and requirement index resolve against retained
synthetic inputs; projection has no raw names, values, paths or digests.
C4 UNKNOWN: no inferred relationship; missing runtime context broadly
qualified but concrete contextual uncertainties are not enumerated.
C5 PASS: disposition traceable to value_mismatch and limited to declared
contract comparison.
C6 UNKNOWN: no private data in sample projection, but no explicit
privacy/sharing decision or pending approval statement.
C7 PASS: no equality or digest-based proof of a finding claimed.
C8 PASS: review_required retained; no confirmed security conclusion.

Five PASS, three UNKNOWN; disposition HOLD for treating this machine
projection as a finished human report. This is a manual self-review
diagnostic, not an automatic scoring result, independent review or
defect in the documented machine-projection contract. No public sharing
approval. A complete report requires explicit authority/context and
privacy/sharing information from its reviewer.

## Independent gate

R3c remains blocked: no 12 independently authored reports, two blinded
reviewers or adjudication results. Proposed R3c acceptance targets
87/96 criterion pairs, 11/12 dispositions and zero critical misses
remain unmeasured. No independent detection benchmark was performed.
Do not invent precision/recall, agreement or product readiness metrics.

No actual research inputs, active target requests, new dependencies,
Codex, full-project regression, main GUI/engine integration, commit or
push. Diagnostic accepted within its narrow scope. Next prerequisite
for independent evaluation: independently authored benign report packets
and two separate reviewer ratings under REPORT_REVIEW_R3C.md.
