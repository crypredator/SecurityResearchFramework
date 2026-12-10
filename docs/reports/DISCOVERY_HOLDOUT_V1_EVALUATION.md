# Discovery holdout v1 - evaluation report

Date: 2026-12-10
Published production baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: local benchmark infrastructure accepted; discovery coverage
limitations exposed, representative accuracy and release readiness open.

ChatGPT authored a new frozen 24-exchange synthetic corpus, benchmark
runner, five independent benchmark tests and protocol without Codex.
No production source changes. The corpus SHA-256 was recorded before
evaluation: 549b6920eeaa9cda5c44c37fbe86f1bb42aabb9e596e140f779bb311fc0189f1.
Labels are synthetic scenario oracles, not independently verified actual
backend behavior or policy truth. The corpus is separate from known
regression fixtures but not externally authored, blind or representative.

## Results

All four six-exchange captures imported completely. The public review
queue was called without selecting a rule or submitting policy context.
Nine modeled violations, eleven benign cases and four unknown cases.
Four queued violations, five missed violations, six queued benign,
five unqueued benign, zero queued unknown, four unqueued unknown.
Violation review recall 4/9 (44.44%), labelled queue yield 4/10 (40%),
benign review rate 6/11 (54.55%), review fraction 10/24 (41.67%).
Ten leads and ten tasks overall. These are review-workload metrics,
not confirmed-finding precision or actual vulnerability detection.
No unauthorized promotion, finding mutation or dispatch.

| App | Queued violations / modeled | Queued benign / benign | Tasks |
| --- | --- | --- | --- |
| library | 1/2 | 2/3 | 3 |
| payroll | 1/2 | 1/3 | 2 |
| shipping | 1/2 | 2/3 | 3 |
| workspace | 1/3 | 1/2 | 2 |

Queued violations: staff-export, foreign-bank, foreign-address,
foreign-invite. All four were sensitive-delivery review leads.
Missed: foreign-loan, foreign-salary, state-bypass, cross-tenant-count,
idempotency-effect. Separate diagnostic run of prepare_discovery_context
confirmed no passive catalog signals on those five occurrences.
Benign queued: self-profile, return-warning, own-bank, partial-success,
public-contact, public-example. Some are legitimate review work given
unknown policy; do not call them confirmed vulnerability false positives.

All four discovery reports incomplete: business and workflow stages
partial in every capture; payroll semantic and sensitive stages also
partial with a missing response body. All catalog scoped exchange
counts six; zero unknown/excluded exchanges, omitted/unresolved/scope
excluded signals. No claim that incomplete pipeline stages are the sole
cause of misses. No authorization context or backend effect attestation
in the HAR; some labels cannot be inferred from the observable data.

## Acceptance

Five new focused tests cover frozen integrity, checkout line endings,
label separation, metrics and repeatability. Both benchmark modules:
8 passed in 1.30 s. Full regression: 2901 passed, 1 skipped, 0 failed
in 34.64 s. The existing GUI skip is Tcl init.tcl unavailable.
Ruff, scoped format (five changed Python paths across both local
benchmark stages), compileall, pip check and git diff --check passed.
No manual GUI inspection, new dependencies, real HAR, active target
requests, external reviewer or comparative scanner run.

## Next development gate (proposed)

Investigate coverage of observable resource/identity, structured
response and state/effect evidence before changing lead ordering.
Design bounded, explicit review-only shape families with matched
benign controls, missing context and visible workload cost. Do not
infer ownership or privilege from numeric IDs, field names, URL
segments, or HTTP success. Do not infer backend effect from an isolated
response field. Separate policy-identifiable scenarios from information
theoretically ambiguous observations. Do not tune against v1 then call
v1 independent; freeze another corpus before evaluating improvements.
Independent conditional verification corpus and representative external
evaluation remain pending. Release readiness is not established.

Changes remain local together with previous development benchmark
work; explicit commit/push authorization is required by AGENTS.md.
See docs/specs/DISCOVERY_HOLDOUT_V1_PROTOCOL.md.
