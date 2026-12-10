# Discovery holdout v1 - frozen synthetic scenario evaluation

Date: 2026-12-10
Production baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Corpus: scripts/discovery_holdout_v1.json
SHA-256 recorded before first evaluation:
549b6920eeaa9cda5c44c37fbe86f1bb42aabb9e596e140f779bb311fc0189f1

This is a new scenario set, authored and labelled by ChatGPT; it is
separate from the existing regression fixtures, not independently
labelled by an external expert, blinded or representative. No real HAR,
live server, external target, credentials or new dependencies are used.
The oracle is the written synthetic application scenario, not an actual
backend execution or independently verified vulnerability.

Four application families (library, payroll, shipping, workspace),
six exchanges each, one HAR per application, all allowed by a synthetic
local manifest. Labels: 9 modeled policy/state violations, 11 benign
responses and 4 unknown scenarios. Label/rationale are not part of HAR
input. The HAR does not contain real authentication context or backend
effect attestations. Some modeled violations intentionally cannot be
proven or even distinguished from benign cases on these observations.
No manual selection of a verification rule or supplied policy context.

Run in the existing development venv:
```powershell
& 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe' scripts/benchmark_discovery_holdout.py
```

The runner validates the frozen corpus (LF/CRLF checkout equivalence
only), produces new HAR bytes, imports them, accepts the synthetic scope
and calls the actual public build_review_queue API. Source exchange count,
original position, request method, URL, response status and unique
occurrence identity are checked before scoring. A lead spanning two
exchanges marks each member as queued. Multiple leads per exchange count
only once. Unknown labels are separate from violations and benign labels.
No lead can promote a finding, grant authorization or enable dispatch.
Network socket creation and address resolution are forbidden during the
evaluation.

Metric unit: exchange with at least one review lead. Violation review
recall = queued violations / all modeled violations. Labelled queue yield
= queued violations / queued known labels. Benign review rate = queued
benign / all benign. Review fraction = all queued / all exchanges.
These are review workload metrics, not confirmed-finding precision,
autonomous vulnerability proof or proof of absence. A benign lead may
be appropriate when the necessary policy is not observable. Unknown and
unqueued cases are not evidence of security. Undefined ratios are null.
Report import status, incompleteness, leads, tasks and evaluation elapsed
seconds by app; retain all scenario rows including misses.

The corpus must stay unchanged as a historical baseline. After viewing
results, it is no longer an unseen holdout for future tuning. Any new
detector improvement is development work against these observations
and must be evaluated on another frozen, separately authored scenario
set with matched benign controls and realistic multi-exchange traffic.
A representative external benchmark and conditional verification on
new independent policy fixtures remain open. No release authorization.
