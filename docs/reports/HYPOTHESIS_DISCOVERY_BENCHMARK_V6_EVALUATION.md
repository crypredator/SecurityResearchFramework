# V6 Identity-aware discovery coverage baseline

Status: evaluated locally; new development after publication of G3.
Published base: 57358d5909d066672601b3fa90ffe0d8c19294d9.
Frozen corpus: scripts/hypothesis_discovery_holdout_v6.json
SHA-256: 9b6291163eb7b960315e94dec7be3c56e21398d58fe47b9bebce62aebbcc8b1e

Four synthetic GET-only HARs, 24 occurrences; 6 modeled policy
violations, 14 benign controls, 4 unknowns. Corpus and protocol frozen
before first execution. Labels and rationales remain outside HAR.
The author knows G1/G3, so this is not blind, external or representative.

| Inventory | Modeled violations | Benign | Unknown | Unique workload |
|---|---:|---:|---:|---:|
| G1 native/A2/B1 | 3/6 | 4/14 | 0/4 | 7/24 |
| A1 references | 4/6 | 8/14 | 2/4 | 14/24 |
| G3 relevant equality membership | 2/6 | 6/14 | 2/4 | 10/24 |
| Union | 5/6 | 9/14 | 3/4 | 17/24 |

The union adds 10 occurrences: 2 modeled violations, 5 benign,
3 unknown. Modeled review coverage 50% to 83.33%; labelled yield
42.86% to 35.71%; benign inventory rate 28.57% to 64.29%.
These are inventory metrics, not detected vulnerabilities or
actual false positives. All four reports incomplete; physical
imports complete and exact scoped occurrence accounting preserved.
No assertion of full analyzer coverage or identity proof.

Remaining miss: functions/e0, a modeled privileged operation without
A1 reference, retained relevant identity equality, or G1 native/A2/B1
membership. A role assertion and a successful response do not prove
the oracle privilege policy. Do not tune a path or role signature to
this seen case. Future H1 must preserve review questions and gaps,
use independently supplied policy when available, and measure on a
new frozen corpus. See HYPOTHESIS_DISCOVERY_BENCHMARK_V6.md and
AUTOMATIC_HYPOTHESIS_DISCOVERY_H1_DESIGN.md.

Four new tests passed in 0.87 s: oracle isolation, hash tampering,
LF/CRLF checkout equivalence, deterministic exact accounting.
No production analyzer changes or external transfer. No Codex
needed for baseline/protocol. No active testing, actual site,
new dependencies or release claim.

Full regression: 3350 passed, 1 skipped (Tk init.tcl read error),
0 failed in 52.38 s. Ruff, two-file format, compileall, pip check,
git diff --check passed. No manual GUI inspection. Commander used
locally; GitHub plugin confirmed publication of G3 before V6 began.
V6 and H1 design remain local, no second commit/push in this turn.
