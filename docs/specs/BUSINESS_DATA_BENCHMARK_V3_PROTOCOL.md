# Business Data Benchmark V3 protocol

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Evaluated local implementation: baseline discovery, A2, B1.
Frozen corpus: scripts/business_data_holdout_v3.json
SHA-256 before evaluation:
af3e57f3d5a3d4ddf416350f6224b975fd47dd773943d5cf0733510d78a58b9f

Four synthetic application captures, 32 exchanges, 11 modeled policy
violations, 16 benign controls, five unknown. Include compatible public
and restricted data pairs, unsupported aliases, nested data, conflicting
category coverage, missing body, denied response and misleading string
dates. Policy labels and semantic categories are separate oracles.
The author knows the B1 contract. This is a new frozen diagnostic set,
not blind, external, representative or verified backend execution.

Run from repository root with development interpreter:
```powershell
& 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe' -m scripts.benchmark_business_data_v3
```

Reuse the existing synthetic HAR constructor, excluding all oracle
metadata. Verify import completeness, exact occurrence membership,
request method/URL/status and common accepted-scope binding. Evaluate
the existing structural companion and B1 independently on the same
source, forbid network socket creation and address resolution. No
case mutation, finding promotion, sensitivity or authorization claim.
The B1 analyzer remains standalone; union is benchmark-side, not
a change to GUI or Review Queue.

Review metrics count distinct physical exchanges, not task count.
Prior = baseline union A2; combined = prior union B1. Additional
workload is B1 minus prior. Report overlap, labels, unknowns separately.
Review yield excludes unknown labels and is not vulnerability precision.
Single-category oracle counts exclude multiple, missing and unsupported
cases and null labels. Per category report oracle count, exact match
and emitted count. Semantic correctness here is authored meaning,
not a promise of B1's lexical contract. No-match, ambiguity, omission,
unassessed and unsupported are separate. A multi-category row can
contain valid data; abstention is a conservative current design choice.

V3 is now seen; do not tune against it then call it independent.
No claim of production performance or commercial readiness.
