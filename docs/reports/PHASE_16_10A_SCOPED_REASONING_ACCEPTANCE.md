# PHASE 16.10A - Scoped reasoning bridge acceptance

ChatGPT implemented scoped_reasoning.py, exports and synthetic tests
without Codex; this is integration of existing native algorithms, not a
new complex detection or reasoning algorithm. Baseline
a3cbf0481fb25037e71a0061546e0d21749208dc matched origin/main at task start.
Initial 22 tests passed (93% line coverage); extended 36 passed in
2.43 seconds, 82/82 executable lines (100%). Full regression: 2732 passed,
0 failed/skipped in 32.10 seconds. Ruff, scoped format, compileall and pip
check passed. Import order/format issues corrected during preparation.

Actual synthetic integration with all seven guided native rules preserved
Potential Finding only; owner-authorized fixture refuted; missing/stale
context abstained. Tests also cover stale/excluded scope, partial import,
wrong rule/revision/digest, selection validation bypasses, bounds, invalid
native dependency, report consistency, exact false authority flags,
context digest, no network/mutation and public exports.

No new dependencies, target requests, real captures, GUI integration,
independent external review or measured detection accuracy. Scope gate
requires all observed requests match; it does not authenticate original
bytes, transitive provenance or program authority. Existing native engines
and earlier GUI path unchanged. See specification for limitations.
