# PHASE 16.10B - Source replay acceptance

ChatGPT implemented source_replay.py, replayed_reasoning.py, exports and
synthetic tests without Codex on clean baseline
89eabe92aa86d759d2b8bb90e5f580dc3005c091 matching origin/main.
Initial 33 source replay tests passed (108/116 lines, 93%).
Final 53 focused tests passed in 2.42 seconds; source replay 124/125 lines,
reasoning adapter 23/23, combined 147/148 (99% rounded).
Full regression: 2785 passed, 0 failed, 0 skipped in 31.59 seconds.
Ruff, scoped format, compileall and pip check passed.

Synthetic tests cover exact raw digest/size, single receipt binding, source
graph, recorded limits, body/decoded data/headers/cookies/form parameters,
message and exchange order, counters, type bypasses, bounds, partial and
empty import, safe errors, ignored run timestamp, no I/O/mutation,
report consistency and exports. A body mutation that retains the same
Scope Snapshot is rejected by source replay. All seven existing guided
native engines run on a newly reproduced import with positive outcomes
remaining Potential Finding only; tampering blocks native evaluation,
scope/context abstentions remain intact.

Accepted only as current-importer normalized reproducibility and
byte-integrity integration, not independent wire authenticity, generic
semantic evidence validation, policy authority, or new vulnerability
detection. No external reviewer, real captures, target requests, GUI
integration, new dependencies or detection benchmark. Existing importer
may omit/unmodel fields and uses existing discovered-entry hard ceiling.
See specification for full limitations and next reasoning work.
