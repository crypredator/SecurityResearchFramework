# PHASE 16.9B - Hypothesis seed acceptance

Recovered clean baseline 6c4cf832c74fb284d9f11675bf2638dcc50cb17e and
matching origin/main. ChatGPT implemented hypothesis_models.py,
hypothesis_seed.py, exports and independent tests without Codex.
Initial focused suite: 24 passed (98% combined line coverage).
Final: 33 passed in 2.75 seconds; models 51/51 lines, adapter 56/57
lines, combined 107/108 (99% rounded).
Full regression: 2601 passed, 0 failed, 0 skipped in 30.03 seconds.
Ruff, scoped format, compileall and pip check passed.

Synthetic tests cover exact method/count, duplicate occurrence deduplication,
untrusted rule identity and altered registry records, unchecked selection
models, stale or foreign signal selection, excluded scope, acceptance
recomputation, partial capture, bounds, canonical result constraints,
false authority flags, public exports, deterministic output and no I/O
or case mutation. No actual target traffic or real capture transfer.

Accepted only as explicit review seed preparation, not automatic discovery,
semantic rule applicability, assertion verification, contradiction evaluation,
prioritization or finding creation. No GUI integration or measured detection
accuracy. The standalone adapter recomputes baseline results per request.
See the corresponding specification for limits and remaining trust boundaries.
