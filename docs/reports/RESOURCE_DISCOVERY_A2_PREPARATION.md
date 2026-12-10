# Resource Discovery A2 preparation

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: WIP preparation; main algorithm absent and not accepted.

ChatGPT prepared resource_shape_models.py, resource_shape_context.py,
15 independent context/model tests and a pending independent algorithm
acceptance module, plus exact technical contract
docs/specs/RESOURCE_DISCOVERY_A2_STRUCTURAL_MATCHING.md. A1 is accepted
separately. Context preparation reuses bounded preflight and existing
strict JSON parsing; exact local scope, GET/200, unencoded ASCII path,
bounded top-level scalar fields, local values excluded from serialization,
non-read and unassessed rows retained as distinct counts. Report models
enforce exact counts, identifiers, closed basis/state and false authority
flags. This is not a source attestation or vulnerability detector.

Focused preparation tests: 15 passed in 1.59 s with coverage.
Models 126/135 executable lines (93%), context 55/64 (86%),
combined 181/199 (91%). Full normal regression: 2930 passed,
1 skipped (Tcl init.tcl unavailable), 0 failed in 37.61 s.
Ruff, scoped format (seven A1/A2 Python paths including pending test),
compileall, pip check and git diff --check passed.
A1 earlier full regression 2916 passed, zero skipped.
Algorithm acceptance module is deliberately non-auto-collected until
implementation exists; it was not run and no algorithm coverage claimed.

Current branch phase-16-9c-review-discovery, HEAD and actual remote main
unchanged. Confirmed resource_shape_detection.py absent. Prior benchmark
and A1 local work preserved, frozen corpus hash unchanged. No commit/push,
Codex execution, real HAR, target requests, new dependency or manual GUI
review. A2 not exported or integrated into discovery; no recall gain claimed.

Next: Codex Astra 6.2 High, create only resource_shape_detection.py from
the contract and prepared tests. ChatGPT independently accepts, renames
pending acceptance module to normal test collection, integrates only
after review and evaluates a new frozen corpus. No release promotion
or GitHub publication without explicit AGENTS.md permission.
