# Resource Discovery A2 - independent acceptance and opt-in integration

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: accepted locally; structural companion API integrated; GUI and
new independent corpus evaluation pending.

Codex implemented only resource_shape_detection.py. ChatGPT inspected
the actual source and working-tree status, validated the matching
contract and ran the prepared independent acceptance module.
Initial 51 passed in 1.83 s, 115/118 executable lines (97%).
Two E501 and format issues corrected by ChatGPT without changing
algorithm semantics. Acceptance module moved to normal pytest collection.
Nine extra tests exercise malformed constructed fields, count bounds and
policy-indistinguishable shapes. No further Codex assignment needed.

ChatGPT added structural_review.py with StructuralReview and
build_structural_review(), public exports and five integration tests.
The opt-in API combines the existing unmodified ReviewQueue with a
separate ResourceShapeReport. It validates common accepted-scope binding
and unique occurrence coverage accounting. It runs the baseline pipeline
once, plus bounded structural preparation with its own scope check.
Structural observations are not new native leads, tasks or findings.
No automatic promotion, authorization, ownership or provenance proof.
A1 remains standalone. Existing GUI/controller behavior is unchanged.
Combined coverage is an occurrence-level union, not the queue task count.

Focused A1/A2/context/integration tests: 94 passed in 2.87 s.
Matcher 117/118 lines (99%); integration 37/37 lines (100%).
Full regression: 2996 passed, 0 failed, 0 skipped in 35.98 s.
Ruff, scoped format (10 Python files), compileall, pip check and
git diff --check all passed. Previously intermittent Tk test ran this
time; no manual GUI visual inspection. No real HAR, active target traffic
or dependency changes.

## Diagnostic on previously seen frozen holdout v1

The original 24-exchange dataset was not modified. Reusing the already
seen dataset is a development diagnostic, not independent validation.
Baseline: 10 marked occurrences, 4/9 modeled violations, 6/11 benign,
0/4 unknown. Structural companion: three additional occurrences,
foreign-loan (violation), own-tracking (benign), opaque-context (unknown).
Combined: 13/24 marked occurrences, 5/9 modeled violations (55.56%),
7/11 benign, 1/4 unknown; four violations remain unmarked.
Baseline review recall 44.44%, combined 55.56%; labelled review yield
40% -> 41.67%; review fraction 41.67% -> 54.17%.
The added observations do not verify violation or policy truth.
All four original discovery reports incomplete; payroll has one
unassessed structural exchange. No claim of representative accuracy.

Next: freeze a new separately labelled corpus before scoring, including
matched benign controls and more realistic evidence availability; measure
incremental review coverage, burden and abstentions. Consider GUI
integration only after evaluation and explicit display semantics.
Independent conditional verification and representative evaluation remain
open. No release readiness claim. All local changes preserved; commit
and push require separate AGENTS.md authorization.
