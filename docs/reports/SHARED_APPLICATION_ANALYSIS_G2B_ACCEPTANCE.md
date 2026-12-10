# G2b Shared Application Analysis acceptance

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: accepted locally.

Extracted private projection/assembly helpers in discovery, A1,
review queue, structural/contextual review and G1. The private
_shared_application_analysis module computes one fresh native pipeline
per application reconstruction, shares it with A1 and discovery,
then builds G1. Public standalone APIs and G2a schema unchanged.
No cross-import cache or caller-supplied native result. Other scoped
preparations still run independently; native input is not scope-isolated.

Added application_relations.py and public build_application_relations
API with eight exact typed incidence predicates. Namespace plus ID
identifies a node; identical anchor digest across namespaces does
not establish identity. Canonical unique relations, exact projection
and completeness, cap 40912 (not max-density tested). No semantic
relationship, corroboration, policy, authorization, finding or
dispatch authority. All authority flags false. Existing A1 trust
metadata and G1 memberships preserved. No GUI or proof-gate change.

Nine new tests (six shared path, three relations). Updated two
existing G2a monkeypatch locations to exercise the actual shared
path without weakening rejection assertions. First focused 18 passed;
final focused 22 passed in 4.12 s. Both new modules 79/79 executable
lines (100%). Earlier import order/line length Ruff findings fixed.
Full regression 3264 passed, zero failed/skipped in 51.55 s.
Ruff, scoped format (13 Python files), compileall, pip check,
git diff --check passed (CRLF warnings only).
Automated GUI regression passed; no manual inspection.

Local timing diagnostic after regression: same four-exchange synthetic
fixture from test_evidence_dependency_review, reconstructed G2a
two-pass wrapper versus current one-pass helper under same public API.
Alternating order, two warmup rounds discarded, ten samples per path.
Every result exactly equal to baseline. Median old 55.646 ms,
new 29.414 ms, reduction 47.14%. Native call count 2 to 1 (50%).
Not representative, no large-HAR latency or memory benchmark.

Commander local, GitHub plugin independently confirmed remote main
SHA matching HEAD; V1-V5 hashes unchanged. No Codex, external audit,
active requests, real HAR, new dependency or publication.
Next G3 typed subject/resource candidate relationships: explicit
evidence source and trust, alternatives, unknowns, no identity proof
from equality. Start with observed native identity semantics and
only then consider complex policy reconstruction and Codex.
