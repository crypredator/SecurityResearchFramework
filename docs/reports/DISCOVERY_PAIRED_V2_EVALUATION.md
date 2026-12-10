# Discovery paired V2 - diagnostic evaluation and acceptance

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: local benchmark infrastructure accepted; external representative
evaluation and GUI integration remain open.

New corpus scripts/discovery_holdout_v2.json was frozen before first run:
SHA-256 8e37c8a434fd9c59c20db23581ad1bafd1a5a01109762ce00ceea525398d866c.
ChatGPT authored 15 physical captures, 57 exchanges, 12 paired targets
with counterfactual violation/benign worlds on identical HAR bytes,
3 unknown targets and 42 benign background exchanges. New and separate
from V1, but authored with knowledge of A2; not blind, external,
representative, real backend execution or independently verified policy.
See docs/specs/DISCOVERY_PAIRED_V2_PROTOCOL.md.

## Measured results

Public opt-in build_structural_review API evaluated once per physical HAR.
Baseline: 1/12 paired targets marked, 11 missed; 1/57 physical
exchanges marked, 0/42 background and 0/3 unknown marked.
Structural alone and combined: 6/12 paired targets marked, 6 missed;
7/57 physical exchanges marked, 0/42 background and 1/3 unknown marked.
Existing baseline target vault is also structurally marked. Increment:
five additional paired targets and one unknown target.
Paired violation-world review recall 8.33% -> 50%; paired benign-world
review rate necessarily identical. Paired target yield is 50% by
construction, not actual vulnerability precision. Physical workload
1.75% -> 12.28%. No confirmed finding or authority promotion.

Structural accounting: 54 assessed, 7 observations, 2 ambiguous,
45 no match, 0 omitted; 2 unassessed (missing body), 1 non-read.
Paired target observations: museum, studio, clinic, fleet, archive,
vault. Unknown observation: council. Six unmarked paired targets:
garden (contradictory eligible fields, ambiguity), training (different
response ID), ticketing (nested ID outside current matching contract),
dispatch (PATCH outside GET/200 contract), directory (slug/nonterminal
identifier shape not supported), records (response body unavailable).
Unknown studio-unknown is ambiguous; registry-unknown body unavailable.
No automatic extension of matching or proof criteria justified by these
results. A passive input cannot distinguish counterfactual policies
when all observed bytes agree. Absence of a lead is not a security verdict.

## Technical acceptance

ChatGPT added the frozen corpus, benchmark runner, five independent
tests, protocol and report; no production analyzer changes, no Codex.
Tests verify HAR label isolation, frozen hash rejection, LF/CRLF
equivalence, physical/world accounting, repeatability and structural
count conservation. Combined benchmark suite 13 passed in 1.83 s.
Full regression 3000 passed, 1 skipped (Tcl init.tcl unavailable),
0 failed in 36.29 s. Initial runner docstring E501 corrected.
Final Ruff, scoped format (two new Python paths), compileall, pip check,
git diff --check passed. No manual GUI inspection, active target traffic,
real HAR, external reviewer or new dependencies. V1 not modified.

## Next gate

Design Contextual Data Classification with explicit observable context,
source provenance, matched benign controls and workload budgeting.
Prioritize review-only characterization of potentially relevant business
fields, not inferred sensitivity, ownership or access policy. Evaluate
new data before promoting any GUI behavior. Business Effect Discovery,
independent conditional verification, external representative benchmark
and release readiness remain open. No commit/push without explicit
AGENTS.md permission.
