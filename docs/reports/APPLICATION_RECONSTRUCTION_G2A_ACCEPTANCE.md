# G2a Application Reconstruction acceptance

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: accepted locally, standalone public API.

ChatGPT inspected existing HTTP inventory, identity analyzer, A1
resource observations and G1. Added application_reconstruction.py
and public reconstruct_application API with eight independent tests.
Exact captured URL and (URL, method) group memberships use minimum
occurrence ID anchors. A1 reference role/source/trust metadata and
G1 original incidence retained; exact common scope and message
membership checked. No target normalization, raw URL/value output,
resource or subject identity, inferred policy or finding promotion.
A1 filters output, not native input. G1 and A1 currently repeat native
pipeline work; optimization pending. No new semantic inference.
See docs/specs/APPLICATION_RECONSTRUCTION_G2A.md.

Focused 8 passed in 2.69 s; 81/83 lines (98%).
Uncovered branches: invalid known-method group multiplicity and
unprojectable request. Full regression 3254 passed, 1 skipped,
0 failed in 50.78 s. GUI skip: Tk desktop session unavailable,
init.tcl read error. Ruff, scoped format (three Python files),
compileall, pip check and git diff --check passed (CRLF warnings).
No manual visual GUI inspection. Commander used locally; GitHub
plugin independently confirmed main SHA matching starting HEAD.
No Codex, active traffic, real HAR, external audit, new dependency,
commit or push. No detection superiority or runtime claim.

Next G2b: shared native pipeline computation and typed evidence
relations, then explicit policy/identity candidate semantics and
end-to-end evaluation. Reassess Codex for genuinely complex inference.
