# H5 captured link inventory acceptance

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Status: accepted locally; not published.

New captured_link_inventory.py and Captured References GUI tab integrate
explicit top-level JSON links with existing scope and application groups.
Only eligible scoped GET/200 no-redirect source responses, declared GET/HEAD
methods, bounded strict JSON and absolute/root-relative target references.
Existing scope matcher checks each admitted target. Rejected/omitted counts
preserved. Exact observed URL/method group lookup; no inferred methods or
existence, guessed routes, automatic dispatch or findings. Source identity
includes response and array ordinal. Local targets excluded from serialized
output and repr; paths may still contain private identifiers in local GUI.
H5 local schema versions replace H4, no round-trip persistence migration.
One native pass; additional bounded JSON parsing, not a speed improvement.
Unsupported JSON structures, JavaScript/HTML/OpenAPI, templates, query
references and unknown methods are not analyzed in this slice.

21 new tests; 37 focused passed in 6.27 s. New analyzer 125/131 executable
lines (95%); six lines remain uncovered. Tested exact observation binding,
duplicate references, method mismatch, scope exclusions, malformed targets,
transport/parse gaps, limits, offline execution, privacy of serialization,
cross-report response membership, GUI source navigation. Initial formatting
and import order corrected. Full regression 3467 passed, zero failed/skipped
in 53.71 s. Ruff, 31-file format, compileall, pip check and git diff --check
passed; CRLF warnings only. Exact V1-V7 hashes unchanged. No manual visual
inspection, actual HAR, active tests, external audit, new dependencies or
Codex. Commander used locally; no external source transfer or publication.

Next consolidate existing direct evidence and unresolved review reasons
for the Alpha workflow; run one combined benchmark and end-to-end Alpha
validation. Do not equate reference inventory with comprehensive hidden API
discovery. Independent real-app evaluation remains outstanding.
