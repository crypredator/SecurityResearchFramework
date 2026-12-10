# PHASE 16.8F - Evidence provenance preparation

Date: 2026-12-10
Status: WIP preparation only; Codex algorithm pending.

Recovered clean local HEAD and origin/main 3315b096089ae496f01160f68431289fc787e83e.
Reviewed AGENTS, current checkpoint and status documents, relevant core models,
ResearchCase link validator, HAR parser/profile, scope import and registry
adapter boundaries, and native evidence construction. Existing ResearchCase
validation already checks graph membership. Native engines often use derived
evidence and non-JSON-Pointer selectors; generic verification cannot assume
those selectors identify raw fields or replay unspecified transformations.

ChatGPT authored provenance_models.py with bounded frozen query/item/report
models, consistent status/diagnostic and link presence, explicit exact boolean
integrity flag, sorted unique output items and false semantic/authorization/
context/finding/dispatch flags. The algorithm contract specifies exact relevant
graph checks, explicit selected receipt, one source byte buffer, SHA-256/size
verification, bounded strict HAR JSON and anchored raw JSON Pointer resolution.
Other source profiles and derived/unsupported selectors receive source linkage
only. No verified assertion, active authorization or native dispatch follows.
The resolver is not yet implemented and no existing engine has been changed.

Independent tests: tests/test_provenance_models.py has 15 passing cases in the
final existing-suite run. tests/test_evidence_provenance.py was authored before
Codex implementation and intentionally not collected/executed in preparation,
because the implementation module does not exist. Final existing suite with
--ignore=tests/test_evidence_provenance.py: 2458 passed, 1 skipped, 0 failed in
29.18 seconds. The skip is tests/test_gui.py:38, Tk desktop unavailable
(invalid command name tcl_findLibrary). Earlier preparation run before model
hardening: 2452 passed, no skips. Ruff, scoped format, compileall and pip check
passed; initial lint formatting/import issues corrected. No new dependencies,
real HAR, private data or target requests.

Decision: preserve the preparation on a dedicated WIP branch; do not merge to
main before algorithm acceptance. The WIP branch is intentionally incomplete
and the entire pytest suite cannot be collected until Codex creates the
algorithm module. No test result for that algorithm is claimed.
Next: Codex Very High implements only src/srf/knowledge/evidence_provenance.py
from docs/specs/PHASE_16_8F_EVIDENCE_PROVENANCE.md. ChatGPT reviews the real
diff, runs and extends tests, fixes minor defects, performs integration and
full regression, documents limitations, and publishes accepted changes.
