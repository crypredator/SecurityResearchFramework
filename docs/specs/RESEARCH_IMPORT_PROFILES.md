# Research Import Profiles — Alpha bounded contract

2026-12-15. Product Integration. This is the first scoped Research
Profiles editor, not a general analyzer-policy editor.

Three fixed local slots (Standard, Focused, Large capture) allow editing
the HAR byte budget (1..64 MiB) and normalized entry limit (1..10000).
The defaults are 32/10000, 8/1000, 64/10000 respectively. Standard is
selected initially; its behavior matches the previous GUI defaults.
The existing importer still owns all other limits and diagnostics.
Entry limit caps normalization, not source provenance registration.
The import form displays the selected slot and effective entry limit;
the existing byte budget field remains a per-import override.

Apply explicitly edits and selects one slot, updates the next import
form, and never starts import or changes the existing Session. While
analysis or guided verification is busy, Apply is rejected. Selecting
a slot in the editor is not Apply. A successful normal-launcher Apply
persists the selected slot and all three limit pairs in a dedicated
research-import.json adjacent to display.json; embedded Application
without an explicit path remains session-only. No startup write.
Invalid stored settings fall back to default with a fixed warning;
failed save leaves previously applied state unchanged.

Strict versioned canonical JSON, <=512 bytes, exact keys/types and
bounded integer values; reject extra keys, duplicate keys, noncanonical
encodings, invalid selection, nonregular target and oversized files.
Reject relative, network/device/reserved Windows paths and existing
symlink/reparse ancestors before file access.
Atomic sibling temp write, flush/fsync and replace; best-effort cleanup.
Not a hostile-filesystem sandbox or crash-durability guarantee.
No free-text profile names, case ID, HAR path, captured data, credentials,
scope, authorization state, external service configuration or detector
parameters are saved. No additional active/network capability.
Scope acceptance is still a separate artifact-bound analyst action.
The controller passes the effective entry limit to the existing
ImportOptions; invalid limits fail closed, and existing default
callers retain behavior. Partial import stays partial.

Acceptance: storage roundtrip, missing/invalid/oversize/duplicate data,
atomic failure, independent display settings, real Tk Apply and reopen,
busy rejection, no automatic controller actions or Session mutation,
and actual synthetic HAR normalization limit. Full analyzer profiles,
arbitrary names, scope authoring and cross-machine profile portability
are outside this scoped milestone.
