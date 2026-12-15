# R4c - standalone local manual review window

Scope: user interface for existing R4a/R4b human-entered rating records.
Launch with python -m srf.gui.manual_review_window. No integration into
the main application or analysis/verification engines.

Three caller-declared neutral labels and eight read-only rating selectors
(C1-C8, pass/fail/unknown). New forms start with blank labels and UNKNOWN.
No inference, automated evaluation, publication approval or report generation.
This is not the full R3c review form: rationale and evidence passages remain
separate. Labels and ratings remain sensitive local metadata.

Open and Save use explicit user file selection. Cancellation leaves form
and status unchanged. New, Open replacement and Close require explicit
discard confirmation; no automatic recovery or autosave. Invalid or failed
open does not replace the current form. Validate labels and ratings before
opening a save dialog. Open in rb; Save uses exclusive xb, never overwrite
existing files, even empty ones. Check the known source checkout root for
save selection; refuse a destination inside it. The user must choose an
authorized local directory outside version control and shared/synced storage.
This check is not a filesystem sandbox or a guarantee against aliases,
concurrent path changes, other repositories or network-backed locations.
No automatic directory discovery, data export or transmission.

Use R4b for bounded read/write and close only UI-owned handles. Fixed UI
failure text; no path, exception details, label or data in status messages.
A failed save can leave a partial new file; do not retry, remove or overwrite
automatically. Keep the form intact and prompt the user to inspect the file
and select a new filename. No atomic or durable save guarantee.

Acceptance: actual R4a/R4b round trip on synthetic temporary files; invalid
form, invalid/oversized input, existing-file refusal, in-checkout refusal,
cancel, declined discard, unsuccessful open/save state preservation and
successful update. Test callback behavior with fake UI and dialogs; actual
Tk smoke check where the desktop environment permits. No automatic finding
evaluation or independent R3c acceptance.
