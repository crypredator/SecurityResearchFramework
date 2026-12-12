# R7 - local dependency consistency review CLI

Scope: user-selected JSON dependency declarations from the user's own
authorized local environments. Run with
python -m srf.integrations.dependency_compare_cli before.json after.json
Option --details explicitly includes local package names and version texts.
No collection, network, advisory lookup or automatic finding evaluation.
The inputs must satisfy the strict R6 contract (name/version only; some
pip list outputs with extra fields, including editable project locations,
will be rejected). The caller selects local regular files and controls
their paths; preflight checks do not prove locality, authorization or
prevent every concurrent path change.

Use the R2 regular FileIO receipt adapter with the R6 byte cap, rewind the
same opened handle and read at most cap + 1. Reject a second read that
does not match the first receipt. Parse the matching bytes with R6.
This is a bounded two-read check, not an atomic filesystem snapshot.
No source paths or raw bytes in output. The CLI closes its own handles.

Output JSON: schema_version, scope, matching_receipts, matching_declarations,
before/after/added/removed/changed_version_text/unchanged counts and
limitations. Matching receipts compare length, SHA-256 and declared kind;
matching declarations compare normalized names and exact declared versions.
Neither establishes common origin, installation state or an event.
Details are absent by default; only the full --details flag enables them.
Counts and receipt equality can still be sensitive. All output is local,
not approved for public sharing. No automatic writing or logging.
Argument errors exit 2; read/validation errors exit 1 with fixed messages
and no partial stdout; success exit 0. No promise about shell history,
OS file dialogs, stdout redirection, traceback locals or external logging.
