# PHASE 16.9D.2 - Explicit scope review workspace

Date: 2026-12-10
Status: accepted GUI integration; remote publication requires verification.

The desktop Review Queue accepts a locally curated ScopeManifest JSON object
pasted into the editor. No scope is inferred from HAR. Parsing is bounded to
262144 characters and rejects duplicate JSON keys, malformed data and invalid
schema. The checkbox records the exact editor text; modification resets
acceptance and submission checks text equality. A local declaration is not
authenticated authorization. The controller requires exact manifest type and
explicit boolean True, binds acceptance to the current import using
accept_import_scope, and runs build_review_queue in the existing single-job
worker. Failed imports cannot start a review. Partial imports are subject
to existing API validation and visible limitations.

The in-memory Session retains the queue, not manifest editor text.
Starting a valid replacement review clears the old queue; worker failure
preserves the import and baseline without restoring stale results. A new
import clears the previous session. Closing the controller discards late
results. Concurrent jobs are rejected.

The view displays the last completed scope digest, capture positions,
review categories and sensitive classes, counts, local context truncation,
global incompleteness, oversized groups, omitted leads and fixed open
questions. Ordering is estimated review effort, not severity/confidence.
No promotion to Findings, active verification, new detector, source
authentication or source-level isolation. Existing native analyzers process
the supplied local capture before output filtering. No automatic scope
acceptance, persistence or editing wizard.

Synthetic example (replace with independently reviewed program scope):
    {"program":"Synthetic example","source_reference":"local policy",
     "includes":[{"scheme":"https","host":"example.invalid",
     "path_prefix":"/api","methods":["GET"]}],"excludes":[]}

Import local HAR, open Review Queue, paste manifest, review exact text,
check acceptance and select Build review queue. Changing text requires
confirmation again. Displayed previous results belong to the last completed
scope digest. Editor text is not persisted across navigation. An empty
queue does not prove security.
