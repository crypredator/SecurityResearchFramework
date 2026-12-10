# PHASE 16.9D.1 - Offline review queue

Date: 2026-12-10
Status: accepted standalone API.

build_review_queue(source, *, manifest, acceptance) prepares the existing
discovery context and invokes the existing discovery algorithm once.
Explicit accepted scope is mandatory. The new adapter groups discovered
leads by exact occurrence tuple, never by overlap or transitive similarity.
Every returned lead is represented in exactly one task. Tasks preserve
sorted lead identities and the union of fixed open questions. Task identity
binds case, receipt, blob, scope snapshot, scope manifest, occurrence tuple
and member lead IDs. No deduplication of actual evidence or suppression of
different lead categories. The original discovery report is preserved.

Deterministic ordering: tasks with no local related-signal truncation first,
then occurrence count ascending, then distinct open-question count ascending,
then occurrence tuple and task ID. This is a fixed local review-effort
heuristic, not calibrated risk, severity, confidence or probability.
Global incompleteness, oversized groups and omitted leads remain in the
embedded report. A nontruncated task is not necessarily complete evidence.
All tasks are REVIEW_ONLY. No finding, dispatch, authority, verified
assertion or semantic rule applicability is produced. No I/O, source
authentication, new detector or dependency. The input baseline still
processes the entire supplied local capture before output filtering.
ReviewQueue verifies its task projection during ordinary model validation;
it is not an authenticated or signed object. No arbitrary report supplied
to the public builder. No trust should be derived from unchecked Pydantic
objects supplied directly by callers.

The desktop GUI has no explicit scope-manifest acceptance workflow today.
Do not infer authorization from a HAR or silently enable this queue in the
existing GUI. Next 16.9D.2: local explicit scope acceptance and review queue
integration into research session/controller/GUI. Keep findings and review
tasks separate and clear any accepted scope/queue on new import.
