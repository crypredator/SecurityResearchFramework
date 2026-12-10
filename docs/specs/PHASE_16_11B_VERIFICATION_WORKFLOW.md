# PHASE 16.11B - Replayed conditional verification workflow

Date: 2026-12-10
Status: accepted GUI integration within conditional review contract.

The desktop session retains the original local import path and, only after
a successful explicitly accepted Review Queue operation, the ScopeManifest
and AcceptedScope. Starting a replacement scope operation clears old scope
and review queue, and destroys any previous verification workspace even
when hidden. New import and application close discard old workspace state.
No inferred scope, persistence, or extra network permission.

The Findings workspace retains existing rule catalog and context-draft
preparation (not verdicts). Evaluation now requires the current session's
scope binding and original HAR path. Resolve the explicit compiled rule
revision/digest and selected positions/ordinals. In the existing local
worker, re-read only the original local file with the existing local path
guard and 32 MiB replay cap. Call review_false_positives with one current
context scenario, which replays source bytes and performs scoped native
reasoning and conditional review. Never use a caller-provided report as
evaluation authority. Deleted, modified, oversized or nonlocal source
files and stale scope fail closed with fixed user-facing diagnostics.
An out-of-scope selection/capture may instead yield a blocked review.
Selection, context changes, reacceptance, new evaluation, scope replacement,
and import replacement invalidate previous result and note. Results describe
the evaluated snapshot, not continuous monitoring of the file.

Display disposition, source replay status, scope/context digests, native
diagnostic/action, separate HAR/context evidence identifiers, independently
unverified requirements, unassessed alternatives and remaining gates.
The GUI does not expose raw response values in this projection.

The former direct GUI assess_guided confirmation path is deliberately
removed. The review contract does not establish independent policy truth
and confirmation_allowed is false. Instead, the analyst may record a
bounded in-memory review note on conditional support, tied to the exact
current result, selection, scope acceptance and context digest. This is
not an assessment of independently established truth or a finding status
change. The note is not persisted or exported and is invalidated with the
result. Existing native evaluation and explicit assessment APIs remain
unchanged; this does not globally enforce the gate outside the GUI.
Native proof materialization and selectors are not shown by the new
conditional report view; it shows identifiers and open requirements.
The GUI currently submits one scenario at a time; the multi-context API
remains available separately.

No new detector, active requests or new dependencies. No claim that
Source Replay proves policy truth, wire authenticity or independent
semantic proof. No automatic confirmation or global suppression.
Existing whole-observed-request scope and importer limits apply.

Next: final integration and representative labelled benchmark; explicitly
track evidence inspection, independent policy authority, report/export,
multi-context GUI, and legacy assessment API boundary as remaining product
limitations. Validate practical effectiveness before competitive claims.
