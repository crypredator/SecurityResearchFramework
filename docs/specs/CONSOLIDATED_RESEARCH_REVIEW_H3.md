# H3 — consolidated research review and explicit policy verification

Date: 2026-12-11
Published base: 924aab57a237a583261c999a4a7013497aea40aa
Local prerequisites: H1a/H1b, V7 and H2 accepted.

## Scope and implementation
build_research_review returns ResearchReview: existing ReviewQueue, existing
ExtendedPolicyReview, and combined incompleteness. Reuse one fresh native
pipeline via private composition bundle retaining the queue. No cache or
repeated native pass in this review call. Existing public APIs and their
schemas are preserved. Exact native task membership, scope binding and
incompleteness checked by ResearchReview validator. These are structural
consistency checks, not independent evidence authentication.

GUI scope submission now builds both reports in a single review job.
Replacement acceptance attempt invalidates both prior reports even if the
job fails. Worker rejects unexpected result type and scope binding; stale
results after close cannot restore the session. Existing native queue and
navigation remain available. Policy table adds one row per scoped GET/200
without redirect and available JSON representation, including rows with no
automatic question. Shows zero-based position, transport and closed question
labels, or Manual review only. No raw target or value display added.
Manual rows are not hypotheses, findings or inferred policy violations.
Exact occurrence/message correspondence checked on projection.

Explicit selection opens existing Verification Workspace with the selected
positions. Reopening clears prior accepted context, local note, result,
raw editor and ordinals even for the same exchange. Newly created workspace
may still be loading catalog; no previously accepted context exists there.
Analyst selects the native rule, supplies independent local fixture policy
document, accepts exact bytes and evaluates offline with original HAR replay.
I02/I03 retain existing proof gates and rule-specific contexts. No inferred
administrative role, hidden endpoint, field restriction or policy truth.
No automatic context acceptance, native dispatch or finding confirmation.
Scope requirements for native verification remain whole observed capture.

## Validation
Preserve prior queue and H2 output equivalence; one fresh native pass.
Test scope and import substitution, failed replacement, explicit I02/I03
support/refutation with synthetic alternative contexts, and Tk navigation
and context reset. No automated BFLA detection claim, no active target
traffic. H3 combines workflow tasks rather than creating another proof
engine. Routine work by ChatGPT; Codex not required.
