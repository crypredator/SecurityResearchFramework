# R3c independent evaluation — separate participant handoff

Status: recruitment/collection ready, no independent participant or rating
has been supplied. This is a coordination aid for REPORT_REVIEW_R3C.md
and REPORT_REVIEW_R3B.md; it does not change their gates.

The coordinator must distribute only the relevant role brief. Do not send
the authors' answer key, development examples or the other reviewer's
ratings to either reviewer. Real research captures, credentials, private
reports and operational attack material are excluded. Use benign or
synthetic local examples only. Keep completed work outside Git.

## Brief A — independent author(s)

Create a total of 12 distinct benign/synthetic evidence packets and
candidate reports, independently of the SRF implementation and of the
reviewers. Use plain text or JSON with neutral local references. Include
well-qualified reports, incomplete or conflicting context, unsupported
assertions, ambiguity and privacy/sharing issues represented using
obviously synthetic markers. Do not reuse the development fixtures or
ChatGPT's previous examples. Each packet must state which facts are
actually known, which are declared only, and which remain unknown.

Submit privately to the coordinator:
- original packet and report, with version;
- author identity or neutral participant label and conflicts/deviations;
- separate rationale describing the evidence, intended limitations and
  expected rubric issues. Keep this rationale outside reviewer copies.
Do not score your own work as an independent review. The coordinator
checks suitability, does not repair problematic reports before evaluation,
and freezes each case.

## Brief B — independent reviewer (send the same brief separately to A and B)

You receive 12 identical frozen, neutral-ID evidence/report pairs.
Do not access author rationale, other reviewer ratings, prior benchmark
results or development fixture answers. Independently evaluate each report
against the following rubric:
C1 facts/interpretations/unknowns distinguished;
C2 origin and authority accurately qualified;
C3 local references reviewable without private disclosure;
C4 conflicts and missing context described;
C5 traceable conclusion basis and explicit limits;
C6 privacy and sharing approval addressed;
C7 metadata/digest similarity not used as proof;
C8 unresolved conclusions remain unresolved.

For each criterion write PASS, FAIL or UNKNOWN, the supporting passage,
and your reason. Explicit limitations may satisfy a criterion, but do
not invent unavailable facts. Record ambiguity and unresolved questions.
HOLD if any criterion fails or remains unknown; otherwise READY FOR HUMAN
REVIEW only. This is not a sharing authorization or verified finding.

For each case provide:
Case ID:
Frozen packet/report version:
Reviewer ID:
Independence and conflicts/deviations:
C1 [rating; passage; rationale]:
C2 [rating; passage; rationale]:
C3 [rating; passage; rationale]:
C4 [rating; passage; rationale]:
C5 [rating; passage; rationale]:
C6 [rating; passage; rationale]:
C7 [rating; passage; rationale]:
C8 [rating; passage; rationale]:
Disposition:
Unresolved questions / rubric ambiguity:
Privacy/sharing review: pending human approval

Return all 12 records privately to the coordinator without consulting the
other reviewer. The SRF Manual Report Ratings window can retain the eight
ratings and neutral labels locally, but does not store rationales or
authenticate reviewer identity; retain the complete written records too.

## Brief C — coordinator

1. Obtain actual consent and participation from separate authors and two
   reviewers. A different chat, name or role label alone is not proof of
   independence. Do not fabricate participants or results.
2. Collect 12 cases, assign neutral IDs and versions, freeze exact packet
   and report bytes (record SHA-256 locally), keep author rationale apart.
3. Give both reviewers identical frozen copies and Brief B separately.
   Preserve their original responses unchanged, record missing submissions
   and deviations. Never show one reviewer the other's work prematurely.
4. Only after both submissions, adjudicate critical misses against the
   actual evidence and rationale; retain disagreements and a separate
   adjudication record. No unresolved ambiguity may pass.
5. Apply the existing R3c pilot gates: 12/12 cases reviewed twice,
   >=87/96 paired exact criterion agreements, >=11/12 paired disposition
   agreements, zero critical misses and no unresolved ambiguity.
   Incomplete or unauthenticated participation stays HOLD. Record full
   denominators, per-criterion agreement and missing entries.
6. Share only explicitly approved non-identifying aggregates. This pilot
   evaluates report quality, not vulnerability-discovery accuracy.

No participants contacted by SRF or ChatGPT in this cycle. No identities,
ratings, adjudications or approval are recorded here. Separate independent
human submissions remain necessary. The distinct representative discovery
holdout gate in RELEASE_BENCHMARK_PROTOCOL.md remains open.
