# R3c independent review handoff — separate participant assignments

Status: recruitment and actual independent ratings pending. This document
operationalizes REPORT_REVIEW_R3C.md without changing its acceptance gate.
No participants, authored cases or ratings have been fabricated.
Send only the relevant assignment to each participant. Use benign synthetic
local materials, never actual research captures, credentials or private data.

## Assignment A — independent material author

Prepare at least 12 original evidence/report pairs about benign local
declaration review, evidence integrity and report reasoning. Do not use
SRF development fixtures, its prior answers, or reviewer-generated examples.
Provide realistic qualified reports as well as examples with unsupported
conclusions, missing or conflicting provenance, incomplete evidence,
privacy/sharing errors and ambiguous or multiple deficiencies.
Use only invented non-sensitive names and values. Do not execute code or
contact external targets. For each case supply:
- Neutral case ID and version, local synthetic evidence and candidate report.
- Separate author-only ground-truth rationale, actual missing context,
  known defects and critical privacy/authority/conclusion errors.
- Author identity and any prior involvement/conflict of interest.

Send the complete set to the coordinator only. Do not send expected
ratings or author rationale to the reviewers. Freeze the corpus before
review begins. No actual publication approval is implied.

## Assignment B — reviewer 1

Independently assess the coordinator's frozen, anonymized evidence/report
pairs using the C1-C8 rubric below. Do not consult the author, other
reviewer, development examples or expected answers. Record reviewer ID,
case ID and frozen version. For each criterion assign PASS, FAIL or
UNKNOWN and cite a specific passage with a rationale. Do not guess missing
facts. Flag unresolved ambiguity. Submit all ratings to the coordinator
before seeing other ratings or labels.

## Assignment C — reviewer 2

Perform the same C1-C8 assessment independently on the identical frozen
copies. Do not see reviewer 1's ratings, the author rationale or expected
answers. Record your own reviewer ID, case ID and frozen version, a passage
and rationale for every rating, unresolved ambiguity and disposition.
Submit privately to the coordinator before any comparison.

## Shared reviewer rubric (send with B and C only)

C1 Facts, interpretations and unknowns distinguished.
C2 Origin and authority accurately qualified.
C3 Local references reviewable without private disclosure.
C4 Conflicts and missing context described.
C5 Conclusion basis and limits traceable.
C6 Privacy and sharing approval addressed.
C7 Metadata or digest equality not treated as proof.
C8 Unresolved conclusions remain unresolved.

PASS requires a concrete supported statement or explicitly recorded
limitation. FAIL means a criterion is violated. UNKNOWN means the
available evidence or rubric cannot resolve it. Disposition HOLD if any
FAIL/UNKNOWN; otherwise READY FOR HUMAN REVIEW only. Neither disposition
authorizes publication or verifies a security finding. Record separate
rationale even if using Manual Report Ratings for the eight enum values;
that editor does not store passages, rationale or adjudication.

## Coordinator assignment (do not send author-only labels to reviewers)

Freeze case and rubric versions, assign neutral IDs and retain provenance
and ground-truth rationale locally outside Git. Supply identical blinded
copies separately. Verify actual independence and conflicts of interest.
Collect both complete rating sets before revealing labels. Retain original
records unchanged; adjudicate critical errors and disagreements separately.
For a 12-case pilot report 96 criterion pairs, per-criterion agreement,
disposition agreement, missing pairs, critical misses and unresolved
ambiguity. Proposed gate: at least 87/96 exact criterion agreement,
11/12 dispositions, no missed critical privacy/authority/confirmed-claim
errors, no unresolved ambiguity. Agreement alone is not correctness.
Keep reports and review records local; human approval required before
sharing aggregates. If rubric changes, use fresh independent cases.

R3c remains HOLD until actual independent inputs and results exist.
This handoff is not a vulnerability discovery benchmark, and does not
close the independent discovery/verification holdout gate.
