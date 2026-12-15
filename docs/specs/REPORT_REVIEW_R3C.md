# R3c - independent report quality evaluation protocol

Status: protocol ready; independent evaluation not run.
Predecessor: REPORT_REVIEW_R3B.md and REPORT_REVIEW_R3B_DIAGNOSTIC.md.

## Purpose and scope

Evaluate the quality of human-supplied, sanitized evidence reports, not
vulnerability discovery accuracy. Keep this evaluation offline and detached
from automatic target analysis, verification, or publication. No real
credentials, captures, private research, or operational attack material.

## Roles and controls

- A separate author supplies each benign or synthetic evidence packet and
  its report, without using the reviewer's examples or expected ratings.
- The coordinator assigns neutral case IDs and freezes packet/report versions.
  Keep expected ratings and author identities out of reviewer copies.
- Two reviewers independently read identical copies. They must not see the
  author's expectations or each other's decisions until both have submitted.
- Record reviewer identity, version, conflicts of interest, and deviations.
  A model reviewing its own examples is a diagnostic, not independent review.
- Keep source materials and ratings local. Only aggregate non-identifying
  evaluation results may be considered for sharing after human approval.

## Minimum pilot corpus

Target at least 12 independently authored reports. Include sound qualified
reports, unsupported conclusions, missing or conflicting provenance,
incomplete evidence, and privacy/sharing failures. Include ambiguous cases
and reports with more than one deficiency. Cases may overlap categories.
The coordinator records coverage without disclosing labels to reviewers.
This is a convenience pilot, not a representative statistical sample.

## Review rubric

Apply C1-C8 from REPORT_REVIEW_R3B.md. For each criterion record PASS,
FAIL, or UNKNOWN, with a specific passage and rationale. Absence of a claim
is not evidence that an unobservable property was verified. Where a
criterion is not applicable, record the reason; if it cannot be resolved
under the existing rubric, mark UNKNOWN and flag rubric ambiguity.

Disposition: HOLD if any FAIL or UNKNOWN; otherwise READY FOR HUMAN REVIEW.
Neither disposition constitutes publication approval or a verified finding.
Privacy breaches, unsupported authority and unsupported confirmed
conclusions must never be overlooked in favor of a high aggregate score.

## Blank record (one copy per reviewer and case)

Case ID:
Frozen report/packet version:
Reviewer ID:
Independent review confirmed:
C1 facts/interpretations/unknowns: [rating; passage; rationale]
C2 declared versus established provenance: [rating; passage; rationale]
C3 local references: [rating; passage; rationale]
C4 conflicts and missing context: [rating; passage; rationale]
C5 basis and limits: [rating; passage; rationale]
C6 privacy and approval: [rating; passage; rationale]
C7 metadata versus proof: [rating; passage; rationale]
C8 unresolved conclusions: [rating; passage; rationale]
Disposition:
Unresolved questions:
Rubric ambiguity:
Privacy/sharing review: pending human approval

## Analysis and decision

Report counts for each rating and disposition per reviewer; record missing
ratings separately. Compute exact agreement across paired, complete C1-C8
ratings and across paired dispositions, showing numerators and denominators.
Report agreement on each criterion and list reasons for disagreements.
Do not treat UNKNOWN as PASS or silently exclude missing pairs.

Proposed pilot gate (not an externally validated threshold): all 12 cases
reviewed twice; at least 90% exact paired criterion agreement and at least
90% paired disposition agreement; zero missed privacy breaches, unsupported
authority claims or unsupported confirmed conclusions identified by the
coordinator's post-review adjudication. With 12 cases this means at least
11 matching dispositions; with 96 complete criterion pairs at least 87.
Any critical miss or unresolved ambiguity keeps the pilot on HOLD.
Adjudication is a separate record; preserve original ratings. If the rubric
changes, freeze a new version and evaluate fresh independently authored cases.
High agreement alone cannot establish correctness or product effectiveness.

## Current blocker

No independently prepared evidence/report set and no second independent
reviewer ratings are available in the current development context. Do not
substitute additional ChatGPT-authored fixtures or invent evaluation scores.
R3b remains a completed self-authored diagnostic. R3c empirical acceptance
and full SRF product acceptance remain open. No automatic publication.
