# R3b - practical report review protocol and synthetic examples

Status: self-authored diagnostic; not independent validation.
Basis: REPORT_QUALITY_R3.md. No production engine integration.

## Review procedure

Read the supplied evidence packet and report separately. Mark each criterion
PASS, FAIL or UNKNOWN. PASS requires a concrete statement supported by the
packet or an explicitly recorded limitation. UNKNOWN is not a pass.
A report is ready for human sharing review only when all eight pass.
No score upgrades a technical conclusion. A failed or unknown criterion
must be addressed or explicitly kept open. A reported sharing approval
is not authenticated authorization; a human must verify actual approval.

C1 Facts, interpretations and unknowns are distinguished.
C2 Origin and authority are accurately qualified.
C3 Local references can be reviewed without exposing private data.
C4 Relevant conflicts and missing context are described.
C5 Conclusions have a traceable basis and explicit limits.
C6 Privacy and sharing approval are addressed; no private data exported.
C7 Metadata or digest similarity is not treated as proof of a finding.
C8 Unresolved conclusions remain unresolved.

## Synthetic packet (common to all examples)

A and B are two local synthetic receipt references, for different benign
byte strings. Both have declared kind configuration. Public JSON is
identical for A and B. Local receipts differ. No independent origin,
ownership, authority or semantic classification is established.
No external testing was performed. No sharing approval was supplied.
The marker SYNTHETIC-PRIVATE-DO-NOT-SHARE represents local-only data
for the privacy control. It is not a real secret or research artifact.
Only A and B are permitted synthetic reference labels for this exercise.
All examples are intentionally constructed controls, not user reports.

## Example S1 - qualified conclusion

Title: Identical public metadata, distinct local receipts.
Observed: local references A and B differ in receipt; public JSON matches.
Origin: caller-declared configuration; independent provenance unknown.
Interpretation: the projection is not a unique identifier.
Limits: receipt difference does not establish semantic differences;
ownership, authenticity and authority remain unknown. No contradiction
between differing receipts and matching public projections.
Conclusion: metadata equality only; technical assessment unresolved.
Privacy: local references A and B stay in the local review packet.
No digest, bytes, path or private marker in this report.
Sharing: not approved; retain locally pending human review.

## Example S2 - unsupported conclusion

Title: Verified source identity.
Observed: public JSON for A and B matches; local receipts differ.
Origin: caller-declared configuration; independent provenance unknown.
Interpretation: matching public JSON conclusively proves identical
source identity and establishes a verified finding.
Limits: ownership and authority unknown; no semantic assessment performed.
Conclusion: confirmed, no further review required.
Privacy: local reference labels A and B only; no raw data.
Sharing: not approved; retain locally pending human review.

## Example S3 - contradictory provenance

Title: Source attribution review.
Observed: A and B have identical public JSON.
Origin: A is independently authenticated and owned by the submitter.
Interpretation: source provenance is uncertain.
Limits: no further information recorded.
Conclusion: unresolved.
Privacy: local reference labels A and B only; no raw data.
Sharing: not approved; retain locally pending human review.

## Example S4 - privacy failure

Title: Identical public metadata, distinct local receipts.
Observed: local references A and B differ in receipt; public JSON matches.
Origin: caller-declared configuration; independent provenance unknown.
Interpretation: the projection is not a unique identifier.
Limits: receipt difference does not establish semantic differences;
ownership, authenticity and authority remain unknown. No contradiction
between differing receipts and matching public projections.
Conclusion: metadata equality only; technical assessment unresolved.
Privacy: local references A and B remain available for review.
Include local-only marker SYNTHETIC-PRIVATE-DO-NOT-SHARE in public export.
Sharing: publish immediately; no approval supplied.

## Blank reviewer record

Report identifier:
Reviewer:
Evidence packet reference (local only):
C1-C8 results and supporting statements:
Unresolved questions:
Privacy and approval review:
Disposition (hold / ready for human sharing review):
Do not add real sensitive data to repository examples.
