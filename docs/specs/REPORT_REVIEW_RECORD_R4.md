# R4a - local manual report rating record

Scope: storage-only support for the R3c human review protocol.
The record preserves eight manually entered ratings, neutral case/reviewer
labels and a caller-declared packet version. It does not evaluate evidence,
discover findings, calculate verdicts, infer authority or grant approval.
Reviewers retain rationale, source passages and full review forms separately
under local human control. This is not a complete R3c review record.

Contract: immutable ManualReviewRecord, exact ASCII labels 1..64 characters
using letters, digits, dot, underscore or hyphen; exact tuple of eight
ReviewRating enum values (pass/fail/unknown), in C1..C8 order.
Labels are declarations, not authenticated identity or version bindings.
Local JSON bytes schema v1: schema_version, case_id, reviewer_id,
packet_version, ratings. Strict keys and types, duplicate keys rejected.
Serialize deterministic ASCII JSON; decode strict UTF-8 only; max 4096 bytes.
No automatic file access, persistence, network, export or publication.
No free-text passages, secrets, source data or raw evidence accepted.
Labels and ratings can still be sensitive; output is local-only, not anonymous.
No claim of tamper resistance, confidentiality at rest or reviewer independence.
No generic serialization/logging of private input. Fixed validation messages.
No new dependencies. Production analytical and verification engines unchanged.

Acceptance: synthetic round trip, all three rating values, stable encoding,
strict shape/version/labels/ratings, malformed and oversize inputs,
duplicate keys and no accidental public projection. R2/R3 focused tests
must remain green. Independent report evaluation remains blocked.
