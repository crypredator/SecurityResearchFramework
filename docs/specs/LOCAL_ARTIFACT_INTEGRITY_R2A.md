# R2a - local artifact integrity primitive

Status: implementation in progress; not R2 acceptance.

A standalone offline utility accepts only explicitly supplied immutable bytes
and a caller-declared artifact kind (source, configuration, dependency metadata).
It records SHA-256 and exact byte length locally. The declaration is not verified
provenance, authenticity, ownership, authorization, or semantic evidence.
No automatic collection, filesystem traversal, content interpretation, network
access, code execution, credential processing, or finding generation.

Default and hard per-call payload cap: 8 MiB. A caller may lower but not raise
the cap. Empty bytes are valid. Invalid types, invalid kinds, and invalid budgets
fail closed with fixed messages that do not contain input values. This limit
does not bound allocation before the call or cumulative memory across calls.

Receipts are immutable metadata, not trusted signatures or storage records.
Matching checks exact bytes against a local receipt; a caller must independently
trust the reference receipt. No raw bytes or path are retained. The public
summary intentionally excludes the digest and length; it is not an identifier
and cannot be used for integrity verification. The local receipt itself is
sensitive; do not serialize it with generic serializers or publish it.

Acceptance: synthetic tests for exact-byte identity, tampering, boundary sizes,
invalid types, declared kinds, metadata privacy and immutable receipts. No
changes to production analysis or verification engines. No cross-artifact
semantic inference, source acquisition UI, persistent storage, or report
integration in this substage.
