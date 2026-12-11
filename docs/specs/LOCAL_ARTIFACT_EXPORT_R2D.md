# R2d - standalone public metadata export

Scope: single local ArtifactReceipt from R2a/R2b. No production integration.

Return a deterministic JSON string with exactly schema_version (integer 1),
declared_kind (one of the existing ArtifactKind values), and origin
(caller_supplied). The serializer constructs the fixed projection directly,
never generic-serializes a receipt or copies arbitrary metadata.
Reject non-exact receipt types and invalid declared kind with fixed errors.
No file writing, path input, network, automatic publication, content
interpretation, or target assessment. No digest, byte length, path, raw
content, identifier, or authority claim. Declared kind may itself disclose
context; user approval is required before sharing. Not an anonymous report,
nor a replacement for local integrity verification.

Acceptance: synthetic inputs across all kinds, closed JSON keys, deterministic
output, identical public output for distinct same-kind receipts, rejection of
wrong types and corrupted kinds, no reliance on extensible public_summary.
Retain existing R2 tests. Full R2 product integration remains out of scope.
