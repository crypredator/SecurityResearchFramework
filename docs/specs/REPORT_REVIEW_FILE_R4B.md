# R4b - caller-controlled local review file adapter

Scope: local-only R4a rating record persistence. No analysis or finding logic.
The caller selects an authorized local destination outside Git and opens it
in exclusive binary create mode (xb). For import, the caller opens an
authorized local regular file in rb mode. The adapter receives only an exact
io.FileIO handle; it never opens or resolves paths. It cannot establish
the caller's path choice, locality, ownership or open mode independently.

Save: encode and validate before touching the handle. Require an open,
writable regular file, offset zero and size zero. Write the complete R4a
payload once, reject short writes and inconsistent final size/offset.
Never truncate, seek, close, publish or automatically retry. The caller
must have exclusive control; a concurrent writer can invalidate the checks.
A failed write may leave partial content. No atomic commit, fsync,
encryption, authenticated storage or recovery guarantee.

Load: require an open, readable regular file at offset zero. Bound read
to 4097 bytes; reject empty, oversized or inconsistent lengths, extra bytes
and observed metadata changes. Then use the strict R4a decoder.
Metadata checks are best effort, not a stable snapshot or authenticity
guarantee. Handle position may advance even on failure. Caller closes it.

Errors are fixed messages; ordinary caught OS exceptions are not retained
as implicit context. Do not log full exceptions or traceback locals.
Local ratings/labels remain sensitive; no source content, paths or review
rationale are recorded by this adapter. No automatic file selection, UI,
directory traversal, network or sharing. Human review remains mandatory.

Acceptance: synthetic exclusive-create round trip, preexisting nonempty
file refusal, offset/handle validation, bounded read, malformed JSON,
short writes/reads and sanitized errors. R2-R4 focused regression.
