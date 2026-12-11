# R2b - bounded local file integrity adapter

Status: implementation in progress; not R2 acceptance.

The caller supplies an already opened binary io.FileIO regular-file handle,
with offset zero, from an explicitly authorized local file selection. The
adapter never opens paths, follows links, searches directories, downloads,
parses or executes content. Caller owns selection, authorization and handle
lifetime; locality and ownership are not independently established.

Check declared kind and budget before touching the handle. Default and hard
payload limit 8 MiB inherited from R2a. Reject nonregular, closed, unreadable,
or nonzero-position handles, and preflight oversize. Read at most cap + 1
bytes, with a final EOF check only if that cap was not exceeded. Reject
inconsistent lengths or observed changes in handle metadata (device, inode,
size, mode, mtime_ns, ctime_ns). This detects some concurrent modifications
but is not a stable-snapshot guarantee; no claim of authenticity or absence
of all concurrent writes. Caller must avoid concurrent use/writes.

Successful return is the existing local ArtifactReceipt; no content, filename,
path or metadata retained beyond R2a receipt. The handle is not closed or
rewound; position can advance even on failure. Errors are fixed messages,
not a path or content. The limit is per call, not a global memory/time bound.
The public summary is unchanged. No connection to production analysis or
verification workflows, no parser, target access, or automatic collection.

Acceptance: synthetic temporary regular files, empty and exact cap, oversize,
invalid arguments/handle types, closed/nonzero/write-only handles, simulated
metadata and read failures, receipt parity with bytes primitive, and privacy.
