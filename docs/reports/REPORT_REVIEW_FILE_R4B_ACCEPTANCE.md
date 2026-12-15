# R4b - local manual review file adapter: focused acceptance

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: standalone caller-controlled persistence for manual rating records.

Added src/srf/storage/manual_review_file.py and synthetic tests.
Save requires an already open empty writable regular FileIO at offset zero;
caller must select an authorized local destination and open it exclusively.
Load requires a readable regular FileIO at offset zero and bounded input.
Reject inconsistent size/offset, incomplete writes/reads, extra bytes,
and observed metadata changes on load. R4a validates payload/schema.
Never open paths, truncate, seek, close, retry, publish or access network.
No automatic directory discovery, analysis or GUI integration.
A failed write may leave partial data; no atomicity, fsync, encryption,
authenticated storage or stable-snapshot guarantee. Caller owns exclusive
handle control, selection and cleanup; an earlier caller-side truncation
cannot be prevented by this adapter.

First combined focused run: 158 passed in 0.94s. Ruff flagged three
long lines and formatting in new tests; formatted only the test file.
Final combined run with coverage: 158 passed in 1.19s, no failures or skips.
34 new synthetic tests. New module: 53 statements, 22 branch outcomes,
zero misses/partials; 100% combined coverage for this module only.
Scoped Ruff check/format, compileall and pip check PASS.
No full project regression, manual GUI, independent external audit,
independent R3c corpus, real data, new deps, Codex or target requests.
Local Commander used; Desktop Commander not used. No commit/push.
R4a checkpoint note restored in all five project tracking documents.
R3c independent evaluation remains blocked; Alpha NO-GO.

Next: define a minimal user-facing, local-only workflow for manual review
records, including explicit destination selection and incomplete-save
handling. Keep human decisions distinct from technical evidence.
