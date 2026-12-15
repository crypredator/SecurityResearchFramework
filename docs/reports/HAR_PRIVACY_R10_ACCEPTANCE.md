# R10 - local HAR privacy field summary

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
R9 publication verified at 88f3a49652ca52a44a83479a754717705f1208fd.

New module src/srf/integrations/har_privacy_summary.py and 28 synthetic
tests. Independent of existing HAR importer. Counts entries containing
selected request/response field names only, irrespective of values
(including null or empty lists). No raw field values, URLs, header names,
cookies, paths, response text or extension keys in output. Does not
inspect or classify secrets. Unknown fields not assessed. No complete
HAR schema validation; standard Python JSON decoding semantics apply.
Exact bytes, UTF-8 decode, 2 MiB input cap and 10,000 entry cap,
duplicate keys rejected. Require object log, list entries and request/
response objects; content must be object when present. CLI reads at most
cap+1 bytes from explicitly selected local file. Caller responsible for
authorized locality and path selection; no atomic snapshot or filesystem
sandbox. No automatic writing, redaction, transmission, publication,
or claim that a capture is safe to share. Counts may also be sensitive.

Run: python -m srf.integrations.har_privacy_summary capture.har

First scoped run 28 passed in 0.31s. Final focused R2-R10 regression:
337 passed in 7.24s, zero failures/skips. New module coverage 95%
(63 statements, 3 missed, 22 branch outcomes, 1 partial; CLI successful
output and main guard exercised in subprocess, not captured by parent).
Scoped Ruff, Format, Compileall, Pip Check and tracked Git Diff Check PASS
with existing line-ending warnings. Synthetic input only. No actual
user HAR opened or transmitted. No full-project regression, GUI
integration, vulnerability detector, new dependencies or independent
benchmark. Local Commander used. No Codex or Desktop Commander.
R10 local only; R3c blocked; Alpha NO-GO.
Next: practical defensive evidence handling integration and review
remaining core product gaps without duplicate dependency wrapper stages.
