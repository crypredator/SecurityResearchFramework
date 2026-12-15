# H5 — captured JSON link inventory

Date: 2026-12-11. Local prerequisite H4 accepted.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.

Within the existing scoped research review, inspect only captured GET/200
responses without redirect metadata. Reuse bounded strict JSON parser.
Inspect top-level links arrays, explicit href and GET/HEAD method only.
Absolute HTTP(S) or root-relative href; no query, fragment, userinfo,
templates, protocol-relative URLs, inferred methods or guessed paths.
Apply existing scope matcher to declared method and resolved target.
Rejected links counted; no requests or external data transfer.

64 KiB per response, 8 MiB cumulative JSON budget, depth 16, nodes 2048,
64 array entries per response, 512 inspected entries per review, 2048
source rows. Canonical occurrence order; count omitted links and
unassessed responses. Unsupported representations and noneligible
transport do not imply absence of references. Rejected links are outside
this supported slice; completeness describes bounded processing, not
site coverage. Exact URL/method equality against observed scoped operations
only. Query variants remain distinct. Repeat references have distinct
source IDs, shared target ID. No proof of route existence or authorization.

Reference identity binds accepted receipt/snapshot/scope, method, exact
target, source occurrence/response and array ordinal. Local target retained
in memory only, excluded from model_dump and repr. Local GUI paths may
contain private identifiers; not anonymous. Serialized metadata cannot
reconstruct local targets and is not a round-trip persistence format.
No independent raw-source authentication. H5 schemas replace local H4
research/inventory schemas, no persistence migration. Existing standalone
analyzers remain unchanged. No repeated native analysis.

Captured References tab shows local reference, method, source position
and exact observed/reference-only state. Navigation opens the captured
source exchange, never sends a request to the referenced URL.
No JavaScript, HTML, OpenAPI, HAL method inference, query-bearing URL,
or nested JSON discovery in this first slice. No claims of comprehensive
hidden API discovery or vulnerability detection. No Codex needed.
