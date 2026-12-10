# Business Effect Discovery C1 - scoped state observation context

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: standalone context adapter; temporal correlation pending.

## Purpose

Existing lifecycle, workflow correlation, idempotency and typed invariant
engines remain unchanged. C1 supplies a bounded inventory for a separate
passive exact-target snapshot correlation experiment without a profile.
OWASP WSTG v4.2 Business Logic Testing and Test Integrity Checks motivate
the distinction between observed artifacts and application-specific
business requirements:
https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/
https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks/
The design below is SRF-specific, not an OWASP-prescribed algorithm.

## API

prepare_business_effect_context(source: ImportResult, *, manifest:
ScopeManifest, acceptance: AcceptedScope) -> BusinessEffectContext

Use existing foundation preflight (2048 exchanges, 64 MiB input budget)
and explicit accepted scope. Only in-scope requests are projected.
Exact occurrence/request/response IDs; require one request, at most
one response, exact scope request membership, bounded URL string.
Missing or invalid response status remains unknown. Every projectable
in-scope exchange is retained, including barriers, not only successful
responses. Excluded/unknown scope and unprojected exchanges are counted.

GET/200 without redirect decision: read_snapshot. Parse existing strict
JSON body (64 KiB each, 8 MiB total, depth 16, 2048 nodes, 128 root fields).
Only exact top-level state with nonempty string <=64 characters is
available; no case folding, trimming, status alias or nested traversal.
Unavailable snapshot remains a row. POST/PUT/PATCH/DELETE with status
200/201/204 and no redirect decision: mutation_response. This role
describes method/transport only, not success of a business operation.
No mutation-body interpretation. Other combinations (including 202,
403, redirects, absent status and other methods) are barriers.
Barrier does not mean actual failure or no effect.

Target group = exact captured URL string equality, including query,
scheme and host; state group = exact string equality within target
group among available snapshots. Both group IDs are minimum member
occurrence ID, not raw-value hashes. No request URL or state value in
returned models. Local transient processing retains them. IDs and
timing metadata can be correlatable and are not anonymous.

Reuse workflow_correlation._temporal_bounds exporter interval helper.
Explicit timezone, fractional timestamp and finite nonnegative duration
required; padded bounds converted to integer UTC epoch microseconds.
Unknown times remain unknown; no position-based ordering or assumption
of server chronology. Strict temporal ordering is not causality.

## Validation and limits

Canonical occurrence-ID order; unique occurrence/message references,
minimum-member group anchors and state groups confined to one target.
Role derived from method/status/redirect flag. Exact accounting of
scope, unavailable snapshots, unknown intervals and response status.
Incomplete if import incomplete, excluded/unknown scope, unprojected
exchanges or unavailable snapshots/intervals/status. All authority
flags false: resource identity, causality, backend effect, authorization,
evidence provenance, finding and dispatch. A complete report is only
complete for this narrow projection. A model is not a raw-source attestation.

## Next gate C2

Define independent exact-target before/operation/after correlation
contract. Consider all captured barriers, overlapping/missing time,
multiple mutation responses, unchanged state, redirects, incomplete
scope and alternative explanations (cache, concurrent actors, asynchronous
processing, response projection). Do not assume captured ordering
establishes causality or that absent traffic did not occur. Codex should
implement only the bounded complex correlation algorithm after models,
contract and independent acceptance tests are prepared. C1 does not
implement correlation, financial effects, idempotency inference,
invariant discovery, GUI or queue integration. No active requests.
