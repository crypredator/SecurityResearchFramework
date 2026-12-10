# PHASE 16.8E - Scope acceptance and HTTP import binding

Date: 2026-12-10
Status: accepted bounded offline API integration.

## Contract

accept_import_scope(manifest, result, analyst_accepted=True) requires an explicit exact boolean True and validates the manifest with the accepted scope matcher. It records an AcceptedScope with a case-label digest, exact receipt ID, artifact blob digest, manifest digest and digest of the supplied import's ordered scope-relevant fields and counters. classify_import_scope(manifest, result, acceptance) recomputes these values and rejects mismatched records. Each observed exchange receives a request decision from the existing matcher. A response redirectURL, Location header or 3xx status produces a separate UNKNOWN/MISSING_METHOD marker; no destination or method is guessed and no request is sent. A separately captured follow-up request is classified independently.

The adapter checks relevant receipt/blob/occurrence/message links, positions, direction, duplicate occurrence/message identity, import status and coverage. Partial imports can be classified but are never reported as complete. all_observed_requests_match refers only to the returned observed request decisions, not redirects, missing records, legal permission or authorization of an operation. It is not a gate for active testing or finding creation.

Limits: 2048 exchanges, 32768 exchange/rule pairs, 200000 entries per relevant case collection, 4096 response headers per exchange, 8192 characters per selected URL/method/redirect value. Oversize inputs are rejected rather than silently truncated. The matcher retains its own stricter URL limits. Output contains digests and fixed diagnostics, not raw request URLs, headers, body or query values. Hashes are linkage identifiers, not guaranteed anonymization.

## Trust boundary

Local analyst acceptance is caller-declared and reproducible, not a signed attestation, authenticated user action or proof of program authorization. The current case label is not a globally unique case identity; receipt/blob/snapshot binding narrows it to the supplied import. The adapter checks selected structural links but does not independently reconstruct source bytes, authenticate every nested model or prove that normalized request fields match the underlying HAR. The snapshot binds scope-relevant fields, not every message property. No generic assertion of authorized_scope is generated. The report explicitly keeps authorization_verified, evidence_provenance_verified and active_requests_enabled false. This is a standalone API integration with ImportResult, not automatic pipeline/GUI enforcement. No change to existing analyzers or the Codex matcher.

## Acceptance

30 independent synthetic tests passed (122/130 lines, 94% rounded). Tests cover explicit acceptance, request exclusions, missing request/response/exchange, redirect non-inheritance, changed URL/method/manifest/counters/order, cross-case/receipt rejection, invalid graph links, bounds, forged authorization flag and no I/O. Full regression: 2444 passed, 0 failed, 0 skipped, 28.26 seconds. Ruff, scoped format, compileall and pip check passed. No Codex run for routine adapter wiring; no target requests, real HAR or new dependencies.

Next: PHASE 16.8F evidence provenance resolver. Establish exact evidence membership, occurrence/receipt and source byte integrity, distinguish normalized observation from verified assertion and keep scope and accepted context bindings separate. Complex resolver algorithms require a narrow Codex assignment; ChatGPT owns acceptance. GUI workflow and full scope enforcement remain separate.
