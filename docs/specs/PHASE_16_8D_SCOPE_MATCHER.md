# PHASE 16.8D - Local Authorized Scope Manifest and URL Matcher

Date: 2026-12-10
Status: strict models and independent acceptance tests prepared; pure matcher pending Codex.

## 1. Purpose and boundary

Implement a passive, offline matcher for a locally curated scope manifest. It classifies a supplied HTTP target URL and method against explicit include/exclude rules. It sends no requests and never discovers scope from observed traffic.

This phase creates a reusable URL scope primitive. It does not yet accept or authenticate a program's authorization policy. An analyst must obtain and manually curate the manifest from the program's official scope source. The manifest's source_reference is metadata only and is never fetched.

The future ImportResult adapter must check every request URL/method, evaluate redirects separately, and bind the resulting scope digest to a case-specific analyst acceptance. Evidence reference membership and ResearchCase provenance are a later phase.

## 2. Models already implemented

File: src/srf/knowledge/scope_models.py

- ScopeRule: exact scheme, host, optional port, path_prefix, explicit include_subdomains flag, non-empty HTTP method allowlist.
- ScopeManifest: schema srf-scope-manifest.v1, program label, source_reference, 1..256 include rules and 0..256 exclusions.
- ScopeMatch: privacy-safe result containing status, fixed diagnostic, scope digest, optional target digest and matched rule digest.
- ScopeError: fixed error type.

ScopeRule.host is case-folded and one terminal DNS dot is removed. Wildcard host syntax is not allowed. Subdomains are included only by include_subdomains=True. Methods are a closed allowlist of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, TRACE and CONNECT. Empty method lists and wildcard methods are not allowed.

No path prefix, host, URL, source reference or query value is copied into ScopeMatch output.

## 3. Exact API to implement

Codex must create only src/srf/knowledge/scope_matcher.py:

    def scope_manifest_digest(manifest: ScopeManifest) -> str:
        ...

    def match_scope(
        manifest: ScopeManifest,
        *,
        url: str | None,
        method: str | None,
    ) -> ScopeMatch:
        ...

No other files may be modified by Codex. ChatGPT owns models, tests, integration, review, docs, full regression and Git release.

## 4. Manifest and URL semantics

- Scheme is exact: http and https do not imply each other.
- Hostnames use IDNA ASCII canonical form, lowercase, with a single trailing DNS dot normalized away.
- Standard canonical IPv4 and IPv6 literals are supported. Reject legacy/ambiguous numeric IPv4 forms and IPv6 zone identifiers.
- Host matching is exact unless include_subdomains=True. When enabled it matches the apex and label-bounded subdomains only.
- Wildcard characters are not supported. No implicit wildcard or suffix matching.
- port=None means the scheme's default port only (80 for http, 443 for https). Non-default ports require an explicit port.
- path_prefix is a path only. It must start with /. Query, fragment, backslash, control characters, malformed percent escapes, encoded separators and dot-segment ambiguity are rejected.
- Canonicalize percent escapes deterministically. Do not decode reserved separators. Reject encoded slash/backslash and literal or encoded dot segments rather than guessing how an origin server normalizes them.
- Path prefix matching uses segment boundaries: /api matches /api and /api/... but not /apix. / matches all paths on the matched origin.
- Methods are exact uppercase tokens from the ScopeMethod Literal.
- Query and fragment do not affect scope matching or target_digest; neither is returned.
- Exclusions take precedence over every inclusion.
- If multiple entries match, choose matched_rule_digest deterministically (lexicographically smallest digest).
- An exclusion only excludes methods listed on that exclusion rule.
- The matcher never follows redirects. Call it separately for each redirect target; a request's scope does not confer scope on a redirect.

## 5. Result truth table

Status is one of IN_SCOPE, OUT_OF_SCOPE or UNKNOWN.

- Exact include match (scheme, host, port, path and method) -> IN_SCOPE / INCLUDED_SCOPE_MATCH.
- Any exact exclusion match -> OUT_OF_SCOPE / EXCLUDED_SCOPE_MATCH, even if an include also matches.
- Origin/path matches an include but method is not allowed by any matching include -> OUT_OF_SCOPE / METHOD_NOT_ALLOWED.
- No include matches -> OUT_OF_SCOPE / NO_INCLUDED_SCOPE_MATCH.
- Missing URL -> UNKNOWN / MISSING_URL.
- Missing method -> UNKNOWN / MISSING_METHOD.
- Malformed/ambiguous URL -> UNKNOWN / INVALID_URL.
- Non-http(s) scheme -> UNKNOWN / UNSUPPORTED_SCHEME.
- Invalid or unsupported method token -> UNKNOWN / INVALID_METHOD.

Invalid manifest/model or malformed constructed model raises only ScopeError("invalid_scope"). Invalid top-level argument types raise ScopeError("invalid_input"). Never echo URLs, hosts, methods, exception text or manifest values.

## 6. Resource limits

- URL length: 4096 characters maximum.
- Method length: 16 characters maximum.
- Scope rules: 256 includes and 256 excludes maximum.
- Host: 253 characters maximum.
- Path prefix: 1024 characters maximum.
- Scope name: 120 characters maximum.
- Source reference: 2048 characters maximum.
- No unbounded recursion, filesystem/network/process/clock/random/environment access, external dependencies or regex backtracking hazards.

Never silently truncate. Bypassed Pydantic model_construct input must be revalidated before use.

## 7. Privacy and determinism

scope_manifest_digest hashes canonical JSON of the fully revalidated ScopeManifest with sorted keys, compact separators, ASCII output and no NaN.

target_digest hashes only normalized scheme, host, effective port and canonical path. Query and fragment are excluded. matched_rule_digest hashes a canonical normalized ScopeRule. No raw target URL, query, credentials, cookies, headers or response data may appear in output or errors.

## 8. Required independent tests

tests/test_scope_matcher.py already encodes the initial acceptance matrix. Do not edit or weaken it. ChatGPT will extend it after code review.

Required coverage includes:
- exact host, explicit subdomains, suffix-boundary attacks;
- scheme and default/non-default ports;
- path segment boundaries;
- method allowlists;
- exclusion precedence and method-specific exclusions;
- IDNA, trailing dot, standard IPv4/IPv6, legacy numeric host rejection;
- userinfo, backslash, controls, malformed percent escapes, encoded separators, dot segments, invalid ports and unsupported schemes;
- missing URL/method, invalid methods, length limits;
- query/fragment privacy and stable target digest;
- manifest-order determinism and multiple-match selection;
- model_construct bypass, oversized manifest and invalid scope rules;
- fixed errors without context/input echo;
- no I/O/network/subprocess.

No actual target testing or traffic generation is part of this phase.

## 9. Non-goals and next integration

This matcher only classifies a URL against a supplied manifest. It does not prove that the manifest is official or current, and it does not create analyst acceptance. It must not be used to claim legal authorization by itself.

PHASE 16.8E will add an explicit accepted-scope record bound to a ResearchCase and integrate the matcher with ImportResult.NormalizedExchange/NormalizedMessage. It must evaluate request URLs and redirects separately. PHASE 16.8F will verify evidence IDs against ResearchCase Evidence, occurrence, receipt and blob provenance. Do not collapse these into this pure matcher.
