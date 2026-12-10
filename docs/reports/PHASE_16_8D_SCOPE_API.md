# PHASE 16.8D - Scope API Preparation Checkpoint

Date: 2026-12-10
Status: models and independent tests prepared; matcher not implemented.

Repository inspection found that ImportResult contains normalized exchanges and normalized messages with request method, URL and redirect_url, while ResearchCase contains Evidence records linked to source occurrences and receipt/blob provenance. The generic ResearchCase model does not contain a single authorized target-scope object. AcceptedContext is an analyst acceptance of a local fixture document, not a program authorization manifest.

Therefore the next implementation is deliberately split:
1. PHASE 16.8D: local ScopeManifest model and pure offline URL matcher.
2. PHASE 16.8E: explicit analyst acceptance of an exact scope manifest and binding scope decisions to a ResearchCase/ImportResult.
3. PHASE 16.8F: evidence-ID membership and occurrence/receipt/blob provenance resolver.

Added strict ScopeRule, ScopeManifest and ScopeMatch models in src/srf/knowledge/scope_models.py and exported them from srf.knowledge. Scope rules require explicit scheme, host, method set, optional exact port, path prefix and opt-in subdomain inclusion. Exclusions will take precedence. No wildcard hosts or implicit subdomain scope. port=None is default-port-only. Scope source_reference is metadata and is never fetched.

Created docs/specs/PHASE_16_8D_SCOPE_MATCHER.md with exact API, URL canonicalization, matching truth table, resource limits, privacy rules and acceptance matrix. ChatGPT authored tests/test_scope_matcher.py (not yet runnable because the Codex target module is intentionally not present).

The URL matcher is a security-sensitive pure algorithm with IDNA/IP canonicalization, authority parsing, path normalization, encoded separator/dot-segment rejection, exclusion precedence and fail-closed behavior. Codex is to implement only src/srf/knowledge/scope_matcher.py at Ultra reasoning effort. ChatGPT will review and run all tests; Codex must not edit tests/models/docs or commit/push.

No scope decision is accepted or used by the product yet. No target traffic, network, HAR or private captures were used.
