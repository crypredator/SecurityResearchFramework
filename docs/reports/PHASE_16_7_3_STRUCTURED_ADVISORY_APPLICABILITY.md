# PHASE 16.7.3 — Structured advisory parsing and applicability

Date: 2026-12-09
Status: published to GitHub main; local and remote SHA verified.

## Implementation

- Codex-authored core parser/evaluator in `src/srf/knowledge/structured.py`; a narrow Codex-generated CVE version-semantics diff was reviewed and applied. Codex was run in read-only mode because workspace-write was unavailable; no sandbox or approval controls were bypassed. ChatGPT performed schema integration, code review and independent adversarial tests.
- Added immutable normalized models and public exports for CVE JSON 5.x records and GitHub Global Security Advisories (GHSA). Added runtime dependency `packaging>=24.2,<27` for PEP 440 comparisons.
- Bounded UTF-8 JSON input (8 MiB), depth and collection limits, duplicate-key rejection, non-finite number rejection, exact-byte SHA-256 and optional expected-digest check. Errors use fixed diagnostic codes. Raw source JSON, prose, references, descriptions and arbitrary URLs are not retained.
- Source authentication is always false. A matching advisory returns `advisory_match_only=true`; it is not a finding or proof that the target is vulnerable.
- CVE identity requires exact vendor/product, collectionURL/packageName or a matching secondary PURL/CPE identity. CVE 5.2 packageURL is accepted as a versionless PURL. No fuzzy product matching.
- CVE version semantics: SemVer and PEP 440 only; CVE `version=0` lower sentinel; `lessThan="*"` infinity; SemVer `lessThan="N.*"` series upper bound; inclusive/exclusive upper bounds; changes sorted by comparator and applied inclusively. Duplicate/overlapping/unsupported rules abstain. PEP 440 series wildcards and `lessThanOrEqual` wildcards remain UNKNOWN.
- CVE 5.2 affected-product unknown keys are rejected; unknown keys in older 5.x products or unknown root/metadata/CNA/ADP fields force restricted/UNKNOWN. CNA/ADP CPE applicability/configuration trees and ADP affected blocks force UNKNOWN until a dedicated tree evaluator exists. Module/program-file/program-routine constraints are not flattened.
- GHSA positive/negative version status requires reviewed, non-withdrawn, non-malware advisories and exact package identity. Supported ecosystems are npm and pip (PEP 503 package normalization and PEP 440 versions). The accepted range grammar is intentionally narrow. `first_patched_version` cross-checks an explicit upper bound; it is never used to invent one. Non-empty `vulnerable_functions` or unknown package/vulnerability fields force UNKNOWN.

## Public compatibility evidence

- Official CVEProject cvelistV5 record `CVE-2025-54236`: 7,580 bytes; SHA-256 `c0985fb4b15ed09490a838b6de058304b73223f2f2f48095ba0b81b482d21623`. Parsed as CVE 5.1.0; exact supplied Adobe Commerce identity at `2.4.4-p15` produced AFFECTED / VERSION_RULE with `advisory_match_only=true` and `source_authenticated=false`. This is a parser/advisory compatibility check, not a target finding.
- Public GitHub REST advisory `GHSA-qmhq-mh7j-xr7c`: 3,237 bytes; SHA-256 `ec5bccb94446fe22722df3185e5428461900a9a2794e330d00634dc3f186f287`. Reviewed npm advisory for `mongodb`, range `>= 3.3.3, < 7.8.0`, first patched `7.8.0`, empty `vulnerable_functions`. Parsed and matched a supplied package identity/version `4.0.0`; AFFECTED / VERSION_RULE, advisory-only. Not a target finding.
- Temporary public JSON samples stayed in ignored `.srf-tmp`; they are not release artifacts and are removed before publication. No HAR, credentials, private research data, target traffic or active verification was used.

## Verification

- 66 focused structured-advisory tests passed.
- Structured module line coverage: 96%.
- Full project regression and release static gates are recorded in the release checkpoint after completion.
- Synthetic adversarial coverage includes duplicate JSON keys, malformed/oversized/deep inputs, digest mismatch, SemVer/PEP 440 ordering, CVE lower/upper sentinels, wildcard boundaries, unsorted/duplicate changes, overlapping rules, GHSA range grammar, package identity mismatch, withdrawn/unreviewed/malware status, CPE tree abstention, unknown fields, function-level constraints and no-filesystem/no-network parser behavior.

## Limits and next step

No source signature/authenticity verification, automatic feed synchronization, NVD API ingestion, CPE 2.3 wildcard binding, CNA/ADP CPE applicability tree evaluation, GHSA function-level analysis, target software fingerprinting, exploitability/reachability analysis or finding promotion. Unsupported data returns UNKNOWN/NO_MATCH; it is not proof of safety. No precision/recall, production coverage or 100x superiority claim is established.

Next: PHASE 16.7.4 — Codex-owned CPE Applicability Tree Evaluator for CVE CNA/ADP and NVD 2.0 AND/OR/negate trees, with bounded recursion, exact CPE 2.3 matching, version-range semantics and explicit vulnerable/non-vulnerable component handling. Preserve abstention until the complete tree is supported. PHASE 16.6.2B finding collection/dedup/stale lifecycle remains open.

## Final release gate

- Focused tests: 66 passed; structured module line coverage 96%.
- Full project suite: 1,907 passed, 1 skipped in 32.03 s.
- Ruff check, scoped Ruff format check, compileall, pip check and git diff --check passed. Installed `packaging` is 26.4 and PEP 440 ordering smoke check passed.
- Normal isolated `pip install -e .` passed, including build isolation, editable wheel creation, reinstall, import and `pip check`.

## Public specifications consulted

- CVE Record Format and version-range conventions: https://cveproject.github.io/cve-schema/schema/docs/
- CVE schema source and 5.2.0 release notes (PURL/packageURL and closed affected-product schema): https://github.com/CVEProject/cve-schema
- GitHub Global Security Advisories REST API: https://docs.github.com/en/rest/security-advisories/global-advisories
- NVD Vulnerabilities API 2.0 and configuration/CPE applicability data: https://nvd.nist.gov/developers/vulnerabilities
