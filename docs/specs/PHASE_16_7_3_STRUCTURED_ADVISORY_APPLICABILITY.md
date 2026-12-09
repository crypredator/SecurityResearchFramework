# PHASE 16.7.3 — Structured advisory records and conservative package applicability

Status: published to GitHub main; local and remote SHA verified.
Date: 2026-12-09.

## Objective and ownership

Add a pure, offline, deterministic advisory normalization and package-version applicability layer. It consumes caller-supplied public advisory JSON and an explicitly supplied software identity. Never infer product/package/version from an HTTP response, HAR, banner, URL, or CVE text. This is advisory correlation only, not a vulnerability finding or proof vulnerable code is reachable.

Codex implements the core parser/evaluator. ChatGPT owns this contract, code review, independent adversarial tests, regression, integration and release. Send no captures, credentials, cookies, tokens, private source, customer evidence or non-public research data to Codex or a network. Use only synthetic fixtures. Use workspace-write when available; if unavailable, request a read-only diff and apply only after review using normal repository tools. Never bypass approvals or sandbox controls.

## Authoritative source contracts

1. CVE Record Format 5.x CNA container: https://cveproject.github.io/cve-schema/schema/docs/
   - Read containers.cna.affected, versions, defaultStatus, status, versionType, lessThan, lessThanOrEqual, changes. CVE 5.2.0 adds the optional packageURL (PURL) identifier; it must not be assumed present in 5.0/5.1 records.
   - Only PUBLISHED records eligible for positive/negative version status.
   - version+status without range is exact-version rule. Ranges use declared comparator, inclusive lower bound and lessThan (exclusive) or lessThanOrEqual (inclusive) upper bound. changes.at applies inclusively. Missing defaultStatus means unknown.
   - Validate malformed/ambiguous structures; never guess unknown version semantics.
2. GitHub global advisory REST API: https://docs.github.com/en/rest/security-advisories/global-advisories
   - Read ghsa_id, cve_id, type, withdrawn_at, vulnerabilities[].package.ecosystem/name, vulnerable_version_range, first_patched_version, vulnerable_functions and cwes. Empty vulnerable_functions adds no restriction; a non-empty function list requires code-level analysis and therefore forces UNKNOWN.
   - Only reviewed, non-withdrawn, non-malware advisories can produce affected/unaffected package result.
   - Strict supported range grammar: = VERSION, <= VERSION, < VERSION, >= VERSION, or one lower plus one upper comparator separated by comma. Reject > and other unsupported operators, OR expressions, wildcard ranges, whitespace tricks, contradictory or duplicate bounds; never partially interpret. Permit zero or one ASCII space after each operator and exactly one space after the comma.
   - Only npm (strict SemVer 2.0.0) and pip (PEP 440) comparisons are in scope. Other ecosystems remain unsupported/unknown.
3. NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities
   - NVD CPE configuration tree evaluation is OUT OF SCOPE. CVE 5.1.1+ cpeApplicability blocks in CNA/ADP containers also carry AND/OR and possible negation. If any cpeApplicability/configurations block is present in CNA, or an affected/cpeApplicability/configurations block is present in an ADP container, mark all affected-product results UNKNOWN until a dedicated tree evaluator exists. Do not flatten, approximate, or infer applicability from CPE substrings. Record as deferred Codex task.

## Required API and models

Create a focused module under src/srf/knowledge/ and export public API from srf.knowledge. Follow existing strict/frozen DomainModel conventions. Pure parsing/evaluation only: no sockets, HTTP client, filesystem reads, environment inspection, subprocesses or database access.

Expose:
- bounded JSON parser for one CVE Record 5.x object and one GitHub global advisory object;
- normalized immutable advisory model: source, source record ID, CVE/GHSA aliases, publication/update timestamps when present, source state, source payload SHA-256, source_authenticated=false, CWE IDs and affected product/package entries;
- explicit SoftwareIdentity: caller-provided ecosystem/package name and/or collection_url/package_name and/or vendor/product identity, version, optional version type, optional PURL/CPE/platform fields. No inference from captured traffic;
- evaluator returning closed enum AFFECTED, UNAFFECTED, UNKNOWN, NO_MATCH, WITHDRAWN and fixed reason code. Identify exact source rule. Include advisory_match_only semantics.

Do not retain arbitrary raw JSON, free-text descriptions, arbitrary references/URLs, credentials or executable content. Retain only bounded validated identifiers, source metadata, package/product identity, version rules and CWE IDs. Hash exact original bytes. Optional expected SHA-256 is integrity pin only; source_authenticated MUST remain false because digest alone does not authenticate origin.

## Identity semantics

- Exact normalized identity only. No fuzzy matching, substring matching, vendor aliases, product guessing, CPE wildcard expansion or package-name inference.
- GHSA package identity requires ecosystem+name. CVE package identity may use exact collectionURL+packageName without inferring an ecosystem. Document ecosystem normalization (e.g. PEP 503 canonicalization for pip; npm case rules); otherwise exact comparison.
- CVE product identity requires either an explicit vendor+product pair or an exact collectionURL+packageName pair. CVE 5.2 packageURL (PURL) and cpes are optional secondary identifiers and may corroborate an existing product identity, but must not replace the required pair. Add collection_url to SoftwareIdentity; never infer an ecosystem from a collection URL. PURL/CPE comparisons are exact only; no CPE match-string/range semantics.
- Incomplete/conflicting identity -> UNKNOWN/INSUFFICIENT_IDENTITY. Definite product mismatch -> NO_MATCH, not UNAFFECTED.
- Platform constraints require caller platform evidence sufficient to establish intersection; missing platform -> UNKNOWN, known non-intersection -> NO_MATCH.
- Missing advisory or version is never evidence of safety.
- CVE 5.2 affected-product objects are closed schema: reject unknown product keys. For earlier 5.x records, unknown product keys mark the product restricted/UNKNOWN. Unknown root, metadata, container, CNA or ADP keys also force restricted/UNKNOWN; known descriptive/metric/reference fields may be ignored. Unknown GHSA vulnerability/package fields force restricted/UNKNOWN. Never silently ignore a potentially meaningful applicability field.

## Version status semantics

- Strict SemVer 2.0.0 for semver; PEP 440 via explicit packaging dependency for python/pip. Do not silently coerce invalid versions.
- SemVer build metadata does not affect precedence; prerelease ordering follows SemVer exactly. PEP 440 epochs, pre/post/dev/local segments follow packaging.Version.
- Exact CVE rules without versionType compare supplied version string exactly; do not guess comparator.
- CVE ranges implement inclusive lower bound, exclusive/inclusive upper bound and inclusive changes.at. The CVE convention version=0 means earliest possible lower bound; support it for SemVer (0.0.0-0 sentinel) and PEP 440 (0.dev0 sentinel) only when a range upper bound exists. For lessThan only, * means positive infinity and N.* means the upper end of the N.x series; implement N.* for SemVer by using the exclusive boundary (N+1).0.0-0. PEP 440 N.* and lessThanOrEqual wildcards remain UNKNOWN. A lessThan=* range may contain changes; exact-version rules without an upper bound must not contain changes. Re-sort changes by the declared comparator before evaluation, reject duplicate/ambiguous points, and apply each transition inclusively. Custom/git/rpm/maven or unknown versionType -> UNKNOWN. Never use lexicographic comparison for unsupported schemes.
- CVE defaultStatus defaults to unknown; preserve explicit affected/unaffected/unknown.
- Overlapping/ambiguous rules, invalid bounds, duplicate changes or contradictory source data must not produce AFFECTED/UNAFFECTED. Return UNKNOWN with fixed reason or reject record atomically.
- GHSA parsing is all-or-nothing. npm uses SemVer; pip uses PEP 440. Unsupported grammar/ecosystems -> UNKNOWN, not guessed answer.
- AFFECTED/UNAFFECTED means only supplied identity/version matches a public advisory's structured statement. It must never create/promote an SRF finding or claim target vulnerability.

## Limits and exclusions

- Max raw JSON 8 MiB/object; 256 affected entries; 256 version rules/product; 128 CWEs; bounded strings; duplicate JSON keys rejected; non-finite constants rejected; recursion/type errors become fixed safe diagnostics without echoing source text.
- No network, active target requests, GUI, CLI, automatic feed synchronization, persistence/schema migration, CPE tree evaluation, dependency/SBOM parsing, source signature verification or CVE-to-finding promotion.
- Do not add dependency except packaging if needed for PEP 440; pin supported major range in pyproject.toml. No runtime fallback to transitive imports.

## Synthetic acceptance tests

1. CVE published/rejected/unknown; invalid IDs; duplicate JSON keys; size/depth/type limits; digest mismatch; source_authenticated always false.
2. CVE exact affected/unaffected/unknown; defaultStatus; lower/upper inclusive/exclusive boundaries; change transitions exactly at at; SemVer prerelease/build metadata; PEP 440 epoch/pre/post/dev/local; invalid versions.
3. Unknown/custom/maven/rpm/git type; prefix wildcard bounds; missing version/platform; vendor/product mismatch; package normalization; ambiguous/overlapping rules; multiple affected products.
4. GHSA reviewed/unreviewed, withdrawn, malware; exact and bounded ranges; boundary tests; malformed/unsupported/contradictory grammar; npm/pip supported; all other ecosystems unknown.
5. Metamorphic negatives: one-character identity mismatch never matches; CVE alias alone never establishes package identity; version outside range never remains affected; no identity/version inferred from free text.
6. Monkeypatch socket/DNS and filesystem access to fail during parser/evaluator; prove no network/file access.
7. Deterministic outputs/reason codes; no raw untrusted values in errors; full regression, Ruff, format, compileall and pip check.

## Deliverables

Implementation and synthetic tests; report at docs/reports/PHASE_16_7_3_STRUCTURED_ADVISORY_APPLICABILITY.md with exact formats/schemes, limits and results. No commit/push by Codex. ChatGPT independently reviews and tests.
