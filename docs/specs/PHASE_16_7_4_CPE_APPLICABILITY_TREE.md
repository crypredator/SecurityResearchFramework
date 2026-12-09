# PHASE 16.7.4 — CPE Applicability Tree Evaluator

Status: Codex implementation task; not accepted until independent review and full regression.
Priority: correctness and abstention over coverage.
Date: 2026-12-09.

## Objective

Evaluate CVE CNA/ADP CPE Applicability Statements and NVD API 2.0 configuration trees against an explicitly supplied local CPE inventory. This is an advisory applicability result only. It MUST NOT create, confirm, or promote a vulnerability finding.

The evaluator must preserve source boundaries. CNA, each ADP provider, and NVD configurations are independent statements. Never merge them with implicit AND/OR. Return one result per source; conflicting source results remain visible and are not silently reconciled.

## Codex ownership

Codex implements the CPE parsing, name-matching relation, version-range handling and Boolean evaluator. ChatGPT owns this contract, source review, independent adversarial fixtures, code review, regression, integration and release. Use only synthetic fixtures in Codex. No HAR, cookies, credentials, private source, target evidence or non-public research data may be sent to Codex or a network. Prefer workspace-write; if unavailable, request a read-only diff and apply only after review using normal repository tools. Never bypass approvals or sandbox controls.

## Authoritative semantics

- CPE 2.3 formatted string binding and attribute escaping: NISTIR 7695.
- CPE Name Matching relations (EQUAL, SUPERSET, SUBSET, DISJOINT, UNDEFINED): NISTIR 7696.
- CVE `cpeApplicability` structure and logical semantics: CVE CPE Applicability Quick Start Guide, version 1.1.
- NVD source format: NVD Vulnerabilities API 2.0.
- CVE `cpeApplicability` and NVD `configurations` are structurally similar but remain separate source types.

References:
- https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf
- https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7696.pdf
- https://www.cve.org/Resources/Roles/Cnas/CPEinCVERecordsGuide.pdf
- https://nvd.nist.gov/developers/vulnerabilities

## Inputs and normalized model

Create an independent module `src/srf/knowledge/cpe_applicability.py`. Do not retain raw JSON or arbitrary source prose.

Required public interfaces (names may be adjusted only with a documented equivalent contract):

- `parse_cve_cpe_sources(raw: bytes, expected_digest: str | None = None) -> CpeSourceSet`: parse the CVE record's CNA `cpeApplicability` and each ADP `cpeApplicability` separately. Preserve providerOrgId when present. Do not treat the unrelated CVE `configurations` field as `cpeApplicability`.
- `parse_nvd_cpe_sources(raw: bytes, cve_id: str, expected_digest: str | None = None) -> CpeSourceSet`: select exactly one CVE from an NVD API 2.0 response and parse its `configurations`. Require `vulnStatus == "Analyzed"` for definitive results; missing, pending, deferred or rejected status forces UNKNOWN. Do not fetch anything.
- `evaluate_cpe_source(source: CpeSource, inventory: CpeInventory) -> CpeEvaluation`: pure local evaluation.
- `CpeSourceSet` carries exact-byte SHA-256, source-authentication=false and independent source records.
- `CpeSource` source type is CNA, ADP or NVD; contains only normalized configurations and bounded source metadata.
- `CpeInventory` contains bounded `CpeAsset` entries and an explicit `complete: bool`. Default completeness MUST be false. A partial inventory cannot prove absence.
- `CpeAsset` contains a CPE 2.3 Name and an optional explicit version comparator type (`semver`, `pep440`/Python). Do not infer a comparator from the CPE string, vendor, product, package ecosystem or advisory.
- Results use `APPLICABLE`, `NOT_APPLICABLE`, `UNKNOWN`; include fixed reason codes, source identity/digest, configuration index and matched vulnerable/context asset indices. Always set `advisory_match_only=true`.

Add normalized CPE sources to the existing CVE Advisory model without breaking existing constructors. When an advisory has a CPE applicability source, the existing product/version-only `evaluate()` MUST abstain with a fixed `CPE_CONTEXT_REQUIRED` reason; it must not return AFFECTED/UNAFFECTED while ignoring a required CPE tree. The new CPE evaluator returns a separate advisory-only result.

## CPE 2.3 name parsing and matching

- Support only the 2.3 Formatted String Binding: `cpe:2.3:` followed by exactly 11 attributes in this order: part, vendor, product, version, update, edition, language, sw_edition, target_sw, target_hw, other. Reject URI binding and malformed component counts.
- Parse escaped separators and quoted special characters according to NISTIR 7695. Do not split on an escaped colon. Quoted `\*` and `\?` are literal characters; unquoted whole-component `*` is ANY and `-` is NA.
- Support unquoted wildcard `*` (zero or more) and `?` (zero or one) only in the leading/trailing positions permitted by NISTIR 7695/7696. Implement bounded linear-time token matching, not general untrusted regular expressions. Reject unsupported embedded wildcard patterns, malformed quoting and non-ASCII input as UNKNOWN/invalid input; never approximate with substring matching.
- CPE Name inventory entries must meet CVE guide acceptance criteria: part, vendor, product and version populated; those attributes cannot be ANY or NA. Match Criteria may use ANY/NA as allowed by the CPE specifications.
- Implement the NISTIR 7696 attribute and name comparison relation, not a Boolean substring comparator:
  - EQUAL: identical represented sets.
  - SUPERSET: source criteria covers the target CPE Name.
  - SUBSET: source criteria is more specific than the target inventory name.
  - DISJOINT: no overlap.
  - UNDEFINED: comparison cannot be determined.
- Aggregate the 11 attribute relations per NISTIR 7696: any DISJOINT attribute makes the name DISJOINT; otherwise any UNDEFINED makes it UNDEFINED; all EQUAL yields EQUAL; only EQUAL/SUPERSET with at least one SUPERSET yields SUPERSET; only EQUAL/SUBSET with at least one SUBSET yields SUBSET; a mixture of SUBSET and SUPERSET yields UNDEFINED.
- Attribute relation table (source criteria compared with target inventory CPE): ANY/ANY=EQUAL; ANY/NA or ANY/literal=SUPERSET; NA/ANY=SUBSET; NA/NA=EQUAL; NA/literal=DISJOINT; literal/ANY=SUBSET; literal/NA=DISJOINT; equal literals=EQUAL; different literals=DISJOINT. Source wildcard-pattern/target literal is SUPERSET if the pattern matches, otherwise DISJOINT; source wildcard-pattern/target ANY is SUBSET; source wildcard-pattern/target NA is DISJOINT. Wildcard-pattern vs wildcard-pattern and literal vs wildcard-pattern are UNDEFINED.
- Compare literal string values using the standard's case-insensitive rules. Do not implement ad-hoc vendor aliases or product-name normalization.
- No CPE dictionary/network lookups. `matchCriteriaId` is optional metadata, not proof or trust.

## CPE Match String Ranges

A range entry must use a valid CPE Base String: the version and update attributes are `*`; the four bounds are `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`.

- At most one start bound and one end bound may be present. Both inclusive and exclusive variants on the same side are contradictory and yield UNKNOWN.
- A range requires a concrete target CPE version and an explicit caller-supplied comparator type. Support only the shared SemVer and PEP 440 comparators already used by structured advisories. Unknown/product-specific version schemes yield UNKNOWN.
- Do not infer version ordering lexically, from CPE dictionary order, vendor, package name or a first-patched value.
- Compare lower/upper boundaries with exact inclusive/exclusive semantics. Lower greater than upper is invalid and UNKNOWN. Equal bounds with both inclusive describe one exact version; equal bounds with either side exclusive describe an empty range and are a definite non-match. Invalid bounds, unsupported prerelease semantics, contradictory ranges or a non-ANY version/update in a range base string yield UNKNOWN.
- If no range bounds exist, use CPE Name Matching for the version attribute (including literal, ANY and NA semantics); do not run a generic version comparator.
- Reuse the existing structured-advisory SemVer/PEP 440 comparator through a shared internal module/refactor. Do not create a second, divergent version-ordering implementation.

## Applicability Boolean semantics

CVE guide semantics:

- The top-level `cpeApplicability` array is an implicit OR across configurations.
- Each configuration has one or more nodes. Its optional operator combines nodes; if omitted, it is safe to infer only when there is exactly one node. Multiple nodes without an operator yield UNKNOWN. Optional `negate` inverts the configuration result.
- Each node requires an AND/OR operator and one or more `cpeMatch` entries. The node operator combines those entries. Optional `negate` inverts the node result.
- Every cpeMatch requires `criteria` and Boolean `vulnerable`. A `vulnerable=true` match represents a vulnerable component. `vulnerable=false` represents an environmental prerequisite and MUST NOT count as the vulnerable component.
- NVD API 2.0 configurations use the equivalent documented operator/negate/nodes/cpeMatch structure. Reject legacy NVD 1.1 child-node formats; do not silently flatten them.

Use three-valued logic TRUE/FALSE/UNKNOWN. For each cpeMatch leaf: any EQUAL/SUPERSET asset match makes the leaf TRUE; if there is no proven match but any asset comparison is SUBSET/UNDEFINED, the leaf is UNKNOWN; only when every asset is DISJOINT may a complete inventory make the leaf FALSE. With incomplete inventory, an otherwise absent leaf is UNKNOWN. A positive match remains TRUE even for an incomplete inventory.

- AND: any FALSE => FALSE; else any UNKNOWN => UNKNOWN; otherwise TRUE.
- OR: any TRUE => TRUE; else any UNKNOWN => UNKNOWN; otherwise FALSE.
- Negate inverts TRUE/FALSE and preserves UNKNOWN.
- Preserve positive vulnerable-asset evidence only from satisfying, non-negated branches. Negated subtrees never contribute vulnerable assets. `vulnerable=false` leaves never contribute vulnerable assets.
- Final configuration is APPLICABLE only if its Boolean expression is TRUE AND at least one positive `vulnerable=true` CPE asset is proven in a satisfying branch.
- TRUE with no positive vulnerable asset is UNKNOWN (`NO_VULNERABLE_COMPONENT`), not APPLICABLE.
- FALSE is NOT_APPLICABLE only when complete inventory made all relevant absence conclusions definitive.
- UNKNOWN at any required AND condition, unsupported relation, incomplete inventory absence, or ambiguous source data remains UNKNOWN.
- Across the top-level configuration array, any proven APPLICABLE configuration is APPLICABLE; if none applies but one or more are UNKNOWN, result UNKNOWN; only all definitive FALSE configurations produce NOT_APPLICABLE.
- Never combine separate CNA, ADP and NVD source results. A caller may observe disagreement; no source is silently preferred.

## Bounds and safety

- Raw JSON max 8 MiB; duplicate keys, invalid UTF-8, non-finite numbers, excessive nesting and malformed structures rejected with fixed diagnostics.
- Max 64 configurations/source, 256 nodes/source, 128 CPE matches/node, 512 CPE matches/source total, 2 tree levels (configuration -> nodes -> cpeMatch), 11 CPE attributes, 2048 chars/CPE string, 1024 chars/version boundary, 256 inventory assets.
- Bound all strings and arrays before constructing models. No recursive unbounded traversal, regex backtracking, dynamic code, file I/O, network I/O or environment discovery.
- Unknown fields in CPE source structures must force UNKNOWN or reject the source; never ignore a potentially meaningful condition.
- No raw criteria, references, descriptions, URLs, credentials or source JSON retained beyond normalized identifiers and bounded CPE criteria.
- Source authentication is always false; a digest is identity/integrity metadata, not authentication.
- No active verification, exploitability inference, target finding promotion or claims of precision/recall.

## Required tests

Synthetic tests must cover:
1. CPE 2.3 field count, escaping, quoted wildcards, ANY/NA and malformed input.
2. NISTIR 7696 attribute relation truth tables and 11-field aggregation (equal, superset, subset, disjoint, undefined and mixed subset/superset).
3. Leading/trailing `*` and `?` wildcard semantics; embedded wildcard rejection; case-insensitive literals.
4. CPE Match String Range version/update base-string constraints, all four bound types, SemVer/PEP 440, unsupported comparator, invalid/contradictory/empty ranges.
5. Node AND/OR/negate, configuration AND/OR/negate, top-level implicit OR.
6. vulnerable=true vs vulnerable=false prerequisites, positive vulnerable evidence under negation, true-without-vulnerable-leaf => UNKNOWN.
7. Complete vs incomplete inventory absence semantics, partial identity and multiple assets.
8. CNA, multiple ADPs and NVD source parsing; no cross-source merge; multiple CVEs in one NVD response and exact cve_id selection; NVD non-Analyzed status abstains.
9. Unsupported legacy child nodes, unknown fields, malformed UUIDs, missing required flags and invalid operators abstain/reject.
10. Bounds, duplicate JSON keys, oversized/deep input, digest mismatch, no-filesystem/no-network behavior.
11. Existing structured advisory tests and full repository regression remain green.

## Acceptance and release

- Codex supplies only the assigned algorithm implementation. ChatGPT writes and runs all synthetic tests, independently reviews the algorithm, integrates source parsers/models and owns release acceptance.
- Require at least 95% line coverage for the new CPE evaluator module, full Ruff/format/compileall/pip check and full pytest.
- Test against public CVE/NVD examples as source-compatibility fixtures only; do not call the result a target finding.
- Update the Phase 16.7.3 parser so supported `cpeApplicability` trees are normalized, not silently discarded. Unsupported `configurations` fields remain restricted until explicitly parsed.
- Record all unsupported cases and source limitations. Commit/push only after exact allowlist and secret scan; no HAR, DB, raw advisories or credentials in Git.

## Implementation sequence

16.7.4A: isolated CPE formatted-string parser and NIST attribute/name relation algorithm in cpe_names.py; ChatGPT tests and reviews it before integration. 16.7.4B: version-range and three-valued tree evaluation algorithms, then source normalization and Advisory integration by ChatGPT. The first slice alone is not a complete CPE Applicability Engine. Keep existing product-only abstention until the second slice is verified.


## 16.7.4B implementation clarification

The equivalent implementation is split into cpe_tree_engine.py (Codex algorithm) and cpe_sources.py (ChatGPT integration). The public source-aware evaluation wrapper is evaluate_advisory_cpe; the tree evaluator remains evaluate_cpe_source. A ranged leaf without a non-disjoint candidate cannot establish its comparator, so it remains UNKNOWN even in a complete inventory. This intentional conservative restriction prevents negation of unvalidated ranges from becoming positive evidence. Inventory must describe one coherent environment, not unrelated hosts. NVD API responses containing unimplemented additional affected data abstain rather than merge that field with configurations. Positive real NVD compatibility is an outstanding acceptance gate; synthetic NVD and public CVE example compatibility are verified.
