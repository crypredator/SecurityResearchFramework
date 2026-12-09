# PHASE 16.7.4A - CPE Name Matching

Date: 2026-12-09
Status: technically accepted name-matching slice; publication verification follows.

## Scope and ownership

Codex CLI 0.171.0-alpha.13.2 returned the isolated CPE name algorithm in read-only mode with exit code 0. ChatGPT specified the API and standards constraints, reviewed the complete returned source, installed the reviewed source through normal repository tooling, authored all tests, integrated the public exports, ran regression and owns the release. No sandbox bypass. AGENTS.md and the 16.7.4 spec now explicitly assign only complex algorithm implementation to Codex; all testing, integration, documentation and acceptance belong to ChatGPT.

## Implementation

- New module src/srf/knowledge/cpe_names.py: strict CPE 2.3 formatted-string parsing and all five source-to-target relations. The parser preserves case for future version comparisons, applies case-insensitive name matching, validates 11 fields, logical ANY/NA, escape syntax, part/language grammar and bounded leading/trailing wildcard patterns.
- Fixed diagnostic invalid_cpe_name; frozen/slotted validated Attribute records; 2048-character ASCII formatted-string limit; inventory mode requires concrete first four fields and no unquoted wildcard patterns. Optional later ANY/NA fields are retained rather than inferred.
- Wildcards match through bounded literal substring search constrained by allowed prefix/suffix lengths, not general untrusted regex. Target patterns are undefined. Mixed subset/superset or undefined relations abstain unless a disjoint attribute establishes non-overlap.
- Public exports CpeNameError, CpeRelation, parse_cpe_name, compare_cpe_names. No new dependencies, no I/O, no target traffic, no changes to existing structured-advisory evaluation.
- The API implements the explicitly bounded SRF subset of the standards, not a claim of full certified CPE compliance.

## Independent verification

129 focused pytest cases passed in 1.20 s; 152 executable statements, zero missed, 100% line coverage. The independent small-pattern oracle checked 16 combinations of leading/trailing wildcard edges against all binary strings of lengths 1 through 6 (2016 comparisons). Tests cover NIST attribute relation table, name aggregation, escaped colons and special characters, malformed and oversized inputs, direct model construction, inventory restrictions and exported API. An initial pytest iterator-deprecation warning in the test harness was fixed; final focused run had no warnings.

Full project regression: 2037 passed in 32.18 s; zero skipped. Ruff check, scoped Ruff format, compileall, pip check and git diff --check passed. These are engineering checks, not measured production precision, recall or detection efficacy.

## Source contracts

NISTIR 7695, section 6.2.1 and Figure 6-3: https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf
NISTIR 7696, sections 6.1-6.3, Tables 6-2 and 6-4: https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7696.pdf

## Limits and next step

No CPE URI binding, dictionary lookup, inventory discovery, version-range or tree evaluation, NVD/CVE applicability source normalization, signature verification, target fingerprinting, finding promotion, active verification or reachability analysis. The existing CVE product-only abstention gate remains intact. Public source compatibility for full applicability trees is deferred to 16.7.4B, not claimed here.

Next: 16.7.4B. Codex writes only the version-range relation and three-valued AND/OR/NEGATE proof-preserving evaluation algorithm. ChatGPT defines interfaces, reuses the established version comparator, writes normalized CNA/ADP/NVD source models and parsing, authors all tests, integrates the CPE context gate into structured advisories, runs public-example compatibility and full regression, reviews and releases. Keep separate source results; do not treat vulnerable=false environmental prerequisites as vulnerable components. PHASE 16.6.2B remains open.
