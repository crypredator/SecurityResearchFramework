# PHASE 16.7.4B - CPE tree algorithm and source integration

Date: 2026-12-09
Status: offline supported subset locally accepted; positive real NVD compatibility remains open.

## Ownership and review

Codex supplied only the initial cpe_tree_engine.py algorithm on baseline b24ba7a. ChatGPT inspected the actual file, authored 111 independent tests, and found a reproducible false-positive advisory applicability defect: a ranged environmental criterion with contradictory bounds and no name-compatible asset returned FALSE, which a negated node converted to TRUE. The initial result was 110 passed, 1 failed, 98% line coverage. Codex CLI ran a narrow read-only correction at high reasoning effort, exit 0. ChatGPT reviewed and applied only the replacement leaf function, added tests and handled import wiring, source models/parsers, exports, regression and release. No sandbox bypass. The algorithm uses the existing version comparator through a lazy adapter import to avoid cyclic integration imports.

## Accepted behavior

- Bounded immutable tree engine, explicit CPE inventory (complete defaults false), SemVer and PEP 440 via the existing structured comparator, no inferred version scheme.
- Inclusive/exclusive ranges; contradictory and unsupported comparisons abstain. Conservative decision: a ranged leaf with no non-disjoint asset has no explicit comparator for that criterion and stays UNKNOWN even if the inventory is declared complete. This sacrifices some definite negative results to avoid treating unvalidated ranges as proof under NEGATE. Non-ranged absence semantics unchanged.
- Three-valued AND/OR/NEGATE, positive vulnerable versus environmental asset witnesses, only satisfying non-negated branches, deterministic first applicable configuration, no evidence from failed/unknown branches. No target finding creation.
- New cpe_sources.py normalizes bounded CVE 5.1.1+ CNA and each ADP cpeApplicability, and NVD API 2.0 configurations of one exactly selected CVE. Source ID, ordinal, provider UUID when present, exact raw-byte digest and source authentication=false are preserved. Unknown fields, malformed tree, absent or ineligible source state abstain. NVD definitive evaluation requires Analyzed status. CPE source results are not merged or authenticated. Inventory is one coherent explicitly supplied environment; combining unrelated hosts is invalid usage.
- The existing structured Advisory now retains normalized CPE sources; old product-only evaluate() abstains with CPE_CONTEXT_REQUIRED, even when a CPE source tree is malformed. The unrelated CVE prose configurations field is not parsed as CPE. New source wrapper retains only bounded CPE structure and metadata, not raw records, free text, credentials, or references. No new dependencies, runtime network or file access.

## Tests

- 115 independent tree-engine tests passed; 251/251 executable lines covered (100%).
- 43 independent source integration tests passed; 176/178 executable lines covered (99% rounded).
- Combined 158 passed in 1.18 s; 427/429 statements covered (99% rounded).
- Full suite 2194 passed, 1 skipped in 30.10 s. The existing GUI test skipped in tests/test_gui.py:38 because Tcl/Tk could not load init.tcl in the current desktop session. No new tests skipped or failed. The earlier baseline was 2037 passed; total collection is consistent with 158 additional cases.
- Ruff, scoped format, compileall, pip check and git diff --check passed. No production precision/recall, exploitability, target reachability or scanner superiority claim.

## Public source compatibility

- Official CVEProject cve-schema full-record-advanced-example.json (CVE-1900-1234, PUBLISHED), 11677 bytes, SHA-256 42d0a86da69c79a0561637d6741ab8cb7425ee7c184d582490e9c7a673b2d45a. Normalized one CNA configuration; explicitly synthetic example inventory produced APPLICABLE/SATISFYING_BRANCH and advisory_match_only=true. Existing product-only evaluator retains the context gate. This is a public schema example, not target testing.
- Direct NVD API 2.0 request could not be completed (URLError); no live response or positive actual NVD match is claimed.
- Third-party public archive lmodel/nist-nvd tests/data/nvd documents responses captured 2026-11-03. Archived CVE-2022-44117, SHA-256 24a89dc1009e36e1e31cda0fb0402fe260e900a6cce448faf542afcb8f20484a (Modified) abstained with SOURCE_STATE. CVE-2023-29357, SHA-256 fc4f208c5990d0fc65c398a18339506f73fa3e3c2e8c396f91f74feba6eade1a (Analyzed) abstained with UNKNOWN_SOURCE_FIELDS because its NVD record contains the additional affected field. CVE-2024-7102 also abstained with UNKNOWN_SOURCE_FIELDS. Additional archived Modified/Deferred/Rejected examples abstained. These are archive compatibility and abstention checks, not a successful live NVD match; synthetic NVD configurations and positive proofs passed.
- Raw public samples were read in memory and not stored or staged.

References:
- https://github.com/CVEProject/cve-schema/blob/main/schema/docs/full-record-advanced-example.json
- https://nvd.nist.gov/developers/vulnerabilities
- https://lmodel.github.io/nist-nvd/knowledge/datasets/nvd-extract/

## Limits and next step

No dictionary/network discovery, automatic feed synchronization, CPE URI binding, full source schema conformance, source authenticity, cross-host inventory inference, full target detection or exploitability verification. NVD additional affected data is deliberately not merged with configurations. Follow-up: verify current NVD affected semantics and a positive public NVD configuration fixture, preserve source isolation, then close the remaining compatibility gate and proceed to PHASE 16.8 reviewed detection rule repository. PHASE 16.6.2B remains open. Do not report the entire 16.7.4 phase as unconditionally complete.
