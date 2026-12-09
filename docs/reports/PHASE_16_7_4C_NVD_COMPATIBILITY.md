# PHASE 16.7.4C - NVD CPE statement compatibility

Date: 2026-12-09
Status: accepted bounded offline CPE statement compatibility. NVD affected-data evaluation and current live API verification remain open.

NVD documentation describes configurations as NVD applicability statements and affected as separate product/version information attributed to providers. The official JSON Schema at https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema identifies version 2.2.4 and defines both fields separately. References: https://nvd.nist.gov/developers/vulnerabilities and the schema above.

ChatGPT updated source integration only; the verified Codex CPE/tree algorithm is unchanged. The bounded affected envelope is recognized and checked for array/provider-entry shape, not interpreted for product/version status. No raw affected data or provider strings are retained. Presence is explicitly recorded. CpeEvaluation.proof_scope is CPE_STATEMENT_ONLY. If affected is present, the overall status remains UNKNOWN with NVD_AFFECTED_NOT_EVALUATED, regardless of the diagnostic CPE proof status. This applies even to an empty affected array and never proves overall non-applicability. Unknown fields, malformed inputs and ineligible source states still abstain or reject; no implicit comparison or source fusion. Do not treat the diagnostic proof as a confirmed target finding. Complete affected schema and source-conflict evaluation are deferred.

Public archival compatibility (third-party repository lmodel/nist-nvd, tests/data/nvd README describes NVD API responses archived 2026-11-03; digest pinned to earlier observed bytes):
- CVE-2023-29357: fc4f208c5990d0fc65c398a18339506f73fa3e3c2e8c396f91f74feba6eade1a. Explicit example inventory, exact CPE version 2019; CPE proof APPLICABLE, overall UNKNOWN.
- CVE-2024-7102: ee811562d965f49038611fba9be1316bba707654e3e5c0ba2509cf416258ae57. Explicit example inventory, SemVer 17.4.0, community edition; CPE proof APPLICABLE, overall UNKNOWN.
- No target contact, raw records saved or authenticated source claim. Direct live NVD API access was not reverified; previous URLError remains documented. These two examples demonstrate positive archived CPE statement compatibility only, not current full NVD applicability.

10 new independent tests; 53 total cpe_sources tests passed in 0.93 s, 191/193 executable lines covered (99% rounded). Regression: 2205 passed in 29.10 s, no skips. Ruff, scoped format, compileall and pip check passed. The previous Tcl/Tk skip did not recur; no GUI fix was made. No new dependency or Codex execution needed for this integration-only change. No measurement of production detection accuracy.

Decision: close the positive archived CPE compatibility gate and move to phase 16.8; retain live NVD and affected-data evaluation as explicit backlog rather than block the reviewed offline rule repository. No claim of full NVD support. See docs/specs/PHASE_16_8_REVIEWED_RULE_REPOSITORY.md.
