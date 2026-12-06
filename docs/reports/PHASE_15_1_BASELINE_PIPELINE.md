# PHASE 15.1 - Unified Baseline Analysis Pipeline

Date: 2026-12-06. Baseline: e880b37dd4a2495726833e4ab5354c3cbd1fb3c9.

Status: local technical acceptance checks passed, authorized by user for publication. Not full PHASE 15, and not an independent review of the assistant-authored corrections.

## Implementation and review

Codex added the typed Pipeline API, six sequential baseline stages, local native results excluded from serialization, safe CLI projection and http analyze command. Initial full regression: 1251 passed in 16.76 s (12 new targeted cases).

Commander review reproduced inconsistent ImportRun/ImportResult status accepted as complete, invalid configuration accepted or raised, and malformed exchanges raising TypeError. The original safe projection contained only stage statuses, without useful analyzer counts.

Corrections: reuse the existing bounded Foundation source preflight (not the owning run), validate status/metadata consistency and typed options, reject malformed input and configuration with fixed codes before dispatch, check BusinessLogic event receipt/blob/occurrence/message bindings, and project a closed vocabulary of non-negative numeric metrics. No upstream analyzer or Core/HAR changes. Native results remain local-only, not automatically safe to share. All six top-level analyzer functions are called once in fixed order; Business Logic and Sensitive Data each also run once internally in Workflow Correlation, verified by instrumentation. No network/socket or DNS access in synthetic regression. No shared aggregate CPU/RSS bound or cross-analyzer deduplication claim.

PipelineOptions limits: default/hard 1000 exchanges and 64 MiB normalized-input preflight allowance (configurable downward). The preflight reuses existing Foundation structural checks and remaining default limits, including Core references, field and node caps. Its byte allowance is not actual memory usage. First 32 MiB normalized-preflight trial rejected the larger local import. A controlled preflight probe showed 43,390,886 metered bytes and 122,361 nodes, passing at 64 MiB; therefore the separate baseline pipeline allowance is set to 64 MiB, without changing Foundation defaults or importer/analyzer ceilings. Raw HAR default remains 32 MiB, maximum 64 MiB. Over-limit analysis abstains explicitly rather than slicing the import. The two budgets are distinct.

## Verification

Final full regression: 1261 passed in 16.58 s. 22 Pipeline/CLI tests, 10 added during review; 1239 earlier tests retained. Ruff check and scoped formatting PASS; compileall, pip check and diff check passed during review. Final run includes the last import-order correction. Initial targeted tests included failed/partial imports, provenance mismatch and network-path rejection. New tests include invalid status/summary/shape, malformed options, BusinessLogic event provenance, all-stage failure, metric and serialization privacy, normalized-input limit and internal dependency call counts/offline behavior.

One intermediate full run: 1260 passed, one old Sensitive Data test failed on the substring '123'. This is a fragile short-marker assertion. A separate controlled synthetic registration-key probe reproduced the same substring appearing in source_receipt_id, not a raw CVV field. The exact intermediate failing random receipt was not retained, so its specific match location is not proven. The original test passed in isolation and the final full run passed. No earlier tests changed; recommend a separately scoped field-aware privacy assertion instead of arbitrary short-substring matching.

## Local integration smoke checks

Existing local captures were analyzed without reading raw contents into chat or writing output files. CLI JSON checked against an exact allowed field/metric/code set. Counts below describe HTTP observations or detector evidence, not unique secrets or confirmed vulnerabilities. Single elapsed measurements include CLI startup/import/analysis and are not a comprehensive throughput benchmark. First and controlled capture were run with the initial 32 MiB normalized preflight; the only later semantic change is increasing that separate allowance to 64 MiB. The larger capture was rerun on the final allowance.

| Workload | Exchanges | Endpoints | Operations | Sensitive evidence | Exit | Elapsed s |
|---|---:|---:|---:|---:|---:|---:|
| Existing local capture A | 408 | 398 | 398 | 1121 | 1 | 10.236 |
| Existing local capture B | 538 | 490 | 491 | 1366 | 1 | 12.644 |
| Controlled synthetic Proxy capture | 6 | 3 | 5 | 0 | 0 | 0.549 |

All three imports complete; all six stages returned metrics. A/B: inventory, semantic, identity complete; sensitive, business and workflow partial. Controlled capture: all six complete. Zero mapped resources/workflows in these captures is not a security verdict and does not establish missing vulnerabilities. Generic profiles and native budgets remain limited. Native diagnostic details remain available only in the local results; CLI uses closed coarse stage codes. No raw HAR, client details, URLs, credentials, signing key or private evidence retained in this report.

## Next step

Publication authorized on 2026-12-06; release documentation updated. PHASE 15.2: opt-in profile-driven advanced analysis with typed explicit configurations and coverage requests; no automatic business-semantic inference, no temporal eligibility changes. Then GUI. The original review did not commit/push; the commit containing this report identifies the authorized release.
