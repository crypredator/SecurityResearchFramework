# PHASE 16.6 - Findings & Evidence GUI

Date: 2026-12-08. Published parent 8a9fdaf5b17cb8b9a8ab88be1456ce5db1bdb4bb, 1748 passing tests. This scope documents the implemented first workspace slice and remaining work. No active verification authorization.

## 16.6.1 - Guided Findings Workspace

Connect the seven existing narrow offline decision rule subsets to the existing Tkinter desktop application. Use one imported local session and one current evaluation. Display shape suggestions, zero-based capture positions, known HTTP method/status only, incomplete context drafts, fixed guidance, evidence selectors/representations and conditional claim. Do not display raw responses or captured secrets in findings. The local context editor contains user-supplied independent material and must not be treated as a sanitized export.

Allow bounded UTF-8 local JSON input or draft editing. Preserve original loaded bytes when unchanged. Explicit acceptance binds exact digest and current case, not source authentication. Invalidate acceptance and verdict on changed selection/context or replacement document. Never infer authority from a file, prepopulate unsupported policy premises or silently promote a finding. Read rules require explicit member ordinals. Keep earlier business whole-capture limits. Explicit review requires analyst, rationale, displayed rule-specific impact and confirmation of policy/evidence/alternatives/impact; underlying guided assessment re-evaluates owned inputs. No new network or automatic execution.

Single daemon worker and main-thread event polling. No Tk calls in the worker. Block overlapping import/verification tasks and navigation while a job is active. Retain workspace across navigation within the same imported session, discard on new import/close. Closing detaches late results rather than cancelling in-flight computation. Local file checks reuse existing path gate; not a system-wide filesystem sandbox or race-free guarantee. No persistent storage or automatic context export. Local editor and case data can contain private information.

## Remaining 16.6 work

16.6.2: an in-memory collection of separately evaluated findings with exact source and current context binding, safe summary filtering by rule/status, deduplication and explicit stale/re-evaluation lifecycle. Do not merge unrelated Core cases, copy confirmations between contexts or treat shape matches as findings. Expanded detailed baseline views and advanced profile usability remain separate backlog. Persistent multi-capture research and general schema support remain pending.

Acceptance for the first slice: all seven rules through the GUI controller, actual Tk workspace from import to finding and separate assessment, exact loaded context bytes, stale-result invalidation, no overlap, local bounds, safe errors, minimum visible window and complete regression. No representative detection accuracy claim.

## 2026-12-08 - PHASE 16.6.2A local technical acceptance

Published parent 8a9fdaf5b17cb8b9a8ab88be1456ce5db1bdb4bb; accepted 16.6.1 still local. Corrected dark theme and connected seven previously placeholder pages to existing baseline native results. Local route metadata excludes query/fragment/userinfo but can contain private path identifiers; not sanitized export. Findings exchanges show routes; existing native observation/candidate records link to guided source positions. No new detection logic, automatic policy inference, ranking or vulnerability promotion. Per-view 2000-record display cap and stage completeness visible. 1787 full pytest passed in 26.85 s, 17 additional tests; Ruff/scoped format, compileall, pip check and diff check passed. Synthetic tests only; no manual screenshot review, independent review or real-world accuracy claim. See docs/reports/PHASE_16_6_2A_RESEARCH_EXPLORER.md. Next 16.6.2B finding collection/dedup/stale lifecycle; then response structure/locator usability. 16.7-16.9 knowledge base, rule repository and passive prioritization planned before separately authorized active verification. No feed implementation yet. No commit/push.
