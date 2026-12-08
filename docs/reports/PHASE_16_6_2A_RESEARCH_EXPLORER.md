# PHASE 16.6.2A - Research Explorer and theme correction

Date: 2026-12-08. Published parent 8a9fdaf5b17cb8b9a8ab88be1456ce5db1bdb4bb. Includes uncommitted accepted 16.6.1. User screenshot showed unreadable light-on-white table and inadequate exchange context. This slice addresses that feedback before further finding lifecycle development.

## Implementation and limits

Explicit dark Tk/ttk Treeview, heading, Notebook and readonly Combobox styling. Seven formerly placeholder pages now display bounded projections of existing baseline native results: Endpoints, Responses, Identity, Sensitive Data, Business Logic, Workflows, Candidates. Displayed records are observations or native candidates, not vulnerability verdicts. Native stage partial/unavailable status and a per-view 2000-record display cap are visible; filter applies only to displayed records. No severity ranking, new detector, automatic policy inference or evidence promotion. Existing source positions link one/two-exchange records into the guided Findings workspace. Findings exchange list now includes local route metadata. Query strings, fragments and userinfo are excluded; route paths can still contain private identifiers or credentials, so this is not sanitized export. No response values, header values or credential values are displayed by these metadata projections. Context editor remains private local data. No network, dependencies or changes to analyzer semantics.

## Verification

Full pytest 1787 passed in 26.85 s (17 additional tests; all previous 1770 retained). Ruff check, scoped Ruff format (11 files), compileall, pip check and git diff check passed. Tests cover each page projection, synthetic credential-pattern redaction labels, no audience/ownership inference, route parsing exclusions, unavailable/partial stages, display cap, theme properties and actual Tk navigation to Findings. Initial lint issues corrected. No manual visual screenshot verification of the updated interface, no real target capture tested, no independent second-author review. Repository-wide format not rechecked.

## Remaining work

16.6.2B: in-memory findings collection, filters, deduplication and stale lifecycle. Further GUI work: bounded local response structure and safe explicit member locator selection, richer evidence links and prioritization. These are not implemented by this slice. Proposed and now planned knowledge-base extension before separately authorized active verification: 16.7 local versioned advisory/classification store, 16.8 reviewed versioned rule repository and rule contract, 16.9 passive hypothesis discovery and prioritization using supported evidence. No external feed connector or CVE matching yet. Measure practical accuracy and effort; no claim that these projections detect new vulnerabilities.

16.6.1 and 16.6.2A locally accepted; no commit/push in this turn.
