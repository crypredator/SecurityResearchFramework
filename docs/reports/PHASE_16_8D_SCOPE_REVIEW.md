# PHASE 16.8D - Initial independent matcher review

Date: 2026-12-10
Status: acceptance blocked; targeted Codex correction required.

Baseline 69f5ab967635b699ebfc605b4dfd83d4db2cbc63, branch phase-16-8d-scope-matcher. Initial Git working tree contained only the new scope_matcher.py, no tracked edits. Codex reported no tests or release actions; its session command log was not located, so that statement was not independently verified.

ChatGPT read the actual implementation and ran the original 43 focused tests: 42 passed, 1 failed, 192/208 lines covered (92% rounded). IDNA failure was a pre-existing malformed fixture containing '?' rather than U+00FC; manually verified correct Unicode input. Corrected the fixture with a Python Unicode escape.

Additional synthetic probes showed ScopeRule.casefold changed a lossy Unicode host spelling into a different ASCII name and strip_whitespace changed an explicit path prefix. ChatGPT corrected model normalization, added validation tests, and extended the conservative path acceptance policy. Literal semicolon path parameters and percent-encoded non-unreserved ASCII bytes must abstain because alternate origin routing interpretations are not modeled. Synthetic root-include and path-exclude examples reproduced the permissive result. No target traffic was sent and no actual server bypass is claimed.

Extended suite after model and fixture corrections: 57 passed, 17 failed. Remaining failures: nine ambiguous target paths and eight ambiguous scope rule paths. No algorithm modification by ChatGPT; Codex must supply only the _path correction. See section 10 of docs/specs/PHASE_16_8D_SCOPE_MATCHER.md. All tests are synthetic. Initial Ruff import-order issue in the test was fixed; full regression is deferred until the focused acceptance suite passes. No commit/push of this unaccepted work.


## 2026-12-10 - PHASE 16.8D bounded offline matcher accepted

Codex authored the original matcher. Independent review originally found 42 passed, 1 failed (malformed IDNA fixture), then 57 passed, 17 failed after model/fixture corrections and expanded conservative path tests. At the user's explicit request ChatGPT applied the narrow _path correction directly without another Codex run. Literal semicolon, percent-encoded non-unreserved ASCII and decoded whitespace are rejected; the other existing path checks remain. Formatted the module and exported match_scope and scope_manifest_digest. Focused suite 74 passed in 0.78 s, 194/208 executable lines covered (93% rounded). Full suite 2414 passed, zero failures or skips in 28.96 s. Ruff, scoped format, compileall, pip check, public import and diff check passed. Scope classification is against the supplied local manifest only; not a legal authorization verdict, not a server routing equivalence oracle. No target traffic, external scope fetching or HAR data used. Next 16.8E: explicit case-bound scope acceptance and ImportResult integration; 16.8F evidence provenance remains open.
