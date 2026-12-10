# G3a Subject & Resource Review acceptance

Date: 2026-12-10
Published baseline: 11f8301bbb1484870c0412d6cf1020aaf60b2095
Status: accepted locally; not published.

Added identity_relation_projection.py and subject_resource_review.py,
public build_subject_resource_review API. Shared G2b composition retains
one native pass. Existing public reconstruction and relation schemas
unchanged. Four native equality candidate kinds projected with all
member signal IDs, request/occurrence refs, roles, source/trust and types.
No raw values or selectors. Scope/receipt/blob checks, canonical counts,
whole-candidate caps, fixed review questions. No new equality algorithm,
identity resolution, policy or authority inference.

Important observed native behavior: equality groups can include different
origins. Actual synthetic HAR demonstrated one three-member candidate
spanning api.invalid and other.invalid; with only api.invalid in scope,
G3a excludes the entire candidate (excluded=1, unresolved=0). Initial
test artificially appended an already-present signal and failed; replaced
it with the real native-group fixture, without changing production logic.
Other out-of-scope and partial import tests, reduced cap tests, adversarial
native receipt/index/group/signal/message tests and one-pass equivalence
passed. Full native input is still not scope isolated. Absence of equality
does not prove inequality. Cross-origin equality even within scope does
not prove semantic equivalence.

16 new tests; 30 focused passed in 3.99 s. Projection 115/119 executable
lines, review 25/26; combined 140/145 (97%). Remaining branches include
invalid trust/role membership and binding guards. Ruff import ordering
and line length fixed. Full 3280 passed, 0 failed/skipped in 51.81 s.
Ruff, scoped format (six Python files), compileall, pip check and
git diff --check passed (CRLF warning only). Automated GUI regression
passed; no manual GUI inspection. V1-V5 hashes unchanged. HEAD matches
remote main, verified independently through GitHub. Commander local.
No Codex, dependencies, external audit, active traffic, real HAR,
commit or push.

User plans an authorized colleague-provided site as a future pilot:
API access control, secrets, undocumented operations and business logic,
not injection-only scenarios. No actual target supplied or tested.
Owner permission/scope and test rules needed before active checks.
Next G3b explicit identity/policy premises and unknowns with independent
controls. Reassess Codex for genuinely complex semantic inference.
No vulnerability detection gain or comparative superiority established.
