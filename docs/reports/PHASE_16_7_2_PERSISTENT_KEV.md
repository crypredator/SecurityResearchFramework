# PHASE 16.7.2 — Persistent KEV catalog

Date: 2026-12-08. Local technical acceptance; publication not authorized.

## Scope and implementation

- Add opt-in PersistentAdvisoryCatalog with explicit create/open for a trusted private local SQLite file, no implicit overwrite or migration. The existing AdvisoryCatalog remains in-memory.
- Validate application ID, schema version, exact schema, page cap (128 MiB), quick_check, foreign keys, snapshot cap and entry counts on opening. Serialize history checks and inserts with BEGIN IMMEDIATE. Bounded explicit local JSON import; SHA-256 identifies original bytes, not source authentication. No automatic network fetching.
- Caller supplies timezone-aware now and nonnegative max_age to classify release age (empty, future_release, fresh, stale). Does not verify newest upstream release. No automatic eviction: eight-snapshot cap remains.
- Real-feed compatibility defect: U+202F in product and vulnerabilityName of CVE-2025-54236 was rejected by the former printable-character test. Permit Unicode category Zs while rejecting control/format and line separators in labels. Preserve original text and all other parsing guards.

## Evidence

- 53 KEV tests passed in 0.81 s; 14 new controls. Full pytest: 1840 passed in 29.54 s, retaining baseline 1826. Ruff check passed.
- Separate manual compatibility check against public CISA mirror https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json : version 2026.12.07, released 2026-12-07T17:52:49.014600+00:00, 1815 CVEs, 1917494 bytes, SHA-256 970b63d8886466efc69e57b497c23314d402081e283da0e24abbe45e49840e64. Import, close/reopen and exact lookup of every record passed. One intervening read timed out; bounded retry succeeded. Temporary database removed, no raw public feed or database stored in repository.
- No target network activity, HAR transfer, applicability claim or finding promotion. Only the public feed was fetched during this manual compatibility check.

## Limitations and next work

Local SQLite files must be trusted; structural checks are not authenticity or tamper verification. No automatic rotation, database migration, feed synchronization, GUI or CLI integration. No independent review or measured detection accuracy. Next: explicit feed update/retention UX and source trust policy; then 16.7.3 structured advisory sources and version applicability, without automatic vulnerability confirmation. Prior local uncommitted changes retained.

## Explicit maintenance CLI

Use a private local directory outside the repository. Obtain public KEV JSON separately from the official CISA mirror, verify an independently acquired expected digest when available, and import explicitly:

```powershell
python -m srf knowledge create C:\local\kev.sqlite
python -m srf knowledge import C:\local\kev.sqlite C:\local\kev.json
python -m srf knowledge status C:\local\kev.sqlite --max-age-days 7
python -m srf knowledge lookup C:\local\kev.sqlite CVE-2025-54236
```

Import accepts --expected-digest; lookup accepts --digest for historical snapshots. Status reports remaining snapshot slots and caller-chosen freshness policy. At the eight-snapshot limit, retain the closed database as a private archive and explicitly create a new database for a later snapshot. No automatic deletion, migration or rotation; rollback protection is per database, not global across archives. Never open a downloaded database or a network path. Source authentication remains false; no automatic fetching or application applicability. CLI output is public-feed metadata only, not a vulnerability assessment. Codex owns complex algorithms under the updated AGENTS.md; this is routine storage/CLI maintenance.
