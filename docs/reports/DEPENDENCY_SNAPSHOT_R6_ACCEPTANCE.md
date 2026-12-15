# R6 - dependency snapshot comparison: focused acceptance

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: local comparison of explicitly supplied pip list JSON declarations
for authorized software environments. First semantic input adapter built
on the standalone R2 integrity receipt. No new dependency: packaging is
already declared by the project.

Implemented src/srf/integrations/dependency_snapshot.py and documented
the contract in docs/specs/DEPENDENCY_SNAPSHOT_R6.md. Strict bounded input,
UTF-8 JSON, exact entry schema, unique keys and normalized package names,
valid PEP 440 version text, deterministic ordering, frozen output and
receipt matching the exact original bytes. Preserve declared version text
rather than infer an upgrade or downgrade. Compare parser-produced
snapshots for added/removed entries and changed version declarations.
The comparison expects valid parser-produced snapshots, not arbitrary
manually constructed dataclass instances. No raw JSON retained. Local
names, versions, digests and differences remain sensitive; repr
suppression is not general serialization protection.

Added 47 synthetic cases in tests/test_dependency_snapshot.py covering
schema, normalization, equivalence vs literal version change, ordering,
directional comparison, empty input inventory, invalid UTF-8/JSON, duplicate
keys/names, malformed names/versions, exact byte and count limits,
immutable objects, fixed ordinary error context and R2 public projection.

Observed combined R2-R6 focused regression: 243 passed in 4.63s,
zero failures/skips. New module coverage: 76 statements, 20 branch
outcomes, 100% measured combined coverage, zero misses or partial
branches. Ruff check/format, compileall and pip check PASS.
No full-project regression, independent audit, real inventory import,
GUI/CLI or production analysis integration, CVE lookup, remote target
requests, new dependencies or automatic vulnerability decisions.
No Codex or Desktop Commander. Local Commander used. No commit/push.

This is a local declaration comparison, not authenticated inventory,
proof of installation, exploitability or detection-performance evidence.
R3c remains blocked; full Alpha NO-GO. Next: practical local input
workflow and source consistency review, without further R4/R5 micro-stages.
