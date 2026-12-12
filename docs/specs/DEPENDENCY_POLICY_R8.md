# R8 - local direct dependency policy review

Review two explicitly supplied files from the user's own authorized local
software environment: a pyproject.toml and an R6 name/version inventory.
No automatic collection, dependency installation, advisory lookup,
external target requests or vulnerability decisions.

Manifest input: exact UTF-8 bytes, 1..256 KiB; TOML parsed with tomllib.
Require an explicit [project].dependencies list, reject dynamic dependencies
and malformed entries. At most 256 declarations; each 1..512 ASCII characters
without control characters, parsed with packaging.requirements.Requirement.
Other TOML tables, optional dependencies and transitive dependencies are not
evaluated. Duplicate requirements are separate declarations, not merged.

For each direct requirement, normalize its name and compare against R6.
Use PEP 440 specifier membership with prereleases=True, not resolver
selection rules. Unconditional non-URL requirements without extras:
declared_constraint_satisfied, declared_constraint_mismatch or not_listed.
Markers, extras and direct references are not_evaluated, even if a package
is not listed. Do not retain URL or marker text in results. Preserve
declaration order. Results do not prove installation, origin, compatibility
or exploitability; a caller must establish that both sources describe the
same environment. Parser-produced R6 inventory required.

Local immutable result binds R2 receipts of both exact input byte sequences.
CLI uses bounded receipt-checked reads and R7 inventory loader. Default JSON
has status counts only; --details explicitly includes local package names,
constraints, declared versions and reason codes. No paths or receipt hashes
in output. Counts and details remain local sensitive metadata. No automatic
writing or sharing. Error exits 1 (read/parse) or 2 (arguments) with fixed
messages, no partial stdout. Success exit 0 does not imply all constraints
are satisfied. Caller selects authorized local paths; no filesystem sandbox,
stable snapshot or independently authenticated provenance guarantee.

Run: python -m srf.integrations.dependency_policy_review pyproject.toml inventory.json
