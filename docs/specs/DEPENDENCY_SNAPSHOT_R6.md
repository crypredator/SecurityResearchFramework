# R6 - local dependency snapshot comparison

Scope: explicitly supplied pip list --format=json output for the user's own
authorized local software environment. No collection, process execution,
path opening, remote requests, advisory lookup or vulnerability inference.

Input exact bytes, nonempty, <= 256 KiB; strict UTF-8 JSON array, <= 2048
entries. Each entry has exactly name and version strings; duplicate JSON
keys rejected. Names are ASCII distribution names (alphanumerics with
internal dot, hyphen or underscore), 1..128 characters. Normalize name
case and separator runs following PEP 503. Reject duplicate normalized
names, not silently choose an entry. Versions must be ASCII, 1..128
characters without whitespace, valid packaging.version.Version. Preserve
the declared version string; textual differences are not version ordering
or proof of upgrade/downgrade. Invalid input fails with fixed messages,
no raw values or caught parsing exception context in ordinary calls.
Limits apply to input per call, not cumulative memory.

Output immutable local snapshot: sorted tuple of named version entries
plus the R2 receipt of exact original bytes, declared dependency_metadata.
No raw JSON retained. Names, versions, receipt and differences are local
sensitive data; no generic public serialization. Receipt is not
authentication or proof of installation. A declared empty list is valid,
but does not prove a system has no installed software.

Compare two snapshots explicitly supplied by the caller: added and
removed entries, and version-text changes for identical normalized names.
Order-independent comparison, no inference of installation/removal event,
ownership, exploitability, missing dependencies or vulnerabilities.
Same parsed inventory can have different underlying raw bytes and digests.
Use the existing public receipt projection only when independently
approved; it cannot identify a dependency or a snapshot.

Acceptance: synthetic fixtures, exact receipt, order and normalization,
added/removed/changed, equal normalized names, textually distinct
equivalent versions, empty list, strict schema, duplicate keys/names,
invalid UTF8/version/name, bounds, local privacy and no mutation.
No production analysis engine or active verification integration.
