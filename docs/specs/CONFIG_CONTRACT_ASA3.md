# ASA-3 - explicit local TOML configuration contracts

Compare caller-supplied own-project UTF-8 TOML bytes (1..256 KiB)
against an explicit UTF-8 JSON contract (1..64 KiB). No filesystem
discovery, environment lookup, network, execution or application
configuration loading. This is a declared-value comparison only.

Contract: array of at most 256 records, each with exactly path and equals.
Path is a list of 1..8 nonempty printable ASCII strings, each at most
128 characters. Path components are literal dictionary keys: a dotted
key is not split; array indexes are not traversed. Duplicate paths and
duplicate JSON keys rejected. Equals supports exact bool, signed 64-bit
int or str up to 1024 characters without surrogate code points. Floats,
null, arrays and objects are unsupported. No coercion.

Each requirement has an ordered zero-based index and one status:
MATCH (same scalar type and value), VALUE_MISMATCH (same type, different
value), TYPE_MISMATCH (different type), NOT_DECLARED (missing key in a
table), PATH_BLOCKED (intermediate value is not a table).
Empty contract is valid and does not imply configuration compliance.
Unknown keys are not assessed. TOML parsing uses Python 3.12 tomllib;
input caps do not guarantee hard parser memory/time limits.

Immutable local review retains R2 exact-byte receipts of both inputs
and index/status pairs only, not keys or literals. Aggregate projection
omits identifiers, raw values and digests. Counts and receipts may still
be sensitive; not an approved public export. Caller establishes authority
and correspondence to the intended project. Defaults, overlays, runtime
configuration, environment substitutions and security posture are not
inferred. No new dependencies. Fixed ordinary parse/validation errors.
