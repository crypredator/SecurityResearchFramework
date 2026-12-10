# Resource Discovery A2 - bounded structural matching

Date: 2026-12-10
Status: models and context adapter prepared; main algorithm pending Codex.
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7.
Current checkout: phase-16-9c-review-discovery with existing local benchmark,
A1 and A2 preparation changes. Preserve all of them. Do not reset or stage.

## Ownership and boundary

ChatGPT owns resource_shape_models.py, resource_shape_context.py, context
and acceptance tests, integration, review and publication. Codex may create
only src/srf/analyzers/resource_shape_detection.py. No tests, documentation,
dependency changes, __init__ exports, commit/push or active requests.
No real HAR or private data. No edits to existing algorithms or benchmarks.

Public algorithm within its module:
    discover_resource_shapes(context: ResourceShapeContext) -> ResourceShapeReport

Import models/constants/resource_shape_id from resource_shape_models.
The existing prepare_resource_shape_context supplies local GET/HTTP 200
exchanges in explicitly accepted scope, unencoded ASCII path and strictly
parsed top-level JSON object fields. It uses existing bounded preflight and
semantic JSON parser (64 KiB per JSON body, 8 MiB total, depth 16, 2048 nodes,
128 top-level fields, path max 2048). Keys limited to exact lowercase ASCII
[a-z][a-z0-9_]{0,63}. Value is str <=64 chars, int within +/-MAX_INTEGER,
or None for a present unsupported value. Do not parse raw HAR or inspect
other source data. Paths/keys/values are private in serialization. Prepared
context is local metadata, not authenticated evidence. Counts for excluded,
unknown, non-read and unassessed exchanges remain separate.

## Defensive validation

Reject invalid input with ResourceShapeError("invalid_shape_context") and
no exception context (raise after except); do not echo user input. Exact
ResourceShapeContext, AcceptedScope, ResourceShapeRow and ResourceShapeField
types; exact field sets, no extras. Do not trust model_copy/model_construct.
Check bounded tuple collections before traversal, maximum MAX_ROWS and
MAX_FIELDS per row. Check exact scalar types before constructing models:
IDs must be str of length 64 and validated by Digest, paths str <=MAX_PATH,
keys str <=64, values exact str/int/None with model bounds. Count fields
exact int (not bool), import_complete exact bool. Acceptance flags exactly
True/False as declared, five digest fields exact str length 64. No unbounded
serialization or comparison of arbitrary objects. Reconstruct the models
from actual fields with validated nested replacements (not model_dump(),
which deliberately omits private fields). Existing validators enforce
canonical unique sorted rows/keys, disjoint message IDs, bounded totals,
path grammar and no dot/double-slash ambiguity. Catch malformed model
attributes/types/validation errors with fixed diagnostic. Never claim
cryptographic verification of caller-provided context.

## Matching truth table

One input row at a time; no arbitrary cross-exchange joins. Raw path
must have a terminal token preceded immediately by a collection-shaped
segment matching ASCII [a-z][a-z0-9_]{1,47}. No trailing slash.
Reject collection "api", "version", "versions", "id", "ids", or full
match v[0-9]+. This is purely a lexical filter, not an API semantics map.
No guessing unknown slugs, arbitrary numbers elsewhere in path, query
parameters, nested JSON, arrays, headers, credentials, or request body.

Token types:
- decimal: full match 0 or [1-9][0-9]{0,17}; no leading zeros, no sign.
- uuid_like: full match [0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-
  [0-9a-fA-F]{4}-[0-9a-fA-F]{12}; no version/variant claim.
Otherwise NO_MATCH.

Stem is the collection string with a single trailing "s" removed only
if length >=3 and it does not end in "ss". No dictionary, locale,
case folding or general language inflection. Eligible top-level keys:
"id" -> generic_id; stem -> collection_name; stem + "_id" ->
collection_id. All case sensitive. Other keys ignored. Compare:
- decimal matches exact string token or exact int equal to int(token).
  This is explicit lexical correspondence, not general numeric coercion.
- uuid_like matches only exact string token, case sensitive.
- None and other mismatching values never match.
No normalization, trimming, floating point, bool coercion, substring,
fuzzy match, nested scanning or transitive identity.

For a valid shape and eligible fields:
| At least one exact match | Another present eligible field mismatches | Result |
| --- | --- | --- |
| no | either | NO_MATCH |
| yes | yes | AMBIGUOUS (abstain, no observation) |
| yes | no | OBSERVATION |

Absent keys are not mismatches. Noneligible fields do not affect the
result. A present unsupported value is a mismatch. Invalid path/token
shape -> NO_MATCH. Each observation contains exact occurrence/request/
response IDs, token_shape, sorted unique field_kinds, fixed basis/state,
and ID from resource_shape_id. Never output field names, values, URL,
selector, credentials or inferred identity.

## Bounds and output

Process canonical input rows in occurrence ID order. Emit at most
MAX_SHAPES (512) matching observations; count all later matches in
omitted_observations. Continue scoring every row within MAX_ROWS.
Count no_match_rows and ambiguous_rows exactly. assessed_rows=len(rows).
Copy import/scope/non-read/unassessed counters and acceptance exactly
from validated input. incomplete = context.incomplete OR ambiguous_rows
OR omitted_observations (boolean). Report must satisfy all model count
and ID invariants. Non-read alone is not incompleteness or negative
evidence: it is outside this narrow matcher. All authority flags false.
No observation is a finding, ownership, tenant isolation or actual
authorization decision, even if a public endpoint echoes an ID.
Time/memory bounded by rows*fields and small fixed regexes. No filesystem,
network, process, clock, random, external inputs, mutations, arbitrary
cross-products or new dependencies.

## Acceptance and pending state

ChatGPT prepared tests/acceptance_resource_shape_detection.py as an
explicit pending acceptance module, not auto-collected before the
algorithm exists. Codex may read it and tests/test_resource_shape_context.py
but must not write or run any tests. After delivery ChatGPT will run it,
independently review implementation, rename it to a standard collected
test module, integrate only if accepted and run full regression.
A2 preparation does not establish improved discovery recall. Do not
change or score the already-seen holdout as if it were independent.
Matcher output remains standalone review observations. Subsequent
integration, matched benign workload controls, alternative explanations,
new frozen holdout and independent representative benchmark remain open.
