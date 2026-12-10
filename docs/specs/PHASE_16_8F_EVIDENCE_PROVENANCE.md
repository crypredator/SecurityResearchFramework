# PHASE 16.8F - Evidence source provenance resolver

Date: 2026-12-10
Status: bounded offline source provenance resolver implemented and independently accepted.

## Objective and trust boundary

Validate exact Evidence -> SourceRecordOccurrence -> ReceiptOccurrenceLink ->
ArtifactReceipt -> ArtifactBlob membership in a supplied ResearchCase, and verify
the selected receipt's supplied original artifact bytes against the registered
SHA-256 and size. For an explicitly supported raw HAR locator, resolve its
JSON Pointer within the selected occurrence only. Do not equate locator existence
with the truth of an Observation, authorization, a policy assertion, or a Finding.

Current native engines use selectors such as request[0].method+url,
response[1].json.member[n] and context profile names. These are not standard
HAR JSON Pointers. Normalized and redacted evidence records also carry
transformation histories that cannot be replayed generically. This first resolver
must not guess their meaning. It reports source linkage only for those records.
The existing native proof engines remain authoritative and unchanged. A future
adapter must explicitly reproduce supported transformations, bind the scope and
accepted context separately, and verify assertion semantics before invoking
registered rule readiness. Do not wire this resolver to readiness automatically.

The raw bytes are caller-owned, local and supplied explicitly in memory. The
resolver handles one receipt/blob per invocation; for evidence from other receipts
call separately, without treating matching blob hashes as authorization or
independent corroboration. No source download, file access or real capture
transfer. The supplied ResearchCase is a local trust anchor, not a signed log.
The case label digest is not a globally unique case identity. Digests are
linkage identifiers, not guaranteed anonymization.

## Ownership and exact API

Codex implements only src/srf/knowledge/evidence_provenance.py.
Recommended mode: Very High / Extra High. ChatGPT owns contracts, typed models,
tests, code review, adapters, integration, regression, documentation, release.
Do not modify or run tests, modify other files, install dependencies, commit or
push. Read AGENTS.md and the files listed in the assignment.

    def resolve_evidence_provenance(
        case: ResearchCase,
        query: ProvenanceQuery,
        *,
        raw: bytes,
    ) -> ProvenanceReport:
        ...

Use existing src/srf/knowledge/provenance_models.py exactly, including its
resource constants. Import constants directly into the algorithm module (tests
patch them to exercise limits). Use existing core model classes and identity().
No new models, dependencies or changes to the HAR parser.

## Validation and graph algorithm

Exact top-level types: ResearchCase, ProvenanceQuery, bytes, not subclasses.
Validate the query fields and unique, nonempty evidence IDs after unchecked
model_construct/model_copy. Wrong input -> ProvenanceError("invalid_input").
A byte length above MAX_SOURCE_BYTES -> "resource_limit".

Inspect ONLY the case label and relevant collections: blobs, receipts,
occurrences, receipt_occurrence_links, evidence. Other case collections are not
validated or interpreted here; no claim of full case validation. Require exact
tuple containers and exact item classes (ArtifactBlob, ArtifactReceipt,
SourceRecordOccurrence, ReceiptOccurrenceLink, Evidence). Check combined count
before traversal. Validate actual primitive field types, field sets and bounds
before deriving computed IDs, serializing or comparing models. Digest fields
are exact lower-case 64-hex strings, numeric size/position exact nonnegative
int (not bool), text fields exact str and not silently normalized. Enforce
Unicode encodability and existing model constraints. Rebuild each relevant
model from its actual declared fields, reject changed/coerced field values,
unchecked nested objects, missing or unexpected fields. Do not trust
model_construct or model_copy. No full model_dump of ResearchCase.

Create bounded indexes by ID; duplicate identities in any relevant collection
are invalid even if identical. Verify that:
- every receipt and occurrence belongs to the exact supplied case label;
- each receipt/occurrence references an existing blob;
- every link points to existing receipt and occurrence with matching blob;
- every occurrence has at least one receipt link;
- every Evidence points to an existing occurrence.
This is structural membership, not semantic provenance. Broken graph ->
ProvenanceError("invalid_graph"). Missing selected receipt -> "receipt_not_found".
Check selected receipt's blob length and SHA-256 against raw, including when
no requested Evidence exists. Mismatch -> "source_mismatch". Do not rehash
for each Evidence. Empty non-HAR artifact is permitted if length/hash match.

For each requested ID, in sorted order:
1. Missing Evidence -> UNRESOLVED / EVIDENCE_NOT_FOUND; no occurrence or
   descriptor digest.
2. Evidence occurrence not explicitly linked to selected receipt ->
   UNRESOLVED / RECEIPT_NOT_LINKED; no occurrence or descriptor digest. Do not
   borrow links from a different receipt even if the blob is identical.
3. For linked evidence, preserve occurrence_id and compute exactly:
   identity("evidence-provenance-descriptor", evidence.id, occurrence.id,
            evidence.selector, evidence.representation, *evidence.transformations)
4. Unsupported locator_profile -> SOURCE_BOUND_ONLY / UNSUPPORTED_PROFILE.
   The only supported profile is the existing HAR PROFILE constant
   har-1.2-entry-index.v1. Do not import analyzers or native engines.
5. For linked HAR evidence, validate the artifact as described below once
   per invocation (even for derived/unsupported selectors); occurrence position
   must index an object in log.entries. Missing/non-object entry ->
   UNRESOLVED / OCCURRENCE_OUT_OF_RANGE.
6. If representation != raw OR transformations nonempty ->
   SOURCE_BOUND_ONLY / DERIVED_EVIDENCE. Do not replay transformations.
7. For raw HAR evidence, selector starting with / and containing no # is
   eligible for the pointer grammar below. All other selector syntaxes ->
   SOURCE_BOUND_ONLY / UNSUPPORTED_SELECTOR. Do not interpret nested JSON
   embedded in a body string, fragments, JSONPath or native selector DSL.
8. Invalid pointer syntax or wrong occurrence anchor ->
   UNRESOLVED / SELECTOR_INVALID. Missing key/index or traversal through a
   scalar -> UNRESOLVED / SELECTOR_NOT_FOUND.
9. Exact supported pointer resolves -> RAW_LOCATOR_RESOLVED /
   RAW_LOCATOR_RESOLVED. This means existence only, including null, false,
   zero and container values. Never expose the resolved value.

## HAR parsing and pointer semantics

Parse only when at least one requested Evidence links to the selected receipt
and uses the supported HAR profile. Strict UTF-8 with optional BOM (utf-8-sig).
Strict JSON object keys: reject duplicate keys anywhere, invalid syntax, NaN,
Infinity, nonfinite floats and unpaired Unicode surrogates in keys or values.
Root/log must be exact dict, log.version exactly "1.2", log.entries exact list.
Reject malformed container with "source_invalid". Resource exhaustion is
"resource_limit"; recursion overflow due to nesting is a resource limit.
Parse once. Validate depth and total JSON value/container node count in a
bounded traversal; root at depth 0, each child depth+1. Count every JSON
value/container including null; object keys do not add nodes but must be
valid Unicode. Reject oversized entry count. Parsing and traversal may allocate
within bounded input; do not claim constant memory. Do not require complete
HAR import or valid HTTP semantics of every entry.

Use direct RFC 6901 JSON Pointer tokens with strict ~0 / ~1 decoding exactly
once. Reject any other tilde escape. No percent/URI decoding, no leading-zero
or negative array indices, no '-' append token, ASCII decimal only for arrays.
Do not parse a giant integer; compare bounded indices to collection lengths.
Required decoded prefix: log, entries, str(occurrence.position), then request
or response. Prefix occurrence index must be canonical. A request/response
member itself must be a dict to resolve; missing/wrong type gives
SELECTOR_NOT_FOUND. Then descend only through exact dict keys and list indices.
Empty object-key tokens are permitted. Array out-of-range -> SELECTOR_NOT_FOUND.
Literal # syntax is unsupported as stated above. No recursive selector grammar.
All selector data remains local and absent from the returned report.

## Resource limits and errors

Use constants in provenance_models.py:
- MAX_SOURCE_BYTES: 32 MiB (stricter than 64 MiB importer maximum).
- MAX_EVIDENCE_IDS: 256; excess at invalid query boundary -> invalid_input.
- MAX_GRAPH_ITEMS: 200000 total relevant collection entries.
- MAX_GRAPH_TEXT_CHARS: 32 Mi characters total across relevant primitive
  text fields including case label and repeated references/transforms.
- MAX_TEXT_CHARS: 4096 per relevant text field, including case label.
- MAX_SELECTOR_CHARS: 2048, MAX_TRANSFORMATIONS: 16.
- MAX_JSON_DEPTH: 64, MAX_JSON_NODES: 250000, MAX_HAR_ENTRIES: 100000.
- MAX_POINTER_TOKENS: 64 (including prefix).
Oversized graph/text/selector/transform/JSON/entry/token budgets ->
resource_limit. No truncation or partial successful report on a global error.
Check limits before expensive work when feasible. No quadratic per-ID scans
of graph collections; index once. Expected work O(graph size + graph text
+ raw bytes + parsed nodes + requested pointer traversal + output sorting).
No unbounded recursion. Do not log, access files, network, processes,
clock, random sources, environment or invoke native engines.

Global error strings allowed: invalid_input, invalid_graph, receipt_not_found,
source_mismatch, source_invalid, resource_limit. Raise only fixed
ProvenanceError messages without embedded values, __cause__ or __context__
(raise outside exception handlers). Ordinary invalid source/graph/model
errors must not escape as Pydantic/JSON/internal exceptions. Do not claim
defense against arbitrary malicious code executing inside the Python process.

## Output

Return ProvenanceReport with case_digest = identity("scope-case", case.case),
receipt_id = selected receipt.id, blob_id = selected receipt.blob_id,
items sorted lexicographically by evidence_id, one item per requested ID.
For linked items include occurrence_id and descriptor_digest even when
locator unresolved. No raw bytes, selectors, field names, values, URL, source
text, transformations or hashes of extracted values. Pass the explicit required boolean blob_integrity_verified=True only after
exact size/hash match. The output model validates status/diagnostic consistency,
source link presence, sorted unique evidence IDs and exact boolean flag types. All other trust/execution flags must
remain false (assertion_truth_verified, authorization_verified, context_verified,
finding_created, dispatch_enabled). Never create or mutate any case record.

## Acceptance and future integration

ChatGPT-authored tests/test_provenance_models.py and
tests/test_evidence_provenance.py cover strict models, exact receipt membership,
equal bytes under distinct receipts, wrong blob sizes, altered raw bytes,
missing/duplicate/foreign graph members, identity reuse, derived evidence,
ambiguous JSON, pointer escaping/indices/anchor checks, nonfinite values,
Unicode, resource limits, determinism and no I/O. Tests are synthetic only.
Do not modify or run tests. After implementation ChatGPT will independently
run and extend them, review the actual diff, test integration, update docs
and perform complete regression before publishing to main.

This bounded source resolver is not generic verification of all existing
native evidence selectors. Phase 16.8F acceptance must state this limitation.
Subsequent ChatGPT adapters may use existing authoritative native proof code;
unsupported transformations and non-HAR accepted context interpretation remain
separate. No automatic authorization, assertion truth or finding promotion.


## Independent acceptance (2026-12-10)

Codex created only src/srf/knowledge/evidence_provenance.py on baseline
5bebf39a7ad6bbb842abc3f30221563201d2356d. Git verified the single new file;
Codex reported no test or release execution, but its command history was not
independently verified. Original focused suite 81 passed, 239/254 lines
covered (94% rounded). Two Ruff E501 issues and formatting were corrected
by ChatGPT, without changing algorithm semantics. ChatGPT added 25 independent
test cases including malformed field/container types, graph budgets,
strict array indices and pointer escaping, duplicate escaped JSON keys,
unselected invalid Unicode, large integer existence-only handling, exact
JSON node/depth limits, single HAR parse and public API exports.

Final focused suite 106 passed in 1.08 s; algorithm line coverage 245/254
(96% rounded). Full regression 2550 passed, 0 failed, 0 skipped in 28.69 s.
Ruff, scoped format, compileall and pip check passed. The previous transient
Tk skip did not recur. Public API exported from srf.knowledge.

The JSON parser intentionally discards integer values (uses zero as an internal
placeholder) because only node existence is established. This is not a
semantic JSON value resolver or proof of the truth of an extracted value.
Source bytes are checked against the selected local receipt/blob; graph
validation is limited to the five relevant collections. A successful result
does not authenticate the original exporter, policy authority, or a maliciously
rewritten entire case/source anchor. No automatic rule readiness, scope
authorization, context verification, native proof dispatch or GUI/pipeline
enforcement is added. Existing native engines are unchanged. Derived and
unsupported selectors remain source-bound only. No real HAR or target traffic.

Next: PHASE 16.9 passive hypothesis discovery, with a separate explicit
adapter contract for any use of source provenance in semantic evidence gates.
Do not treat this bounded API acceptance as completion of semantic provenance
or automatic scope enforcement. Preserve those integration tasks and limitations
in the roadmap.
