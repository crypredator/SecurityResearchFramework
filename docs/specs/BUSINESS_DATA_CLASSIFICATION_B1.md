# Contextual Data Classification B1 - bounded field-pair baseline

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Status: standalone local API; no default queue or GUI integration.

## Purpose

Characterize observable business field shapes without inferring actual
sensitivity, ownership, authorization, financial effect or vulnerability.
This is a fixed lexical and type-pair baseline, not a general semantic
classifier. The earlier discovery corpora remain frozen.

## Public API and preparation

analyze_business_data(source: ImportResult, *, manifest: ScopeManifest,
acceptance: AcceptedScope) -> BusinessDataReport

prepare_business_data_context exposes a local inventory separately.
The classifier always prepares its own context from the supplied import,
rather than accepting caller-created contexts. Reuse existing bounded
foundation preflight and strict semantic JSON parsing. Maximum 2048
exchanges, 64 MiB input budget, 64 KiB per JSON body, 8 MiB total JSON,
depth 16, 2048 JSON nodes, 128 top-level fields. Only in-scope GET/200
responses without redirect decisions, with a parsed top-level JSON object.
Unsupported method/status, excluded/unknown scope and unassessed rows
have separate counts. No arbitrary nested traversal or cross-exchange join.

Accept exact lowercase ASCII keys [a-z][a-z0-9_]{0,63}. Preserve original
top-level insertion ordinal; ignored keys count and mark incomplete.
Record JSON type and nonempty flag; null and empty containers/strings
are nonempty=false, boolean/number including zero and false are
nonempty=true. No trimming, value validation or value retention in
prepared context. Field key is retained locally, excluded from model
serialization and repr. Source import and transient parser still hold
original data; do not claim anonymization or raw-source isolation.
Retain exact occurrence/request/response IDs with accepted-scope binding.

## Exact compatible pairs

Both fields must exist, be nonempty and have the indicated types.

| Category | Field A / types | Field B / types |
| --- | --- | --- |
| monetary | amount / integer or number | currency / string |
| monetary | total_amount / integer or number | currency / string |
| quantity | quantity / integer or number | unit / string |
| quantity | count / integer | unit / string |
| lifecycle | state / string | revision / integer |
| lifecycle | status / string | version / integer |
| temporal | start_date / string | end_date / string |
| temporal | starts_at / string | ends_at / string |

No eligible pair -> no_match. Multiple compatible pairs of one category
merge unique sorted field ordinals. More than one compatible category
-> ambiguous and no observation. This conservative policy is a design
choice, not a claim that multiple categories are inherently conflicting.
No numeric string coercion, boolean-to-integer coercion, case folding,
currency/date validation or partial-name matching. A pair does not
establish actual monetary value, legal sensitivity or backend effect.

## Output and workload

Canonical occurrence-ID order. Maximum one observation per exchange,
512 retained observations; count all further matches as omitted.
Report accounting: assessed = matched + no_match + ambiguous;
matched = retained + omitted. Unsupported exchanges are outside the
narrow contract, not negative evidence. Incomplete if import incomplete,
excluded/unknown scope, unassessed rows, ignored keys, ambiguity or
omission. Report ID binds source scope, occurrence, message IDs, category
and field ordinals. Basis compatible_named_field_pair_only, REVIEW_ONLY,
fixed open questions data_access_policy, field_semantics,
public_or_private_context. All sensitivity, authorization, provenance,
finding and dispatch flags false. Metadata is not signed attestation.

## Limitations and next work

Simple deterministic pair lookup implemented by ChatGPT without Codex.
No independent accuracy benchmark or detection gain claimed. No change
to existing verification, Review Queue, StructuralReview or GUI. Next
gate is a new frozen synthetic workload with explicit benign controls
and evidence-availability labels, plus overlap/union workload accounting.
Then design more expressive context correlation only with defensible
evidence constraints; complex algorithm work may be delegated to Codex
under separate contract. Do not equate field names with confidentiality.
No live traffic, real HAR, credentials or automatic finding promotion.
