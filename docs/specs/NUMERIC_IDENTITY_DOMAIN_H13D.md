# H13d - Explicit accepted numeric identity semantic domain

Date 2026-12-11. H13c V11 target not met; Alpha NO-GO.
ChatGPT-owned validation and adapter work. No Codex.

## Read context contract
Extend existing I01/I02/I03/D01 context documents additively with
resource_numeric_domain: Literal["unspecified","sequence_number"] =
"unspecified". Existing context bytes/digests and omitted field stay
valid; absent/unspecified never authorizes numeric identity comparison.
sequence_number requires exact int resource_id (not bool/string/float).
This is an independently supplied fixture-policy premise, not inferred
from captured field name, value, type, ordinal or source path.
Acceptance binds the exact context bytes, receipt, case, selected
request/response, resource field and typed ID via existing gates.
No new authority, source conversion, normalization, or proof claim.

Guided read mapping: only explicit sequence_number selects that numeric
domain for integer resource operand. Legacy omitted/unspecified integer
maps to old fail-closed quantity; no new applicability. State mappings
unchanged. Native _operands must independently reject an integer
resource comparison without declared sequence_number AND matching
mapping domain, even if caller supplies its own SourceMapping.
Retain existing Source Coverage type, bounds, name/value detectors,
privacy, source replay, scope, exact equality, delegation and policy
gates. Do not edit Source Coverage or native policy predicates.
No broad integer-ID domain or coercion. Negative/oversized/sensitive
numeric values still abstain. No automatic context acceptance.

## Premise comparison and discovery metadata
Include resource_numeric_domain in all four typed premise vectors.
Missing old document field is normalized to unspecified, not inferred
authority. Pure legacy input/report vectors with entire old exact
field set remain valid; new vectors must contain the entire new field
set. Reject mixed vector formats within one report/input (avoid false
equivalence). Domain values restricted; sequence_number requires int
resource_id. Comparisons recognize domain changes without claiming
causation. Existing registry descriptor unchanged: its metadata is not
a hash of implementation. No automatic hypothesis suppression.
Question rule candidates expose bounded root integer locator ordinals
and parse status, without field names/values or inferring identity.
Only after explicit selection expose whether its resource locator is
integer and requires an accepted domain. Parse once per target in
catalog, shared existing total JSON budget; selected locator recheck
uses existing parser. No automatic selection/dispatch or GUI change.

## Tests and evaluation
Independent tests first. Four native rules, explicit accepted vs omitted
domain, unauthorized vs authorized subject/role, wrong context digest,
untrusted direct mappings, invalid domain/type, wrong locator/value,
privacy boundaries, domain premise comparison and historical model
compatibility. Freeze separate V11 extension with explicitly declared
semantics; original V11 and errata unchanged, original score remains
32/36 exact and 9/9 controls. New extension measures only conditional
reasoning with declared semantics, not actual policy truth or FPR.
Preserve existing benchmarks. Full regression, Ruff/Format/Compileall/
Pip Check/Git Diff Check and checkpoint. No commit/push without consent.
