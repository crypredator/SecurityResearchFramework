# H13c - Conditional reasoning V11 evaluation

Date: 2026-12-11. Diagnostic complete; V11 target NOT MET. Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
Local branch phase-16-9c-review-discovery. GitHub independently confirmed
main equals local HEAD and origin/main. No commit/push.

## Artifacts and freeze
New scripts/conditional_reasoning_v11.json, SHA256
7f132683faeea198a4176f82c8b8b8faf36d931cae681bd564b49557d84810f8
frozen before first run. Separate post-run errata JSON SHA256
501f9efb96df15f89a5fb043915ce7bffa393ed08e62af40368eb5334bab680f.
New benchmark_conditional_reasoning_v11.py and nine independent tests.
See docs/specs/CONDITIONAL_REASONING_V11_H13C.md. Existing V1-V10 and
production source unchanged. No Codex. All fixtures authored locally,
not independent blind holdout. Four main unique HAR captures, 36
conditional cases, 44 scenario evaluations, nine control cases; not
36 independent captures. Reuse existing V10 HAR builder. D01 detector
only resolves the exact authored redacted fixture locator, not oracle.
Policy inputs separate from HTTP bytes; outcomes labelled before run.
Generator for adversarial control shapes resides in benchmark runner.

## Observed results
First run 29/36 correct complete outcomes and 9/9 controls. Four
support-and-missing entries contained reversed context/outcome association;
keep original corpus and raw score. Document correction in separate
hashed errata, no label multiset or expected conclusion changed.
After errata 32/36 exact per-context and conclusion matches; 33/36
conclusion matches. V11 CLI exit 1 verified: target not met.
Observed conclusions: 3 conditional support, 3 conditional refutation,
3 context dependent, 27 unresolved. Expected 4/4/4/24.
44 outcome rows: 9 evidence_satisfied, 6 refuted, 12 context_required,
17 inconclusive. All five wrong-input and four unsupported controls
as expected, no confirmation/persistence/suppression, source mutations
or active traffic. No promotion of any Discovery obligation; all
alternatives unassessed. Four H13b2 profile HAR digests invariant
across policy contexts. Four opposed-context tests checked changed
premise and scenario order invariance even where outcomes abstained.

## Diagnosed limitation (not a privacy defect)
Four remaining mismatches: property-support, property-refute,
property-opposed, property-support-and-missing. All are conservative
UNRESOLVED; native coverage_missing. Independently inspected
_read_configuration in guided_verification.py: integer resource ID
mapped as quantity. source_coverage.py _inspect_operand requires
sequence_number for non-state integer comparison. Direct CoverageContext
diagnostic: resource operand unknown/applicability_unknown; protected
operand allow/checked_for_usage. Post-run string-ID isolation: change
both visible identifier types and explicit context resource_id to
string, leave all other inputs fixed; all four affected cases pass.
These supplemental controls excluded from frozen pre-run metrics.
Do not coerce numeric IDs or falsely assert sequence semantics.
No change to Source Coverage or native gates to force a pass.

## Quality and limits
Nine new regression tests, including exact known deviations (not a
claim that V11 passed), errata integrity, source coverage isolation
and supplemental string controls. 184 focused passed (7.22s).
Full regression 3718 passed, 1 skipped, 0 failed (65.02s).
Skip tests/test_gui.py:38, Tk desktop session unavailable; Tcl init.tcl
could not be read. Manual GUI review and external audit not performed.
Ruff full, two-file format, compileall, pip check, git diff --check
passed; CRLF warnings only. V9 exact 5/7, legitimate 0/7; V10 exact
6/8, legitimate 0/8; V9/V10 freeze checks and V11/errata SHA verified.
V1-V8 separate rehash not performed. Desktop Commander briefly offline;
recovered original completed regression process, no rerun.
No actual real-world FPR/precision/recall improvement measured.
No real HAR, credentials, active testing, new dependency or publication.

## Next
H13d: design explicit accepted numeric identity semantic domain contract,
separate from observed integer type, and expose unsupported native
coverage in question bindings. Preserve strict privacy constraints;
unknown numeric semantics must abstain. Never infer sequence_number
from id/name/value, normalize types, or treat an unproven policy as
true. Write independent tests first. Re-evaluate the original V11
unchanged and distinguish any explicit newly accepted domain fixture
in a separate frozen extension; don't move oracle to hide mismatch.
Routine interface/plumbing ChatGPT-owned; Codex only if genuinely
complex algorithm needed. Independent controlled application evaluation
still blocks Alpha.
