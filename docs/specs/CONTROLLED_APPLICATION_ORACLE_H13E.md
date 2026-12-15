# H13e - Controlled in-memory application oracle V12

Date 2026-12-11. Alpha NO-GO. ChatGPT-owned fixture and evaluation work.
No production detector, native engine, policy gate or GUI changes.

## Contract
Frozen scenario matrix scripts/controlled_application_v12.json SHA256
51bf38a2e5b71afa9636b4140370977c8312d52e1db534b7827bd015b35fd3a1.
Seven families: root owner, nested owner, tenant, operation metadata,
property, workflow and repeated ledger effect. Six cases per family.
Separate reference policy and in-memory operation implementation.
Fixed synthetic actor. No real credentials, targets, HTTP server or sockets.
Execution accepts only family/access/implementation/projection; no case
ID, stratum or expected truth. Oracle compares actual delivered field
or state mutation against reference policy. Frozen expected violation
is a cross-check, not an engine input. Advisory UI metadata is not
authority. Public/delegated/shared grants and legitimate repeat/transition
may have identical visible bytes to prohibited delivery/effect.
Omitted anchor/final read is a limited observation, not importer failure.
Ack-only operation may respond ok without mutation.
Model and reference oracle self-authored; shared policy evaluator, not
independent implementation or external controlled app.

HAR projection only contains request/response exchanges from execution,
never private policy/effect ledger, truth, case labels or strata.
Use stable visible SHA as case key. No SRF imports in application model.
Seven paired visible controls, seven byte-identical hidden pairs,
seven limited positives, seven additional legitimate controls.
The discovery stage receives only raw HAR; fresh replay + scope and
question binding. Exact target position/kind is the declared scoring
unit (deduplicated); all other questions count as unlabelled workload,
not false positives. Metrics stratified by visible/hidden/limited;
candidate recall TP/(TP+FN), candidate precision TP/(TP+FP), legitimate
target marking rate FP/(FP+TN). Zero denominators null. These metrics
describe review candidates, not vulnerability-confirmation accuracy.
Do not score all unmarked targets as confirmed safe.
Assert equal discovery projections by position/kind/family for
byte-identical hidden pairs before providing independent contexts.

## Conditional evaluation
For exact related binding use an explicit fixed family rule/locator plan.
First evaluate without independent context (must UNRESOLVED).
For root owner, operation metadata and root property, fixture reference
policy can be represented by native owner/role read document only if
owner-only/role-only and no public/delegated exception. Numeric property
ID has declared sequence semantics. Bind exact target IDs, context digest
and receipt. Do not invent context for unsupported semantics or pretend
public/delegated policies equivalent. Native related rule is not whole
question proof. Record no candidate, unsupported binding, unrepresentable
context and native unresolved separately; support/refutation conditional
on accepted fixture context. Compare resolved outcomes to oracle; count
unsafe mismatches; no automatic confirmation or suppression.
No contexts derived from oracle truth; independent fixture policy values
are supplied after discovery. Compare original case before/after.
Report paired outcomes, all counts/denominators and abstention. No
minimum recall threshold for authored diagnostic; require oracle truth
agreement, pair integrity, zero unsafe resolved outcomes and source
mutation/authority escalation. Zero resolved outputs not evidence of
accuracy; report coverage. No fitting detectors to V12. Retain V9-V11.
Independent tests first, full regression and static checks. No Codex.
