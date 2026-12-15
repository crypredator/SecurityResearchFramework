# V9 executable-model discovery baseline

Date: 2026-12-11. Published base 924aab57a237a583261c999a4a7013497aea40aa.
Local branch phase-16-9c-review-discovery. Alpha gate remains NO-GO.

## Method
New executable in-process Workspace model, independent policy-checking
function and HAR adapter. Faulty/fixed variants execute identical request
sequences for one principal. Oracle checks delivered values, response
status and actual model state (workflow state/revision, billing charges).
The hidden function pair is intentionally policy-dependent with identical
implementation/bytes and different out-of-band policy. Model and oracle
are separate code but authored by ChatGPT, not independently sourced or
externally audited. No real HTTP service, requests, real HAR, or target access.
Source/manifest and 16 HAR hashes frozen before first SRF evaluation.
Manifest SHA256 (exact LF bytes):
ca1398daa8d8504a9239169d8a14725e06192a287fd7c7967bba93ee1e6a7223
No source detector changes, no tuning. Sockets and DNS blocked during
evaluation; oracle, fault switch, model state and labels not sent to SRF.
Same source identity for equal bytes. 16 runs, 15 unique captures, 50
exchange instances (including duplicate hidden pair), 7 positive and 7
negative visible-contrast target instances, 2 hidden-policy target
instances, 34 background instances. Observable variant differences do
not establish policy or mean single-HAR proof is possible.

## Baseline
| Inventory | Positive targets /7 | Negative targets /7 | Background /34 | All marked /50 |
|---|---:|---:|---:|---:|
| Native | 1 | 0 | 0 | 1 |
| H1/H2 questions | 2 | 0 | 2 | 4 |
| Prior + questions | 3 | 1 | 12 | 16 |
| H6 group membership | 5 | 3 | 14 | 22 |

Exact positive question kind 2/7 (object, sensitive). No tenant, function,
property, workflow or billing specific question. Tenant faulty and fixed
both in prior inventory; workflow faulty in H6 only; billing faulty and
fixed in H6 only. H6 includes generic observations and abstentions, not
detection. Fixed object denial in H6 as reference only. Hidden pair
identical output, neither target marked. All 16 imports complete and
analytical reports incomplete, zero findings, source unmodified. Background
rows may contain evidence and are not false positives. Do not equate
2/7 question coverage, 5/7 group coverage, or no findings with actual
vulnerability recall. No real-world generalization.

## Next engineering decision
Keep Alpha blocked; stop adding inventory and benchmark-only stages.
Implement cross-response semantic evidence discovery from typed, bounded
captured content. Prioritize session/resource ownership and tenant
assertion contrasts, followed by function/property capability-policy
relationships and business state/invariant contrasts. Separate candidate
generation from existing proof gates; independently validate assertion
authenticity and relationship before confirmation. Do not infer hidden
policy from endpoint names, user claims or model-specific field names.
Use V9 as seen development baseline with explicit negative workload
accounting; require new diverse fixtures and independently labelled
controlled application captures before claiming effectiveness. No
automatic active probing or credential use. Codex only for genuinely
complex core algorithm, not validation or routine projection.

## Tests
12 new tests passed (1.37s): paired model execution, independently
checked state effects, manifest/capture integrity, immutable freeze,
tamper rejection, deterministic accounting. Initial Ruff import order and
formatting errors resolved before freeze. Full regression recorded below.

Full regression: 3486 passed, 1 skipped, 0 failed (59.18s).
Skip: remote Tk cannot load ttk/treeview.tcl. Ruff full, format check
40 changed/new Python files, compileall, pip check and git diff --check
passed. CRLF warnings only. Exact V1-V9 hashes verified unchanged.
Commander recovered delayed writes; no Codex, dependencies, publication,
manual visual review, external source transfer or audit. Model and oracle
run locally. No changes to production analyzers or proof gates.
