# V9 executable-model discovery benchmark protocol

2026-12-11. Product release gate remains NO-GO (V8).
Author: ChatGPT. Local synthetic model, not an external app or independent
third-party ground truth. No target traffic, no service listening, no exploit
automation. Each interaction is an in-process application method call with
synthetic fixed data. The separate oracle checks actual responses/state,
not the fault toggle, except the deliberately unidentifiable hidden policy
pair where the restriction itself is out-of-band.

Eight paired families: object, tenant, function, property, sensitive,
workflow, billing, hidden function. Fixed and faulty worlds execute the
same requests. One principal per capture. The application returns data and
changes internal state; the oracle checks the declared local policy. Seven
families have observable differences between fixed/faulty captures.
This does not mean the violated policy is inferable from a single HAR.
Hidden function pair has identical HAR bytes and different policy.
Only request/response data enters HAR; labels, model state and variant
remain outside the SRF input. Use same case ID for identical HAR bytes.

Freeze LF-normalized source hashes (application, oracle, harness, reused
HAR generator), oracle metadata and exact generated HAR hashes before the
first SRF analysis. Never overwrite the frozen manifest. No tuning during
baseline measurement. All sockets/DNS blocked during evaluation.
Report target-specific native/automatic-question/prior+question/group
coverage separately, exact automatic question class on positive target,
negative target review workload, background exchange workload, unique
captures, incomplete status and findings. Background exchanges can be
valid evidence for a violation; do not label them false positives.
No policy labels in analyzer, no claim of actual detection precision,
independently verified findings, or representative real-world recall.
Hidden pair must have identical passive output.

Future improvement gate against this frozen baseline: increase exact
question coverage for visible-contrast targets, preserve prior positive
coverage and exact source membership, avoid increased negative target
workload unless a measured useful coverage/workload trade-off is stated.
No new independent corroboration or authority inferred from model data.
A subsequent fresh externally labelled/independently reviewed dataset
is still required before an effectiveness claim. V9 is a development
baseline, not a release qualification; author knows current SRF.
