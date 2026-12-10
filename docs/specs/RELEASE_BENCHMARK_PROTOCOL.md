# Release benchmark protocol - development baseline and independent holdout

Date: 2026-12-10
Baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7 (published main)
Status: development baseline only; representative evaluation pending.

## Development control workload

Run with the SRF development venv from the repository root:

```powershell
& 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe' scripts/benchmark_conditional_review.py
```

All inputs are existing synthetic test fixtures. The seven compiled native
rules are selected explicitly with the corresponding exact request
positions and an explicitly accepted synthetic policy context. For each
rule measure eight fixed cases: positive, benign shape-matching control,
positive with missing context, benign with missing context, stale context
bytes, misbound context, excluded scope and altered raw bytes. These are
56 scenario executions, not 56 independent vulnerability samples. The
first four variants have a known conditional positive/negative label.
The last four are safety controls, excluded from accuracy denominators.
No live target, external upload, secret or real capture is required.
Network socket creation and address resolution are forbidden in the run.

Positive means conditional support under the supplied synthetic context,
not a verified or confirmed vulnerability. Negative means conditional
refutation under that context, not proof of global safety. Shape-only
comparison treats matching shape as a positive guess; every complete
labelled fixture in this workload has matching shape. It is an internal
baseline, not a Burp Suite or ZAP comparison.

TP/FP count positive outputs by label. TN/FN count explicit refutations
by label. Abstentions are separate: they are never true negatives.
Precision = TP/(TP+FP). Effective recall = TP/(TP+FN+abstained positives).
Effective specificity = TN/(TN+FP+abstained negatives). Decision coverage
= (TP+FP+TN+FN)/all labelled cases. Abstention rate is its complement.
Undefined denominators serialize as null. Report both the complete-policy
subset and the combined complete/missing-policy subset. Missing-policy
variants intentionally reuse captures and are not independent samples.
Safety control mismatch or unexpected authority is a benchmark failure.
Report rows retain rule, variant, label, expected/actual disposition,
shape flag and elapsed evaluation seconds only.

## Independent holdout and release gates (proposed, not completed)

1. Freeze a corpus and label manifest before evaluating it; record
   source hashes, ground-truth rationale, supported rule, evidence
   completeness and policy source. Prefer separately authored synthetic
   application traces with controlled policy and state. No private HAR
   in Git and no active external requests without separate authorization.
2. Keep families and capture variants grouped; do not randomly split
   near-duplicates across development and holdout sets. Include positive,
   benign lookalikes, unknown context, contradictory evidence, unsupported
   cases and realistic unrelated traffic. Label conditional support
   separately from ground-truth vulnerability and record what the
   passive single-HAR input can actually establish.
3. Evaluate discovery separately from analyst-selected rule verification.
   Report review lead recall, review burden, candidate precision,
   conditional verification metrics, abstentions, safety failures, and
   per-rule/sample counts. Do not count manual selection or policy labels
   supplied to a verifier as autonomous discovery.
4. Record limitations of each data source and the actual evaluation
   coverage. A comparative scanner benchmark requires matched scope,
   equal evidence and declared active/passive settings; no comparative
   claim before actual execution and results.
5. Freeze release baseline, rerun regression, inspect GUI behavior,
   verify packaging/installation and known limitations. No commercial
   accuracy claim, production readiness or release promotion until the
   separate holdout and release gates are evaluated and reviewed.

This protocol is a proposed next evaluation design, not an accepted
representative corpus or release authorization. No production detectors
or authority boundaries are changed by the development benchmark.
