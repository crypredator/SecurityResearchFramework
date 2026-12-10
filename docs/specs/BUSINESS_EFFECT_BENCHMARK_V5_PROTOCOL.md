# Business Effect Benchmark V5 protocol

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Evaluated local implementation: accepted C1/C2.
Frozen corpus: scripts/business_effect_holdout_v5.json
SHA-256 before evaluation:
5cea857a255ce13fd2191f71c4e7f6eef1fea73390002de928770931bb707f2d

Twenty synthetic HARs with 67 physical exchanges. Prewritten expected
operation IDs, before/after IDs, outcomes and abstention reasons.
Include ordered, equal/different, reversed array order, separate query
and action targets, absent state/body, concurrent and unknown times,
barriers, repeated mutations, 202, missing response, out-of-scope
traffic, shared snapshots and nonmutation controls. Policy labels
are separate trace-level synthetic stipulations, not backend truth.
Matched benign and violation examples have identical HAR structure
and values except distinct synthetic host labels. The author knows
C1/C2 design; not blind, external or representative.

Execute from repository root with project venv:
    python -m scripts.benchmark_business_effect_v5

Verify frozen hash, allowing LF/CRLF checkout equivalence. Build HAR
without oracle labels, use actual import and accepted scope, forbid
socket creation and DNS resolution during analysis. Validate physical
position, URL, method and response membership, exact acceptance and
no case mutation or authority promotion. Compare all evaluations
to predeclared expected operation, neighbor IDs, outcome and reason;
noneligible operations are not expected evaluations. Missing response
is imported rather than simulated by modifying a validated model.
Return nonzero exit if any trace differs.

Measure exact trace agreement, counts of all three outcomes,
reason-specific abstentions, resolved/evaluated fraction, incomplete
traces, and trace-level different-snapshot observations by policy
label. The last metric is diagnostic only: a trace can include
multiple operations and policy is not proven. Do not equate different
snapshots with vulnerabilities or equal snapshots with safety. Report
noneligible operations separately in interpretation. No claim of
backend-effect accuracy, representative recall, vulnerability
precision or external superiority. V5 becomes seen once evaluated;
do not tune against it and call it independent.
