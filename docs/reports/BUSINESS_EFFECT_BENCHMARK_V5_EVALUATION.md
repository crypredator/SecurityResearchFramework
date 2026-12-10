# Business Effect Benchmark V5 evaluation

Date: 2026-12-10
Published baseline: c448ecc68f274434bbb872f5300d9083cd5c05d7
Frozen corpus SHA-256:
5cea857a255ce13fd2191f71c4e7f6eef1fea73390002de928770931bb707f2d

20 synthetic HARs, 67 physical exchanges, 20 predeclared evaluations.
All 20 traces matched the observation oracle exactly (operation,
neighbors, outcome and abstention reason). 6 different, 3 equal,
11 abstained. Resolution 9/20 (45%), abstention 11/20 (55%).
11 traces incomplete. Two traces have no eligible operation
(202 asynchronous response and HEAD); no evaluation expected.
Abstentions: barrier_neighbor 3, capture_scope_gap 2,
missing_neighbor 2, unavailable_snapshot 2, overlapping_intervals 1,
unknown_order 1. No authority promotion or case mutation.
CLI exit 0. No production analyzer changes.

Policy trace labels: 3 modeled violation, 3 benign, 14 unknown.
Different-snapshot outcome occurs in 1/3 violation, 2/3 benign and
3/14 unknown traces. This is not vulnerability recall or precision.
One modeled violation has equal captured values, one has a separate
action URL and abstention. Benign/violation matched pairs have identical
captured content and structure apart from synthetic host labels.
Thus literal state differences do not establish authorization or
backend effects, and equality does not establish safety.

Conservative global scope-gap and whole-cohort overlap gates are
intentional contract choices. Separate action endpoints are a
coverage limitation. Asynchronous operations are outside the eligible
transport contract. The 45% resolution rate reflects this designed
workload, not population performance. V5 was authored with knowledge
of C2, frozen before execution, and is now seen. Not a blind, external,
representative or actual backend benchmark. No tuning to V5.
See docs/specs/BUSINESS_EFFECT_BENCHMARK_V5_PROTOCOL.md.

Five new tests cover oracle isolation, matched policy control
equivalence after host normalization, hash rejection, LF/CRLF,
empty metrics, deterministic exact accounting. Combined benchmark
suite: 28 passed in 10.29 s.

Next: G2 typed application reconstruction, reusing G1 incidence
rather than inventing semantic relationships from co-membership.
Separate observed endpoint/target, candidate resource and subject
relationships, explicit policy premises and unsupported hypotheses.
Retain exact evidence membership, alternatives and unknowns. Do not
infer a resource or subject identity from URL equality alone.
Prioritize an end-to-end single-HAR workflow and independent
benchmark, then expand financial/invariant analysis as justified.

Commander used for local benchmark and tests. GitHub plugin
independently confirmed main SHA matches local HEAD. V1-V5 hashes
verified. No Codex, external scan, private data transfer,
real HAR, active traffic, dependencies or commit/push.

Full regression: 3246 passed, 1 skipped, 0 failed in 50.50 s.
GUI skip: Tk desktop session unavailable, tk.tcl could not read
Python312/tcl/tk8.6/ttk/defaults.tcl. Ruff, scoped format (two
Python files), compileall, pip check and git diff --check passed.
No manual visual GUI review. V5 accepted locally, no release claim.
