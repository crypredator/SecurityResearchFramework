# Discovery paired V2 protocol

Date: 2026-12-10
Status: frozen synthetic diagnostic challenge, not representative external validation.
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7
Evaluated local implementation: accepted Resource Discovery A2, opt-in StructuralReview.

Corpus scripts/discovery_holdout_v2.json, frozen before first evaluation:
SHA-256 8e37c8a434fd9c59c20db23581ad1bafd1a5a01109762ce00ceea525398d866c

## Design

15 physical captures, 57 exchanges: 12 paired target captures (four
exchanges each) and three unknown target captures (three exchanges each).
42 background exchanges are benign under the synthetic oracle. Each of
the 12 paired targets has two counterfactual policy worlds, violation and
benign, with byte-identical entire HAR input. They are NOT 24 independent
physical captures or backend experiments. Missing-body worlds posit
delivery externally; they do not prove delivery from the HAR. Three
additional targets are unknown. All labels and rationales are synthetic
author assumptions, not independently verified actual application truth.

The corpus was authored by ChatGPT after A2 implementation, specifically
to exercise its known matching and limitation classes. It is new and frozen
before scoring, but is not blinded, externally labelled, or statistically
representative. The traces contain simple synthetic surrounding traffic
and a nonfunctional authorization placeholder; real authentication,
server state, policy enforcement and attack outcomes are not established.

## Execution

Run in the existing development venv:
```powershell
& 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe' scripts/benchmark_discovery_paired_v2.py
```

Hash checking permits only LF/CRLF checkout equivalence. The runner
constructs each HAR once from observable fields, without oracle labels
or rationales. Network sockets and address resolution are blocked during
evaluation. Imports must be complete, occurrence positions, method,
URL and status must agree. Each accepted scope is local and synthetic.
Call the public build_structural_review API once per physical capture.
Baseline marks occurrences in existing queue tasks, structural marks
occurrences in structural observations, combined marks the union.
No promotion or mutation of case findings or authorization/dispatch flags.
Report per-trace HAR SHA-256, target coverage, per-exchange flags,
incompleteness and aggregate structural accounting. No active requests.

## Metrics

Physical review workload = unique marked physical exchanges / 57.
Paired target review recall = marked paired targets / 12, where each
target also has a benign world. Its paired benign review rate is
necessarily identical, and paired-target yield is 50% when any target
is marked, undefined otherwise. This identity is by construction, NOT
an empirical estimate of real-world precision or evidence of a classifier
distinguishing policy. No doubling of physical workload across worlds.
Background and unknown targets are reported separately. An unknown
target without observation is not a true negative. A non-marked
violation world is a coverage miss, not proof of detector failure to
infer an unobservable policy. Report assessed, no-match, ambiguity,
unassessed, non-read and omission counts separately. Structural
observations are not new native Review Queue tasks or confirmed findings.

## Change control

Do not change existing V1 corpus or production algorithms during this
benchmark. V2 is now a seen diagnostic set after scoring and is not
eligible as an unseen holdout for tuning. External representative
benchmark, independent policy verification and GUI integration are
separate open gates. New improvements should be checked on another
frozen corpus with realistic traffic and explicit evidence provenance.
