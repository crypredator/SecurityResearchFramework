# G2b - shared application analysis and typed evidence incidence

Date: 2026-12-10
Published base: c448ecc68f274434bbb872f5300d9083cd5c05d7

G2a called two native analysis passes through the G1 and A1 public
builders. G2b extracts private assembly/projection helpers from those
paths while preserving the original public APIs and standalone behavior.
The private _shared_application_analysis._analyze_application accepts
a fresh source, manifest and acceptance, classifies scope, runs
analyze_pipeline exactly once and projects discovery and A1 from the
same result. The native result is not retained in the public report.
No global cache, caller-supplied native results, cross-import reuse,
persistent native context or new dependencies. Other analyzers still
perform their own scoped preparation; this is not a one-pass parser.
A1/native scope filtering remains output-only, not source isolation.
Scope acceptance is not permission to dispatch or proof of policy.

The original reconstruct_application schema and output are unchanged.
The additional build_application_relations API returns
ApplicationRelationReport(application, relations, incomplete).
Its eight predicates fix the source and destination namespaces:

| Predicate | Source | Destination |
|---|---|---|
| occurrence_target | occurrence | exact target group |
| occurrence_operation | occurrence | exact operation group |
| operation_target | operation group | target group |
| native_task_occurrence | native task | occurrence |
| structural_occurrence | A2 observation | occurrence |
| business_data_occurrence | B1 observation | occurrence |
| effect_evaluation_occurrence | C2 evaluation | occurrence |
| reference_occurrence | A1 reference observation | occurrence |

A vertex is identified by its namespace and ID, not digest alone.
A group anchor may share a digest with an occurrence without
identifying the same vertex. Canonical unique predicate/source/target
tuples are an exact projection of retained memberships. Bound is
3*2048 + 32768 + 2000 = 40912 relations; no inferred edges or closure.
The embedded A1 report preserves role/source/trust and native IDs;
G1 preserves evidence incidence, including abstained C2 records.
No graph edge establishes semantic equivalence, policy, authority,
ownership, independent corroboration or vulnerability. The report
validator recomputes exact projection and completeness. It is not
authentication of arbitrary caller-constructed reports. All authority
flags false. No raw target or reference value in output.

Acceptance: compare shared results to independent fresh G1/A1 across
normal, partial, excluded and reference-heavy scenarios; spy on the
native pass, reject old entrypoints and cross-import cache; verify
relation membership, canonical order, namespaces, omission/duplication
and authority rejection. Run full regression. Timing, if measured,
is a local diagnostic, not detection performance or population speed.

Next: retain typed source evidence for candidate subject/resource
relationships with explicit trust, alternatives and unknowns. Do not
treat exact target, reference role or graph connectivity as identity.
No default GUI, queue, proof-gate or active testing changes.
