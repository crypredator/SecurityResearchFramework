# H1 — Automatic review-hypothesis discovery design

Status: architecture proposal after V6 baseline; no algorithm implemented.
Published base: 57358d5909d066672601b3fa90ffe0d8c19294d9.

## Objective
Convert scoped observations into bounded, review-only questions for an
analyst rather than requiring manual inspection of every reference.
Do not duplicate the existing HypothesisSeed, ReviewLead, ReviewQueue,
compiled rule repository, or PHASE 16.10C verification path.
No new vulnerability proof gate or active testing.

## Plan and boundaries
H1a: source-bound feature projection. Use one fresh G3b shared pipeline;
retain G1 direct incidence and A1/G3b exact relevant-role membership.
Add only bounded request/response transport facts from the same
occurrence and accepted scope: request method, response status class,
availability of eligible parsed response representation. No raw target,
credential, subject, tenant, protected value or selector in output.
Keep unknown separate from false and missing; no scope filtering by
substring, no cross-import cache. No transitive co-membership as proof.
Preserve incomplete/import/scope/omission accounting.

H1b: candidate applicability and deduplication (complex reasoning task).
Design exact rule/condition tables and independent tests before algorithm.
Initial categories should be review questions about observed resource
references, tenant boundaries, sensitive delivery, and function/property
policy applicability. Each candidate must identify an exact occurrence,
typed directly bound observations, required independent policy premises,
unassessed alternatives and a concrete evidence gap. Existing native
leads remain available; overlap is tracked, never counted twice as
independent support. Do not attach an exact compiled rule identity unless
its descriptor and required shape are resolved through the existing
registry. Review eligibility does not mean rule applicability is proven.
An observed 403/404 is not a successful protected delivery; response
status 200 alone does not establish a backend effect or authorization.
Do not promote a reference without an equality relation to a mismatch.
Unverified client role claims and names like admin/internal do not prove
a privilege boundary. No guessing paths, secret use or active requests.
No auto-generated external policy claims or synthetic authorization.

H1c: integrate bounded output into the existing review workflow after
independent tests. Preserve exact IDs and source binding, route selected
review items into the existing analyst-controlled conditional reasoning
API only when prerequisites and explicit contexts are supplied. No
automatic dispatch, credential use, finding promotion, severity or
confidence scoring. No new proof engine.

## Evaluation
V6 is a seen development baseline, not a held-out test of H1.
It shows the coverage/workload trade-off of inventory union.
Freeze a new test corpus and exact oracle before evaluating H1.
Include benign and modeled violation pairs on identical visible traffic,
unknown policy, denied controls, incomplete capture, stale/unbound
premises, repeated observations and misleading role/path claims.
Measure unique occurrence coverage, labelled yield, benign review rate,
unresolved inventory, review effort and evidence binding separately.
Do not optimize a candidate heuristic on V6 and then present V6 as
independent validation. Do not compare passive and active scanners as
if they had the same evidence access. Independent backend labels and
authorized pilot are later requirements.

## Next implementation decision
H1a is routine metadata projection and integration, owned by ChatGPT.
Before H1b, finalize the bounded typed context, output model, precise
applicability/abstention semantics and independent adversarial oracle.
Use Codex only if genuinely complex correlation/reasoning is required
under AGENTS.md; choose effort after contract review. This proposal is
not the final Codex assignment. No production analyzer changes in V6.
