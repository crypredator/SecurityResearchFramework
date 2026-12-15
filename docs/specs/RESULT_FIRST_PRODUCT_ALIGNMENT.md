# SRF result-first product alignment

Date: 2026-12-11. Architecture priority decision, not technical
release acceptance. Alpha remains NO-GO. Existing implementation
and proof boundaries retained.

## Product goal
User clarification: reduce manual bug-bounty research work and
deliver reproducible, evidence-backed vulnerability reports rather
than another HTTP inventory, signature scanner or list of suspicious
parameters. Do not equate autonomous vulnerability discovery with
unrestricted exploitation, obtaining privileged accounts, secrets
or access to third-party systems. Development and validation use
synthetic or explicitly authorized isolated environments; no live
target requests in this review. Any external active testing is
separately scoped and authorized, and must remain controlled.
One-account/one-HAR is the preferred input, not a guarantee of
sufficient evidence or policy knowledge.

## Architecture review
Inspected AGENTS, current checkpoint, release benchmark protocol,
Alpha V8 gate, research_review.py, hypothesis_review_order.py,
question_rule_binding.py, false_positive_review.py,
guided_verification.py, business_invariant_review.py and the GUI
verification controller, existing V12 report and release history.
Retain existing Core, import, normalization, application/resource
reconstruction, identity/authorization, business state/effect
analysis, scope/source replay, evidence and independent context
contracts. Inventory is supporting infrastructure, not a product
success metric. Do not delete functioning modules or tests merely
because another product has overlapping functions.

Burp Scanner already has passive and active audit checks and
JavaScript analysis (PortSwigger documentation reviewed 2026-12-11:
https://portswigger.net/burp/documentation/scanner/auditing and
https://portswigger.net/burp/documentation/scanner). Do not prioritize
duplicating generic crawler, payload checks or signature inventory.
Consider bounded offline import of already-collected scanner
evidence where useful; treat externally reported issues as claims,
not independently verified findings. No external connector or
active execution implemented or authorized here.

## Verified baseline and gap
Local HEAD/origin/main and independently queried GitHub main:
924aab57a237a583261c999a4a7013497aea40aa.
Current branch phase-16-9c-review-discovery with existing local
uncommitted work; preserve all of it. V12 rerun: 42 worlds,
TP12 FP6 TN15 FN9 candidates, recall 57.14%, precision 66.67%;
6/42 native conditional resolutions, 36 unresolved/no candidate,
7 byte-identical hidden pairs, 0 unsafe resolved. Native resolution
is not a confirmed finding. Original conditional controls rerun:
56/56 expected; 7 TP / 7 TN / 0 FP / 0 FN with complete fixture
contexts, 7 positive and 7 negative abstentions when context is
missing, combined decision coverage 50%. Neither corpus is an
independent representative evaluation. No real-world accuracy or
superiority over Burp has been established.
H13g1/g2 policy comparisons remain opt-in, do not create native
proofs and do not close the end-to-end gap. GUI worker currently
calls explicit guided plan/evaluation with accepted context,
and analyst notes on conditional support do not promote findings.
More separately tested policy adapters alone do not demonstrate
less analyst work.

## Priority change
Defer optional expansion of H13 policy families (including planned
H13g3) until a concrete end-to-end blocker justifies the work.
Do not cancel existing accepted phases or weaken evidence gates.
Next: result-first offline end-to-end integration assessment.
Use a bounded existing synthetic capture and independently
specified context, fresh replay/accepted scope, existing discovery,
evidence and verification interfaces. Measure which steps require
manual input, whether exact source-linked evidence reaches the
report, what is unresolved, and whether a legitimate lookalike
or missing-context case leaks into the confirmed output.
Do not create a new detector, autonomous exploitation planner,
generic request mutation engine or target execution capability
for this assessment. Use existing native proof and explicit
assessment boundaries. No new production authorization semantics.
If no supported proof is available, retain unresolved internally;
do not mark it safe and do not label it a confirmed finding.
Default report view should distinguish confirmed evidence from
unverified leads; unknowns remain available for review and coverage
accounting without flooding the primary findings list.
Subsequent implementation is driven by demonstrated missing
integration or evidence requirements. Independent holdout,
representative evaluation, user-effort measurement, GUI checks,
privacy/release integrity and installation remain required.
Compare against existing tools on equivalent authorized evidence,
not number of unit tests or synthetic extensions. No guarantee
of 100 percent detection, report acceptance or complete automation.

No source or tests modified in this architecture decision.
No new full regression; prior H13g2 result remains 3929 passed,
2 Tk init.tcl skips. Only the two above diagnostic reruns.
No target traffic, real HAR, external private data, Codex,
external audit, new dependency, commit or push.
