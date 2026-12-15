# H13b1 - Replay-bound response marker propositions

Date: 2026-12-11. H13a accepted locally; Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
First deliberately limited part of H13b, not general premise refutation.

## Contract
Opt-in review_question_response_markers(source, *, raw, manifest, acceptance).
Replay original HAR using existing _replay_verified, require all observed
requests in accepted scope. Rebuild ResearchReview once from fresh replay,
then H13a obligations. No caller-supplied derived reports or verdicts.
Replay authenticates bytes and normalized projection, not wire or policy.
Keep all H13a rows, all premises UNVERIFIED, alternatives UNASSESSED.

For every exact member response (including intervening H12 responses),
evaluate only a local proposition: observed root JSON boolean marker(s)
named exactly ok or success assert positive application outcome, conditional
on those markers having a shared application-success meaning. Do not equate
HTTP status, generic error properties, nested objects, strings or integers
with that proposition. Do not infer the shared meaning from the spelling.
Status per response, never merge different messages or time points:
- no marker, malformed/unsupported/limited body, non-object, any present
  non-boolean marker => UNKNOWN, with fixed diagnostic.
- nonempty exact boolean markers, all true => CONDITIONALLY_SUPPORTED.
- nonempty exact boolean markers, all false => CONDITIONALLY_REFUTED.
- both polarities => CONTRADICTORY (marker-level tension only under
  stated interpretation; not independent semantic contradiction).
No majority vote, no absence-as-false, no implicit negation.
Keep fixed marker token, exact root ordinal, boolean polarity,
occurrence ID and response message ID. No arbitrary keys/values or bodies.
Each question links to exact member observations. Parse once per unique
response, in canonical occurrence ID order. Existing bounded strict JSON
parser/options (64 KiB per body, 8 MiB total, depth 16, 2048 nodes);
replay cap 2048 exchanges. Budget exhaustion remains visible UNKNOWN.
Scope/replay failures fail closed. No traffic, mutation, confirmation,
suppression, risk score, alternate explanation exclusion or policy proof.

## Acceptance
Independent truth table, bool-vs-int, duplicate keys, invalid/absent
markers, nesting isolation, exact question/member binding, deterministic
replay, raw mismatch, forged normalized body, out-of-scope capture,
H12 full member retention, no source modification or network.
Retain H12 V9/V10 baselines and immutable corpora. Report diagnostic
coverage, not false-positive rate. No Codex for routine bounded projection.
H13b2 needs a separate semantic proposition contract for relating actual
independent context to premises, with precise mapping and conflict scope.
