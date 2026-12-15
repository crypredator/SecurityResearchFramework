# H13f1 - Explicit schema-bound identity observation

Date 2026-12-11. Alpha NO-GO. ChatGPT-owned bounded validation and
adapter, no new inference algorithm or Codex. H13f2 coverage planning
is separate. Original default Discovery and V12 are unchanged.

## Contract
Opt-in source-replayed review of one explicitly selected pair of
captured GET 200 responses. No automatic discovery, alias dictionary,
schema learning, guessed identity or authorization. An independently
supplied local schema document declares three exact member locators:
principal-like subject assertion, resource owner assertion and resource
identity. Each locator contains occurrence/request/response IDs via
pair membership, exact object-only ordinal path, exact member ordinal,
expected field name, scalar type (string/integer), and namespace label.
The document is bound to the exact accepted scope snapshot and raw
receipt; its bytes are separately digest-accepted by the analyst.
Acceptance is a declaration, not verified schema truth. Explicit
schema mapping is a new evidence input, not single-HAR-only discovery.
Use strict JSON document validation, duplicate keys rejected, bounded
bytes/paths/names/labels, no extra fields, no coercion, no arbitrary
serialized report as source. Require same declared subject/owner
namespace and typed values, distinct owner/resource locators in same
object, exact receipt-bound message IDs, full observed-request scope,
same visible request metadata, strict exporter temporal order and
distinct positions; never infer same authenticated subject.
Reuse existing bounded JSON parser, response frame eligibility and
application-status semantics at every traversed object. An explicit
path may traverse a nonstandard envelope, but arrays, wrong names,
wrong ordinal/type, failed/conflicting application flags, missing
responses and ambiguous context must abstain. No flattening or
rewriting normalized evidence. No transport execution.

Result is a separate schema-bound report with replay, accepted scope,
document digest and exact message/ordinal locators (not raw names,
values, namespace labels, URLs or document bytes). Fixed statuses
CONTRAST_REVIEW_ONLY / NO_CONTRAST / UNRESOLVED. Equal mapped assertions
are not a refutation. Different mapped assertions are only a question
conditional on the declared schema; never verified identity, namespace,
policy, applicability or authorization. Preserve alternatives and
unverified premises. No findings, suppression, dispatch, scheduling
or default GUI integration. No native rule binding for nested data.

## Evaluation
Freeze separate V12 extension matrix before implementation. Use original
nested-owner faulty/authorized worlds (identical bytes), enforced and
missing-anchor controls plus independent typed/locator/acceptance/
namespace/transport adversarial controls. Explicit mapping must not
alter original capture or baseline questions. Score separate
schema-assisted candidates, not single-HAR recall. Hidden pairs remain
indistinguishable even with same declared schema. No policy truth or
actual FPR improvement claimed. H13f2 next: explicit selected target
coverage requirements for no-candidate observations, not guessed
missing traffic. Full regression and static QA.
