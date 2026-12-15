# H13g2 - Explicit shared-tenant read policy

Date 2026-12-11. ChatGPT-owned bounded adapter and decision table.
Alpha NO-GO. Separate opt-in policy proposition; no native rule,
discovery, proof, scheduler, persistence or GUI changes.

Select existing response_identity tenant_policy question, root-only
anchor and target. Fresh source replay and whole observed-request
scope, exact H13a question membership and both message pairs.
Reconstruct eligible response frames; retain exact canonical anchor
user_id and tenant_id and target tenant_id. Require same captured
request context and strict anchor-before-target exporter position/time,
distinct string tenant assertions, bounded strict JSON GET 200 with
no redirects or negative/conflicting flags. No assumption of identity
truth. Explicit protected target root scalar ordinal, distinct from
tenant_id and application flags. The declared resource scope is a
tenant-partition projection (exact target URL, tenant and field), not
a fabricated object ID. Integer/nested tenant IDs, generic tenant
questions and missing anchors unsupported. No coercion.

Reuse AcceptedReadPolicy and ReadPolicyScenario input envelopes;
separate schema tenant-read-policy.h13g2.v1, digest and scope bound,
max 8 scenarios/16KiB each, duplicate keys/extra fields rejected.
Exact two occurrence/request/response IDs, selected field ordinal/name/
scalar type, GET URL, effective subject and active context tenant
match captured assertions. Policy explicitly complete, authenticated,
membership policy applies to exact selected projection. Membership
records separately bind effective subject and each tenant, state
active/absent/unknown/inactive, known at observation. Active source
membership required; resource membership active or absent only, unknown
or inactive abstains. No inferred absence from unequal tenant IDs.
Exception state none/granted/unknown: none requires no grant; granted
requires exact active sharing grant for source-tenant audience,
resource-tenant grantor, selected GET URL and field, policy version,
declared valid at observation and grantor authority declared. No
wildcard, transitive grant, role delegation or public inference.
Unknown/incomplete/mismatched context => UNRESOLVED before membership
permit or deny. Complete valid target membership or grant permits;
complete explicit absent target membership and no exception denies.
Both valid target membership and grant may coexist; no contradiction
inferred. Conditional outcomes use DECLARED_PERMIT/DENY/UNRESOLVED,
aggregate same as H13g1. Not verification of actual membership,
authority, identity, authorization, delivery, policy truth or violation.
No suppression or new finding. Retain original question/member refs
and unverified premises/alternatives. Redacted portable report; no
raw policy labels or values. Do not combine contexts.

Frozen tenant_policy_v12_extension.json SHA256
447a1d8abc751e922de8c1f684c6378ceea7d82201ddfaa227b4b38beea24bc6.
24 cases on one identical-HAR hidden pair; separate counterfactual
multiple membership and adversarial contexts not fixture truth.
Two actual fixture policies compared against existing reference
policy, no labels supplied to production. Original V12 unchanged;
no actual FPR or recall gain. Independent tests, full regression.
