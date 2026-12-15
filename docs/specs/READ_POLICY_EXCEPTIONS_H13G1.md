# H13g1 - Explicit read policy exception scenarios

Date 2026-12-11. Alpha NO-GO. Opt-in, bounded decision table and
validation adapter, not general policy inference. ChatGPT-owned.
No changes to native proof/coverage gates, rule registry or discovery.

Proposition: according to the supplied complete policy description,
does it permit or deny the declared read of the selected response
member by the declared subject? Not proof of delivery, actual
authorization, violation, refutation of whole question or policy truth.

API review_read_policy_exceptions(source, raw, manifest, acceptance,
question_id, rule_id, member_ordinals, scenarios). Reuse fresh H13b2
binding, accepted scope and replay. Only I01/I02/I03 related root
target; no D01, nested, tenant/shared, business or active actions.
Two distinct explicit root member ordinals in 0..511; H8 protected
ordinal constraint preserved. Exact question, rule revision/descriptor,
scope, occurrence/request/response IDs, GET, URL and resource/field
names bound by document. Require eligible strict JSON GET 200 without
redirect/negative/conflicting application flags, exact typed resource
value, explicit sequence_number semantics for numeric resource IDs,
exact protected scalar type. No response state value export.
Resource and field selection are local explicit claims, not a native
proof or equivalent question. Use same tenant declared context,
known subject/owner or single effective role and explicit authenticated
context. Policy version and complete exception coverage explicitly
declared. No broad grants or implicit default-deny outside this model.

Each independently accepted local document (max 16KiB, strict
unique-key JSON, max 8 scenarios) describes owner-only or role-only
base policy plus exception_state none/granted/unknown. None requires
no grant; granted requires a single exact active grant valid at the
observed exchange. Public grants cover the exact selected field,
resource and GET and tenant/policy version; no subject/grantor.
Delegated grant supported only for I01: grantor exact declared owner
and grantee exact declared effective subject. Wrong, expired, unknown,
incomplete, conflicting or mismatched context => UNRESOLVED; do not
fall back to base deny. No real-time grant validity or authority
verification. Base permit iff owner/allowed-role match, base deny iff
nonowner/declared denied role with complete no-exception policy.
Grant exceptions only express declared permit. Unknown input abstains
even if base would permit. Shared tenant/role delegation unsupported.
Acceptance digest binds exact scope and document; no cross-context
merging. Aggregate only all permit/all deny or opposed resolved
contexts (CONTEXT_DEPENDENT); any unresolved with no opposition yields
UNRESOLVED. Outcomes fixed codes and submitted digest only. Preserve
question membership, unverified obligations, no native claim/finding,
suppression or dispatch, no proof sufficiency. No raw policy strings
or operand values in portable result. Source case unmodified.
Scenario validation rejects coercion and duplicate keys; reports
structural validation not independent source authentication.

Frozen extension scripts/policy_exceptions_v12_extension.json SHA256
eba7057c41828163313b975545f2e2366459c94732b086d0d49e35c2fd2b219d.
35 scenarios: three exact-byte hidden pairs (owner delegation,
operation/property public), opposing accepted contexts, missing/
unaccepted/unknown/malformed grant conditions. Compare policy
permit/deny with fixture reference policy, never treat permit as
native refutation or deny as proof of violation. Original V12 and
native outcomes unchanged. No real-world FPR reduction claim.
Independent tests and full regression; no Codex required for bounded
validation/decision table. External independent evaluation still
required before Alpha.
