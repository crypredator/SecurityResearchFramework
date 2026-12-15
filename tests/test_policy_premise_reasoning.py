"""Independent oracle tests for G3c conditional policy premise reasoning.

Codex must not edit or execute this file. Tests use synthetic context values only.
"""

import hashlib
import socket
import subprocess

import pytest
from pydantic import ValidationError

from srf.core.models import identity
from srf.engines.policy_premise_models import (
    PolicyPremiseInput,
    PolicyPremiseScenarioInput,
    PremiseValue,
)
from srf.engines.policy_premise_reasoning import (
    PolicyPremiseReasoningError,
    analyze_policy_premises,
)
from srf.knowledge.rule_registry import RuleRegistry


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fields_for(rule):
    from srf.engines.policy_premise_models import _FIELDS

    return tuple(sorted(_FIELDS[rule]))


def premises_for(rule, change=None):
    change = change or {}
    defaults = {
        "tenant": "TENANT_A",
        "subject_tenant": "TENANT_A",
        "resource_tenant": "TENANT_A",
        "effective_subject": "USER_A",
        "delegation": "absent",
        "policy_version": "POLICY_1",
        "resource_field": "record",
        "resource_id": "42",
        "resource_numeric_domain": "unspecified",
        "protected_field": "secret",
        "protected_value": "redacted-value",
        "owner": "USER_B",
        "effective_role": "viewer",
        "allowed_role": "admin",
        "denied_role": "viewer",
        "authenticated": True,
        "single_effective_role": True,
        "operation_policy": "allowed_role_only",
        "excluded_subject": "USER_C",
        "classification": "attested_nonplaceholder_restricted_fixture_credential",
        "sensitive_evidence_id": digest("sensitive-evidence"),
        "sensitive_ordinal": 1000,
        "detector_version": "1",
        "ruleset_version": "1",
    }
    defaults.update(change)
    return tuple(
        PremiseValue(field=name, value=defaults[name]) for name in fields_for(rule)
    )


def scenario(
    rule,
    context,
    *,
    outcome="evidence_satisfied",
    diagnostic=None,
    changes=None,
    document_status="parsed",
):
    diagnostics = {
        "I01.owner-only-read.v1": ("protected_state_disclosed", "owner_authorized"),
        "I02.privileged-read.v1": ("protected_state_disclosed", "role_authorized"),
        "I03.protected-field-read.v1": ("protected_state_disclosed", "role_authorized"),
        "D01.restricted-credential-read.v1": (
            "restricted_credential_disclosed",
            "owner_authorized",
        ),
    }
    if diagnostic is None:
        diagnostic = {
            "evidence_satisfied": diagnostics[rule][0],
            "refuted": diagnostics[rule][1],
            "context_required": "context_unaccepted",
            "inconclusive": "invalid_input",
            "blocked": "SCOPE_NOT_FULLY_MATCHED",
        }[outcome]
    context_digest = digest(context) if context is not None else None
    premises = premises_for(rule, changes) if document_status == "parsed" else ()
    native_evidence_ids = (
        (digest("native-evidence-" + context),)
        if outcome == "evidence_satisfied"
        else ()
    )
    return PolicyPremiseScenarioInput(
        context_digest=context_digest,
        native_outcome=outcome,
        diagnostic=diagnostic,
        premise_document_status=document_status,
        premises=premises,
        native_evidence_ids=native_evidence_ids,
    )


def request_for(rule, rows):
    record = RuleRegistry().lookup(rule, 2)
    return PolicyPremiseInput(
        rule_id=rule,
        revision=2,
        descriptor_digest=record.digest,
        requirements=record.descriptor.requirements,
        alternatives=record.descriptor.alternatives,
        scenarios=tuple(sorted(rows, key=lambda x: x.context_digest or "")),
    )


def compare(report, left, right):
    a, b = sorted((digest(left), digest(right)))
    return next(
        row
        for row in report.comparisons
        if (row.left_context_digest, row.right_context_digest) == (a, b)
    )


def test_semantically_equivalent_contexts_are_grouped_not_counted_as_votes():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "context bytes A"),
                scenario(rule, "context bytes B"),
            ],
        )
    )
    assert report.conclusion == "CONDITIONAL_SUPPORT"
    assert not report.incomplete
    assert len(report.equivalent_context_groups) == 1
    group = report.equivalent_context_groups[0]
    assert group.context_digests == tuple(
        sorted((digest("context bytes A"), digest("context bytes B")))
    )
    assert not group.outcome_variation
    assert group.group_id == identity(
        "policy-premise-semantic-group.g3c.v1", rule, *group.context_digests
    )
    pair = compare(report, "context bytes A", "context bytes B")
    assert pair.interpretation == "SEMANTICALLY_EQUIVALENT_CONTEXTS"
    assert not pair.changed_fields
    assert set(pair.unchanged_fields) == set(fields_for(rule))


def test_single_premise_change_associated_with_native_outcome_change():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "owner-denied", outcome="evidence_satisfied"),
                scenario(
                    rule,
                    "owner-allowed",
                    outcome="refuted",
                    changes={"owner": "USER_A"},
                ),
            ],
        )
    )
    pair = compare(report, "owner-denied", "owner-allowed")
    assert pair.interpretation == "SINGLE_PREMISE_CHANGE_ASSOCIATED_WITH_OUTCOME_CHANGE"
    assert pair.changed_fields == ("owner",)
    assert "owner" not in pair.unchanged_fields
    assert report.conclusion == "CONTEXT_DEPENDENT"
    assert not report.semantic_causation_verified


def test_multiple_premise_changes_are_not_attributed_to_one_cause():
    rule = "I02.privileged-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "role-denied", outcome="evidence_satisfied"),
                scenario(
                    rule,
                    "role-allowed",
                    outcome="refuted",
                    changes={"effective_role": "operator", "allowed_role": "operator"},
                ),
            ],
        )
    )
    pair = compare(report, "role-denied", "role-allowed")
    assert (
        pair.interpretation == "MULTIPLE_PREMISE_CHANGES_ASSOCIATED_WITH_OUTCOME_CHANGE"
    )
    assert set(pair.changed_fields) == {"effective_role", "allowed_role"}


def test_outcome_change_without_premise_change_is_flagged_unexplained():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "run-a", outcome="evidence_satisfied"),
                scenario(rule, "run-b", outcome="refuted"),
            ],
        )
    )
    pair = compare(report, "run-a", "run-b")
    assert pair.interpretation == "OUTCOME_VARIATION_WITHOUT_PREMISE_CHANGE"
    assert not pair.changed_fields
    assert set(pair.unchanged_fields) == set(fields_for(rule))


def test_premise_change_with_stable_native_outcome_is_not_a_violation():
    rule = "I03.protected-field-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "role-a", outcome="evidence_satisfied"),
                scenario(
                    rule,
                    "role-b",
                    outcome="evidence_satisfied",
                    changes={"allowed_role": "operator"},
                ),
            ],
        )
    )
    pair = compare(report, "role-a", "role-b")
    assert pair.interpretation == "PREMISE_CHANGE_WITH_STABLE_OUTCOME"
    assert pair.changed_fields == ("allowed_role",)
    assert report.conclusion == "CONDITIONAL_SUPPORT"


@pytest.mark.parametrize(
    ("rule", "diagnostic", "expected"),
    [
        ("I01.owner-only-read.v1", "owner_authorized", "authorized_owner"),
        ("D01.restricted-credential-read.v1", "owner_authorized", "authorized_owner"),
        ("I02.privileged-read.v1", "role_authorized", "authorized_role"),
        ("I03.protected-field-read.v1", "role_authorized", "authorized_role"),
    ],
)
def test_exact_native_refutation_maps_only_conditional_alternative(
    rule, diagnostic, expected
):
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "authorized", outcome="refuted", diagnostic=diagnostic),
            ],
        )
    )
    row = report.scenarios[0]
    assert row.conditional_alternative_candidate == expected
    assert row.alternative_basis == "accepted_context_native_refutation"
    assert not row.native_evidence_ids
    assert not report.policy_truth_verified


def test_nonmatching_diagnostic_is_not_mapped_to_alternative():
    rule = "I01.owner-only-read.v1"
    with pytest.raises(ValidationError):
        request_for(
            rule,
            [scenario(rule, "wrong", outcome="refuted", diagnostic="role_authorized")],
        )


def test_unaccepted_and_missing_contexts_remain_unresolved():
    rule = "I01.owner-only-read.v1"
    missing = PolicyPremiseScenarioInput(
        context_digest=None,
        native_outcome="context_required",
        diagnostic="context_missing",
        premise_document_status="not_provided",
    )
    unaccepted = PolicyPremiseScenarioInput(
        context_digest=digest("unaccepted"),
        native_outcome="context_required",
        diagnostic="context_unaccepted",
        premise_document_status="unaccepted",
    )
    report = analyze_policy_premises(request_for(rule, [missing, unaccepted]))
    assert report.conclusion == "UNRESOLVED"
    assert report.incomplete
    assert not report.comparisons
    assert not report.equivalent_context_groups


def test_invalid_context_document_is_unresolved_but_pairwise_premise_diff_is_withheld():
    rule = "I01.owner-only-read.v1"
    parsed = scenario(rule, "parsed")
    invalid = scenario(
        rule, "invalid", outcome="inconclusive", document_status="invalid"
    )
    report = analyze_policy_premises(request_for(rule, [parsed, invalid]))
    pair = compare(report, "parsed", "invalid")
    assert pair.interpretation == "UNRESOLVED_COMPARISON"
    assert not pair.changed_fields and not pair.unchanged_fields
    assert report.incomplete


def test_semantically_equivalent_contexts_with_different_outcomes_are_anomalous():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "same-values-a", outcome="evidence_satisfied"),
                scenario(rule, "same-values-b", outcome="refuted"),
            ],
        )
    )
    (group,) = report.equivalent_context_groups
    assert group.outcome_variation
    assert report.conclusion == "CONTEXT_DEPENDENT"
    assert compare(report, "same-values-a", "same-values-b").interpretation == (
        "OUTCOME_VARIATION_WITHOUT_PREMISE_CHANGE"
    )


def test_type_preserving_premise_comparison_distinguishes_integer_and_string():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "id-int", changes={"resource_id": 1}),
                scenario(rule, "id-string", changes={"resource_id": "1"}),
            ],
        )
    )
    pair = compare(report, "id-int", "id-string")
    assert pair.changed_fields == ("resource_id",)


def test_input_permutation_is_deterministic():
    rule = "I01.owner-only-read.v1"
    rows = [
        scenario(rule, "a", changes={"owner": "USER_B"}),
        scenario(rule, "b", changes={"owner": "USER_A"}, outcome="refuted"),
        scenario(rule, "c", changes={"tenant": "TENANT_B"}),
    ]
    first = analyze_policy_premises(request_for(rule, rows))
    second = analyze_policy_premises(request_for(rule, list(reversed(rows))))
    assert first == second
    assert first.model_dump_json() == second.model_dump_json()


def test_sensitive_values_never_appear_in_output():
    rule = "I01.owner-only-read.v1"
    secret = "PRIVATE_SUBJECT_987654321"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "secret-context", changes={"effective_subject": secret}),
            ],
        )
    )
    assert secret not in report.model_dump_json()
    assert secret not in repr(report)
    assert secret not in str(report)


def test_exact_false_flags_and_no_finding_promotion():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(request_for(rule, [scenario(rule, "flags")]))
    for name in (
        "policy_truth_verified",
        "semantic_causation_verified",
        "semantic_contradiction_verified",
        "authorization_verified",
        "finding_created",
        "dispatch_enabled",
    ):
        assert getattr(report, name) is False


def test_model_construct_bypass_is_rejected_with_fixed_error():
    rule = "I01.owner-only-read.v1"
    good = scenario(rule, "unchecked")
    bad_value = PremiseValue.model_construct(field="tenant", value=[])
    bad_scenario = PolicyPremiseScenarioInput.model_construct(
        context_digest=good.context_digest,
        native_outcome=good.native_outcome,
        diagnostic=good.diagnostic,
        premise_document_status="parsed",
        premises=(bad_value, *good.premises[1:]),
        native_evidence_ids=good.native_evidence_ids,
    )
    unchecked = PolicyPremiseInput.model_construct(
        schema_version="policy-premise-input.g3c.v1",
        rule_id=rule,
        revision=2,
        descriptor_digest=RuleRegistry().lookup(rule, 2).digest,
        requirements=RuleRegistry().lookup(rule, 2).descriptor.requirements,
        alternatives=RuleRegistry().lookup(rule, 2).descriptor.alternatives,
        scenarios=(bad_scenario,),
    )
    with pytest.raises(PolicyPremiseReasoningError, match="invalid_input"):
        analyze_policy_premises(unchecked)


def test_no_io_or_network(monkeypatch):
    rule = "I01.owner-only-read.v1"
    request = request_for(rule, [scenario(rule, "offline")])

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert analyze_policy_premises(request).conclusion == "CONDITIONAL_SUPPORT"


def test_all_blocked_scenarios_produce_blocked_conclusion():
    rule = "I01.owner-only-read.v1"
    rows = [
        scenario(rule, "blocked-a", outcome="blocked", document_status="blocked"),
        scenario(rule, "blocked-b", outcome="blocked", document_status="blocked"),
    ]
    report = analyze_policy_premises(request_for(rule, rows))
    assert report.conclusion == "BLOCKED"
    assert report.incomplete
    assert all(
        row.interpretation == "UNRESOLVED_COMPARISON" for row in report.comparisons
    )


def test_partial_context_set_does_not_promote_support():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "support", outcome="evidence_satisfied"),
                scenario(
                    rule,
                    "missing",
                    outcome="context_required",
                    document_status="unaccepted",
                ),
            ],
        )
    )
    assert report.conclusion == "UNRESOLVED"
    assert report.incomplete


def test_missing_document_and_incomplete_capture_remain_unresolved():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(
                    rule,
                    None,
                    outcome="inconclusive",
                    diagnostic="incomplete_capture",
                    document_status="not_provided",
                ),
            ],
        )
    )
    assert report.conclusion == "UNRESOLVED"
    assert report.incomplete
    assert report.scenarios[0].context_digest is None
    assert report.scenarios[0].premise_document_status == "not_provided"


def test_boolean_and_integer_premise_values_remain_distinct():
    rule = "I01.owner-only-read.v1"
    report = analyze_policy_premises(
        request_for(
            rule,
            [
                scenario(rule, "boolean", changes={"protected_value": True}),
                scenario(rule, "integer", changes={"protected_value": 1}),
            ],
        )
    )
    pair = compare(report, "boolean", "integer")
    assert pair.changed_fields == ("protected_value",)
    assert not report.equivalent_context_groups


def test_eight_scenarios_produce_exactly_twenty_eight_comparisons():
    rule = "I01.owner-only-read.v1"
    rows = [scenario(rule, f"bounded-{index}") for index in range(8)]
    report = analyze_policy_premises(request_for(rule, rows))
    assert len(report.scenarios) == 8
    assert len(report.comparisons) == 28
    assert len(report.equivalent_context_groups) == 1
    assert len(report.equivalent_context_groups[0].context_digests) == 8
    pairs = tuple(
        (row.left_context_digest, row.right_context_digest)
        for row in report.comparisons
    )
    assert pairs == tuple(sorted(pairs))
    assert all(left < right for left, right in pairs)


def test_model_construct_malformed_digest_is_rejected_with_fixed_error():
    rule = "I01.owner-only-read.v1"
    good = scenario(rule, "valid-digest")
    bad = PolicyPremiseScenarioInput.model_construct(
        context_digest="g" * 64,
        native_outcome=good.native_outcome,
        diagnostic=good.diagnostic,
        premise_document_status=good.premise_document_status,
        premises=good.premises,
        native_evidence_ids=good.native_evidence_ids,
    )
    record = RuleRegistry().lookup(rule, 2)
    unchecked = PolicyPremiseInput.model_construct(
        schema_version="policy-premise-input.g3c.v1",
        rule_id=rule,
        revision=2,
        descriptor_digest=record.digest,
        requirements=record.descriptor.requirements,
        alternatives=record.descriptor.alternatives,
        scenarios=(bad,),
    )
    with pytest.raises(PolicyPremiseReasoningError, match="^invalid_input$") as caught:
        analyze_policy_premises(unchecked)
    assert "g" * 64 not in str(caught.value)
