"""Independent schema and privacy tests for G3c policy premise reasoning."""

import hashlib

import pytest
from pydantic import ValidationError

from srf.core.models import identity
from srf.engines.policy_premise_models import (
    PolicyPremiseInput,
    PolicyPremiseReport,
    PolicyPremiseScenarioInput,
    PolicyPremiseScenarioSummary,
    PremiseComparison,
    PremiseValue,
    SemanticContextGroup,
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
    document_status="parsed",
    changes=None,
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
    ctx = digest(context) if context is not None else None
    values = premises_for(rule, changes) if document_status == "parsed" else ()
    evidence = (
        (digest("native-evidence-" + context),)
        if outcome == "evidence_satisfied"
        else ()
    )
    return PolicyPremiseScenarioInput(
        context_digest=ctx,
        native_outcome=outcome,
        diagnostic=diagnostic,
        premise_document_status=document_status,
        premises=values,
        native_evidence_ids=evidence,
    )


def input_for(rule, scenarios):
    record = RuleRegistry().lookup(rule, 2)
    return PolicyPremiseInput(
        rule_id=rule,
        revision=2,
        descriptor_digest=record.digest,
        requirements=record.descriptor.requirements,
        alternatives=record.descriptor.alternatives,
        scenarios=tuple(sorted(scenarios, key=lambda x: x.context_digest or "")),
    )


@pytest.mark.parametrize(
    "rule",
    [
        "I01.owner-only-read.v1",
        "I02.privileged-read.v1",
        "I03.protected-field-read.v1",
        "D01.restricted-credential-read.v1",
    ],
)
def test_rule_specific_exact_premise_fields(rule):
    row = scenario(rule, "ctx")
    assert tuple(item.field for item in row.premises) == fields_for(rule)
    checked = input_for(rule, [row])
    assert checked.rule_id == rule


def test_premise_values_are_never_serialized_or_repr_exposed():
    secret = "PRIVATE_SUBJECT_IDENTIFIER_987"
    row = PremiseValue(field="effective_subject", value=secret)
    assert secret not in row.model_dump_json()
    assert secret not in repr(row)
    assert secret not in str(row)
    assert row.value == secret


@pytest.mark.parametrize("bad", [None, 1.0, [], {}, object()])
def test_premise_value_rejects_non_scalar(bad):
    with pytest.raises(ValidationError):
        PremiseValue(field="tenant", value=bad)


def test_premise_value_preserves_bool_int_distinction():
    assert type(PremiseValue(field="authenticated", value=True).value) is bool
    assert type(PremiseValue(field="resource_id", value=1).value) is int


def test_scenario_rejects_missing_or_duplicate_fields():
    rule = "I01.owner-only-read.v1"
    values = premises_for(rule)
    incomplete = PolicyPremiseScenarioInput(
        context_digest=digest("x"),
        native_outcome="evidence_satisfied",
        diagnostic="protected_state_disclosed",
        premise_document_status="parsed",
        premises=values[:-1],
        native_evidence_ids=(digest("evidence"),),
    )
    with pytest.raises(ValidationError):
        input_for(rule, [incomplete])
    with pytest.raises(ValidationError):
        PolicyPremiseScenarioInput(
            context_digest=digest("x"),
            native_outcome="evidence_satisfied",
            diagnostic="protected_state_disclosed",
            premise_document_status="parsed",
            premises=(values[0], values[0], *values[2:]),
            native_evidence_ids=(digest("evidence"),),
        )


def test_scenario_rejects_status_diagnostic_mismatch_and_unproven_evidence():
    with pytest.raises(ValidationError):
        scenario(
            "I01.owner-only-read.v1",
            "x",
            outcome="refuted",
            diagnostic="protected_state_disclosed",
        )
    with pytest.raises(ValidationError):
        PolicyPremiseScenarioInput(
            context_digest=digest("x"),
            native_outcome="evidence_satisfied",
            diagnostic="protected_state_disclosed",
            premise_document_status="parsed",
            premises=premises_for("I01.owner-only-read.v1"),
        )


def test_context_absence_unaccepted_invalid_and_blocked_are_explicit():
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
    invalid = PolicyPremiseScenarioInput(
        context_digest=digest("invalid"),
        native_outcome="inconclusive",
        diagnostic="invalid_input",
        premise_document_status="invalid",
    )
    blocked = PolicyPremiseScenarioInput(
        context_digest=digest("blocked"),
        native_outcome="blocked",
        diagnostic="SCOPE_NOT_FULLY_MATCHED",
        premise_document_status="blocked",
    )
    assert all(not x.premises for x in (missing, unaccepted, invalid, blocked))


def test_input_rejects_noncanonical_scenarios_and_duplicate_digest():
    rule = "I01.owner-only-read.v1"
    a, b = scenario(rule, "a"), scenario(rule, "b")
    canonical = input_for(rule, [a, b])
    with pytest.raises(ValidationError):
        PolicyPremiseInput(
            **(dict(canonical) | {"scenarios": tuple(reversed(canonical.scenarios))})
        )
    with pytest.raises(ValidationError):
        input_for(rule, [a, a])


def test_report_model_enforces_complete_comparison_and_safe_authority():
    rule = "I01.owner-only-read.v1"
    record = RuleRegistry().lookup(rule, 2)
    a, b = scenario(rule, "a"), scenario(rule, "b")
    rows = tuple(
        sorted(
            (
                PolicyPremiseScenarioSummary(
                    context_digest=x.context_digest,
                    native_outcome=x.native_outcome,
                    diagnostic=x.diagnostic,
                    premise_document_status=x.premise_document_status,
                    premise_fields=fields_for(rule),
                    native_evidence_ids=x.native_evidence_ids,
                )
                for x in (a, b)
            ),
            key=lambda x: x.context_digest,
        )
    )
    pair = PremiseComparison(
        left_context_digest=rows[0].context_digest,
        right_context_digest=rows[1].context_digest,
        changed_fields=(),
        unchanged_fields=fields_for(rule),
        outcome_relation="same_outcome",
        interpretation="SEMANTICALLY_EQUIVALENT_CONTEXTS",
    )
    group = SemanticContextGroup(
        group_id=identity(
            "policy-premise-semantic-group.g3c.v1",
            rule,
            *sorted((rows[0].context_digest, rows[1].context_digest)),
        ),
        context_digests=tuple(sorted((rows[0].context_digest, rows[1].context_digest))),
        outcome_variation=False,
    )
    report = PolicyPremiseReport(
        rule_id=rule,
        revision=2,
        descriptor_digest=record.digest,
        requirements=record.descriptor.requirements,
        alternatives=record.descriptor.alternatives,
        scenarios=tuple(sorted(rows, key=lambda x: x.context_digest)),
        comparisons=(pair,),
        equivalent_context_groups=(group,),
        conclusion="CONDITIONAL_SUPPORT",
        incomplete=False,
    )
    assert not report.policy_truth_verified
    assert not report.semantic_causation_verified
    assert not report.semantic_contradiction_verified
    assert not report.authorization_verified and not report.finding_created
    with pytest.raises(ValidationError):
        PolicyPremiseReport(**(dict(report) | {"policy_truth_verified": True}))
    with pytest.raises(ValidationError):
        PremiseComparison(**(dict(pair) | {"causality_verified": 1}))


def test_missing_document_can_coexist_with_inconclusive_capture_gate():
    row = PolicyPremiseScenarioInput(
        context_digest=None,
        native_outcome="inconclusive",
        diagnostic="incomplete_capture",
        premise_document_status="not_provided",
    )
    assert row.context_digest is None
    assert row.native_outcome == "inconclusive"
