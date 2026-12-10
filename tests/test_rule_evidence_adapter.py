"""Independent trust-boundary tests for compiled rule registry adaptation."""

import hashlib
import json
import socket
import subprocess

import pytest

from srf.knowledge import (
    RegisteredRuleEvidenceInput,
    RuleEvidenceError,
    RuleRegistry,
    evaluate_registered_rule_evidence,
)
from srf.knowledge.rule_evidence_models import (
    AlternativeAssertion,
    EvidenceBinding,
    RequirementAssertion,
    RuleEvidenceInput,
    RuleEvidenceSpec,
)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


BINDING = EvidenceBinding(
    case_id=digest("case-a"),
    scope_id=digest("scope-a"),
    context_digest=digest("context-a"),
)


def request_for(record, *, descriptor_digest=None, revision=None, rule_id=None):
    descriptor = record.descriptor
    requirements = tuple(
        RequirementAssertion(
            requirement=code,
            state="satisfied",
            binding=BINDING,
            evidence_ids=(digest(f"{descriptor.rule_id}:requirement:{code}"),),
        )
        for code in descriptor.requirements
    )
    alternatives = tuple(
        AlternativeAssertion(
            alternative=code,
            state="excluded",
            binding=BINDING,
            evidence_ids=(digest(f"{descriptor.rule_id}:alternative:{code}"),),
        )
        for code in descriptor.alternatives
    )
    return RegisteredRuleEvidenceInput(
        rule_id=rule_id or descriptor.rule_id,
        revision=revision if revision is not None else descriptor.revision,
        descriptor_digest=(
            descriptor_digest if descriptor_digest is not None else record.digest
        ),
        binding=BINDING,
        requirement_assertions=requirements,
        alternative_assertions=alternatives,
    )


def test_all_seven_compiled_rules_resolve_exactly_and_reach_readiness():
    registry = RuleRegistry()
    before = registry.records()
    assert len(before) == 7
    for record in before:
        result = evaluate_registered_rule_evidence(registry, request_for(record))
        assert result.status == "READY_FOR_NATIVE_REVIEW"
        assert result.rule_id == record.descriptor.rule_id
        assert result.revision == record.descriptor.revision == 2
        assert result.descriptor_digest == record.digest
        assert result.post_readiness_gates == record.descriptor.post_readiness_gates
        assert result.finding_created is False
        assert result.dispatch_enabled is False
    assert registry.records() == before


def test_wrong_descriptor_digest_is_rejected():
    registry = RuleRegistry()
    record = registry.records()[0]
    request = request_for(record, descriptor_digest=digest("forged-descriptor"))
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$"):
        evaluate_registered_rule_evidence(registry, request)


def test_wrong_revision_is_rejected():
    registry = RuleRegistry()
    record = registry.records()[0]
    request = request_for(record, revision=1)
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$"):
        evaluate_registered_rule_evidence(registry, request)


def test_unknown_rule_id_is_rejected():
    registry = RuleRegistry()
    record = registry.records()[0]
    request = request_for(record, rule_id="local.unregistered.v1")
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$"):
        evaluate_registered_rule_evidence(registry, request)


def test_local_unreviewed_import_cannot_enter_native_readiness():
    registry = RuleRegistry()
    descriptor = {
        "rule_id": "local.example.v1",
        "revision": 1,
        "title": "Synthetic local rule",
        "family": "business_logic",
        "requirements": ["source_binding"],
        "alternatives": ["wrong_resource_or_tenant"],
    }
    (imported,) = registry.import_bundle(
        json.dumps(
            {"schema_version": "srf-rule-bundle.v1", "rules": [descriptor]}
        ).encode()
    )
    request = request_for(imported)
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$"):
        evaluate_registered_rule_evidence(registry, request)


@pytest.mark.parametrize(
    "updates",
    [
        {"review": "unreviewed"},
        {"provenance": "local_unreviewed_import"},
        {"native_rule_id": None},
        {"dispatch_enabled": True},
    ],
)
def test_mutated_registry_record_authority_is_rejected(updates):
    registry = RuleRegistry()
    record = registry.records()[0]
    key = (record.descriptor.rule_id, record.descriptor.revision)
    registry._records[key] = record.model_copy(update=updates)
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$"):
        evaluate_registered_rule_evidence(registry, request_for(record))


def test_mutated_registry_descriptor_capability_is_rejected():
    registry = RuleRegistry()
    record = registry.records()[0]
    key = (record.descriptor.rule_id, record.descriptor.revision)
    descriptor = record.descriptor.model_copy(update={"capability": "metadata_only"})
    registry._records[key] = record.model_copy(update={"descriptor": descriptor})
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$"):
        evaluate_registered_rule_evidence(registry, request_for(record))


def test_registry_internal_corruption_is_rejected_without_leaking_details():
    registry = RuleRegistry()
    record = registry.records()[0]
    request = request_for(record)
    registry._records = None
    with pytest.raises(RuleEvidenceError, match="^untrusted_registry$") as exc:
        evaluate_registered_rule_evidence(registry, request)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_only_exact_registry_type_is_accepted():
    class RegistrySubclass(RuleRegistry):
        pass

    registry = RegistrySubclass()
    record = RuleRegistry().records()[0]
    with pytest.raises(RuleEvidenceError, match="^invalid_input$"):
        evaluate_registered_rule_evidence(registry, request_for(record))


def test_direct_unbound_pure_input_is_not_accepted_by_registry_adapter():
    registry = RuleRegistry()
    record = registry.records()[0]
    spec = RuleEvidenceSpec(
        rule_id=record.descriptor.rule_id,
        revision=record.descriptor.revision,
        descriptor_digest=record.digest,
        requirements=record.descriptor.requirements,
        alternatives=record.descriptor.alternatives,
    )
    pure_input = RuleEvidenceInput(spec=spec, binding=BINDING)
    with pytest.raises(RuleEvidenceError, match="^invalid_input$"):
        evaluate_registered_rule_evidence(registry, pure_input)


def test_validator_bypassed_request_is_revalidated():
    registry = RuleRegistry()
    record = registry.records()[0]
    request = RegisteredRuleEvidenceInput.model_construct(
        rule_id=record.descriptor.rule_id,
        revision=True,
        descriptor_digest=record.digest,
        binding=BINDING,
        requirement_assertions=(),
        alternative_assertions=(),
    )
    with pytest.raises(RuleEvidenceError, match="^invalid_input$") as exc:
        evaluate_registered_rule_evidence(registry, request)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_validator_bypassed_nested_assertion_is_revalidated_without_echo():
    registry = RuleRegistry()
    record = registry.records()[0]
    malformed = RequirementAssertion.model_construct(
        requirement="untrusted-secret-value",
        state="satisfied",
        binding=BINDING,
        evidence_ids=(digest("untrusted-evidence"),),
    )
    request = RegisteredRuleEvidenceInput.model_construct(
        rule_id=record.descriptor.rule_id,
        revision=record.descriptor.revision,
        descriptor_digest=record.digest,
        binding=BINDING,
        requirement_assertions=(malformed,),
        alternative_assertions=(),
    )
    with pytest.raises(RuleEvidenceError, match="^invalid_input$") as exc:
        evaluate_registered_rule_evidence(registry, request)
    assert "untrusted-secret-value" not in str(exc.value)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_validator_bypassed_extra_request_field_is_rejected():
    registry = RuleRegistry()
    record = registry.records()[0]
    request = RegisteredRuleEvidenceInput.model_construct(
        rule_id=record.descriptor.rule_id,
        revision=record.descriptor.revision,
        descriptor_digest=record.digest,
        binding=BINDING,
        requirement_assertions=(),
        alternative_assertions=(),
    )
    request.__dict__["unexpected"] = "secret"
    with pytest.raises(RuleEvidenceError, match="^invalid_input$") as exc:
        evaluate_registered_rule_evidence(registry, request)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_non_registry_argument_is_rejected():
    record = RuleRegistry().records()[0]
    with pytest.raises(RuleEvidenceError, match="^invalid_input$"):
        evaluate_registered_rule_evidence(object(), request_for(record))


def test_authority_flags_are_rechecked_even_if_both_lookups_return_same_record(
    monkeypatch,
):
    registry = RuleRegistry()
    record = registry.records()[0]
    forged = record.model_copy(update={"review": "unreviewed"})
    monkeypatch.setattr(RuleRegistry, "lookup", lambda self, rule_id, revision: forged)
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$") as exc:
        evaluate_registered_rule_evidence(registry, request_for(record))
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_digest_calculation_failure_is_fixed_untrusted_rule(monkeypatch):
    registry = RuleRegistry()
    record = registry.records()[0]

    def forbidden_digest(_):
        raise ValueError("secret descriptor material")

    monkeypatch.setattr(
        "srf.knowledge.rule_evidence_adapter.descriptor_digest", forbidden_digest
    )
    with pytest.raises(RuleEvidenceError, match="^untrusted_rule$") as exc:
        evaluate_registered_rule_evidence(registry, request_for(record))
    assert "secret descriptor material" not in str(exc.value)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_adapter_does_not_perform_io_or_native_dispatch(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected external action")

    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    registry = RuleRegistry()
    record = registry.records()[0]
    result = evaluate_registered_rule_evidence(registry, request_for(record))
    assert result.status == "READY_FOR_NATIVE_REVIEW"
    assert result.finding_created is False
    assert result.dispatch_enabled is False
