"""Registry-bound entry point for the pure rule evidence readiness evaluator."""

from pydantic import ValidationError

from .rule_evidence import evaluate_rule_evidence
from .rule_evidence_models import (
    RegisteredRuleEvidenceInput,
    RuleEvidenceAssessment,
    RuleEvidenceError,
    RuleEvidenceInput,
    RuleEvidenceSpec,
)
from .rule_registry import RuleRecord, RuleRegistry, descriptor_digest


def _error(code: str) -> None:
    raise RuleEvidenceError(code) from None


def _validated_request(
    request: RegisteredRuleEvidenceInput,
) -> RegisteredRuleEvidenceInput:
    if (
        type(request) is not RegisteredRuleEvidenceInput
        or request.__dict__.keys() != RegisteredRuleEvidenceInput.model_fields.keys()
    ):
        _error("invalid_input")
    invalid = False
    try:
        normalized = RegisteredRuleEvidenceInput.model_validate(
            request.model_dump(mode="python")
        )
    except (
        ValidationError,
        TypeError,
        ValueError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        invalid = True
    if invalid:
        _error("invalid_input")
    return normalized


def evaluate_registered_rule_evidence(
    registry: RuleRegistry,
    request: RegisteredRuleEvidenceInput,
) -> RuleEvidenceAssessment:
    """Resolve and verify a compiled built-in descriptor before readiness evaluation.

    This adapter authenticates rule metadata against a fresh compiled catalog.
    It does not authenticate evidence contents or assertion states.
    """
    if type(registry) is not RuleRegistry:
        _error("invalid_input")
    normalized = _validated_request(request)

    registry_error = False
    try:
        current = registry.lookup(normalized.rule_id, normalized.revision)
        compiled = RuleRegistry().lookup(normalized.rule_id, normalized.revision)
    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
        OverflowError,
    ):
        registry_error = True
        current = compiled = None
    if registry_error:
        _error("untrusted_registry")

    if type(current) is not RuleRecord or type(compiled) is not RuleRecord:
        _error("untrusted_rule")
    if current != compiled:
        _error("untrusted_rule")

    descriptor = current.descriptor
    if (
        descriptor.rule_id != normalized.rule_id
        or descriptor.revision != normalized.revision
        or descriptor.capability != "existing_evidence_gate"
        or current.native_rule_id != normalized.rule_id
        or current.provenance != "compiled_native_catalog"
        or current.review != "reviewed_builtin"
        or current.dispatch_enabled is not False
    ):
        _error("untrusted_rule")

    digest_error = False
    try:
        expected_digest = descriptor_digest(descriptor)
    except (TypeError, ValueError, RecursionError, OverflowError):
        digest_error = True
        expected_digest = ""
    if digest_error:
        _error("untrusted_rule")
    if (
        current.digest != expected_digest
        or normalized.descriptor_digest != expected_digest
    ):
        _error("untrusted_rule")

    spec = RuleEvidenceSpec(
        rule_id=descriptor.rule_id,
        revision=descriptor.revision,
        descriptor_digest=expected_digest,
        requirements=descriptor.requirements,
        alternatives=descriptor.alternatives,
        post_readiness_gates=descriptor.post_readiness_gates,
    )
    pure_input = RuleEvidenceInput(
        spec=spec,
        binding=normalized.binding,
        requirement_assertions=normalized.requirement_assertions,
        alternative_assertions=normalized.alternative_assertions,
    )
    return evaluate_rule_evidence(pure_input)
