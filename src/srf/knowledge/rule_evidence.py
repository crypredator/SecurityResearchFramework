"""Pure readiness assessment of normalized, context-bound assertions."""

from operator import attrgetter
from typing import get_args

from .rule_evidence_models import (
    MAX_ALTERNATIVES,
    MAX_EVIDENCE_REFERENCES,
    MAX_REQUIREMENTS,
    AlternativeAssertion,
    EvidenceBinding,
    EvidenceReferenceSet,
    RequirementAssertion,
    RuleEvidenceAssessment,
    RuleEvidenceDiagnostic,
    RuleEvidenceError,
    RuleEvidenceInput,
    RuleEvidenceSpec,
)
from .rule_registry import NativeId

_NATIVE_IDS = frozenset(get_args(NativeId))


def _check_model(value, cls):
    # Unchecked Pydantic construction/copy can bypass validators, omit fields,
    # insert other model types, or attach unexpected data to a frozen model.
    if type(value) is not cls or value.__dict__.keys() != cls.model_fields.keys():
        raise RuleEvidenceError("invalid_input")


def _check_text(value):
    # RuleId (96) is the longest permitted scalar; digests and literals are
    # shorter. Bound work before asking the existing field validators to run.
    if type(value) is not str or len(value) > 96:
        raise RuleEvidenceError("invalid_input")


def _check_tuple(value):
    if type(value) is not tuple:
        raise RuleEvidenceError("invalid_input")


def _binding(value):
    _check_model(value, EvidenceBinding)
    for field in EvidenceBinding.model_fields:
        _check_text(getattr(value, field))
    return EvidenceBinding(**value.__dict__)


def _assertion(value, cls):
    _check_model(value, cls)
    binding = _binding(value.binding)
    code = value.requirement if cls is RequirementAssertion else value.alternative
    _check_text(code)
    _check_text(value.state)
    _check_tuple(value.evidence_ids)
    if len(value.evidence_ids) > MAX_EVIDENCE_REFERENCES:
        return None
    for item in value.evidence_ids:
        _check_text(item)
    return cls(**(value.__dict__ | {"binding": binding}))


def _evaluate(request: RuleEvidenceInput) -> RuleEvidenceAssessment:
    _check_model(request, RuleEvidenceInput)
    spec = request.spec
    _check_model(spec, RuleEvidenceSpec)
    binding = _binding(request.binding)
    _check_text(spec.rule_id)
    _check_text(spec.descriptor_digest)
    if type(spec.revision) is not int:
        raise RuleEvidenceError("invalid_input")
    _check_tuple(spec.post_readiness_gates)
    # The output must preserve these verbatim and has the same size bound.
    if len(spec.post_readiness_gates) > MAX_REQUIREMENTS:
        raise RuleEvidenceError("invalid_input")
    for gate in spec.post_readiness_gates:
        _check_text(gate)
    metadata = dict(
        rule_id=spec.rule_id,
        revision=spec.revision,
        descriptor_digest=spec.descriptor_digest,
        binding=binding,
        post_readiness_gates=spec.post_readiness_gates,
    )
    collections = (
        (spec.requirements, MAX_REQUIREMENTS),
        (spec.alternatives, MAX_ALTERNATIVES),
        (request.requirement_assertions, MAX_REQUIREMENTS),
        (request.alternative_assertions, MAX_ALTERNATIVES),
    )
    for items, _ in collections:
        _check_tuple(items)
    if any(len(items) > cap for items, cap in collections):
        return RuleEvidenceAssessment(
            **metadata, status="UNSUPPORTED", diagnostics=("LIMIT_REACHED",)
        )

    for code in (*spec.requirements, *spec.alternatives):
        _check_text(code)
    spec = RuleEvidenceSpec(**spec.__dict__)
    diagnostics: set[RuleEvidenceDiagnostic] = set()
    if not spec.requirements:
        diagnostics.add("EMPTY_REQUIREMENTS")
    if not spec.alternatives:
        diagnostics.add("EMPTY_ALTERNATIVES")
    if spec.rule_id not in _NATIVE_IDS:
        diagnostics.add("UNSUPPORTED_RULE_SPEC")

    # Validate the whole structure before returning any links.
    assertions = []
    missing = {}
    for kind, declared, supplied, cls in (
        (
            "requirement",
            spec.requirements,
            request.requirement_assertions,
            RequirementAssertion,
        ),
        (
            "alternative",
            spec.alternatives,
            request.alternative_assertions,
            AlternativeAssertion,
        ),
    ):
        codes = set(declared)
        if len(codes) != len(declared):
            diagnostics.add("UNSUPPORTED_RULE_SPEC")
        seen = set()
        for value in supplied:
            assertion = _assertion(value, cls)
            if assertion is None:
                diagnostics.add("LIMIT_REACHED")
                continue
            code = getattr(assertion, kind)
            if code not in codes:
                diagnostics.add("ASSERTION_OUTSIDE_SPEC")
            if code in seen:
                diagnostics.add("DUPLICATE_ASSERTION")
            seen.add(code)
            assertions.append((kind, code, assertion))
        missing[kind] = tuple(sorted(codes - seen))

    if diagnostics:
        return RuleEvidenceAssessment(
            **metadata, status="UNSUPPORTED", diagnostics=tuple(sorted(diagnostics))
        )

    supporting = []
    blocking = []
    unresolved = []
    for kind, code, assertion in assertions:
        if assertion.binding != binding:
            unresolved.append(
                EvidenceReferenceSet(kind=kind, code=code, state="context_mismatch")
            )
            diagnostics.add("CONTEXT_MISMATCH")
            continue
        state = assertion.state
        link = EvidenceReferenceSet(
            kind=kind,
            code=code,
            state=state,
            evidence_ids=tuple(sorted(assertion.evidence_ids)),
        )
        if state in ("satisfied", "excluded"):
            supporting.append(link)
        elif state in ("unsatisfied", "established"):
            blocking.append(link)
            diagnostics.add(
                "REQUIRED_ASSERTION_UNSATISFIED"
                if state == "unsatisfied"
                else "ALTERNATIVE_ESTABLISHED"
            )
        else:
            unresolved.append(link)
            if state == "possible":
                diagnostics.add("ALTERNATIVE_POSSIBLE")
            elif kind == "requirement":
                diagnostics.add("REQUIRED_ASSERTION_UNRESOLVED")
            else:
                diagnostics.add("ALTERNATIVE_ASSERTION_UNRESOLVED")

    if missing["requirement"]:
        diagnostics.add("REQUIRED_ASSERTION_MISSING")
    if missing["alternative"]:
        diagnostics.add("ALTERNATIVE_ASSERTION_MISSING")

    if unresolved or missing["alternative"]:
        status = "UNKNOWN"
    elif blocking or missing["requirement"]:
        status = "NOT_READY"
    else:
        status = "READY_FOR_NATIVE_REVIEW"
        diagnostics.add("READY_FOR_NATIVE_REVIEW")

    order = attrgetter("kind", "code", "state", "evidence_ids")
    return RuleEvidenceAssessment(
        **metadata,
        status=status,
        diagnostics=tuple(sorted(diagnostics)),
        supporting_evidence=tuple(sorted(supporting, key=order)),
        blocking_evidence=tuple(sorted(blocking, key=order)),
        unresolved_evidence=tuple(sorted(unresolved, key=order)),
        missing_requirements=missing["requirement"],
        missing_alternatives=missing["alternative"],
    )


def evaluate_rule_evidence(request: RuleEvidenceInput) -> RuleEvidenceAssessment:
    """Assess readiness only; the caller owns provenance and native review."""
    try:
        return _evaluate(request)
    except (ValueError, TypeError, AttributeError):
        # Raise outside the handler so a validation exception containing caller
        # data is not retained as the public error's context.
        pass
    raise RuleEvidenceError("invalid_input")
