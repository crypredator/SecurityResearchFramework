"""Independent truth-table and adversarial tests for rule evidence readiness."""

import hashlib
import socket
import subprocess

import pytest
from pydantic import ValidationError

from srf.knowledge.rule_evidence import evaluate_rule_evidence
from srf.knowledge.rule_evidence_models import (
    MAX_REQUIREMENTS,
    AlternativeAssertion,
    EvidenceBinding,
    RequirementAssertion,
    RuleEvidenceError,
    RuleEvidenceInput,
    RuleEvidenceSpec,
)


def digest(char: str) -> str:
    return char * 64


BINDING = EvidenceBinding(
    case_id=digest("1"),
    scope_id=digest("2"),
    context_digest=digest("3"),
)
FOREIGN_CASE = EvidenceBinding(
    case_id=digest("4"),
    scope_id=digest("2"),
    context_digest=digest("3"),
)
FOREIGN_SCOPE = EvidenceBinding(
    case_id=digest("1"),
    scope_id=digest("4"),
    context_digest=digest("3"),
)
FOREIGN_CONTEXT = EvidenceBinding(
    case_id=digest("1"),
    scope_id=digest("2"),
    context_digest=digest("4"),
)


def make_spec(
    *,
    requirements=("source_binding", "authorized_scope"),
    alternatives=("wrong_resource_or_tenant",),
    gates=("explicit_analyst_assessment",),
):
    return RuleEvidenceSpec(
        rule_id="I01.owner-only-read.v1",
        revision=2,
        descriptor_digest=digest("a"),
        requirements=requirements,
        alternatives=alternatives,
        post_readiness_gates=gates,
    )


def req(code, state="satisfied", *, binding=BINDING, refs=("5",)):
    return RequirementAssertion(
        requirement=code,
        state=state,
        binding=binding,
        evidence_ids=tuple(digest(x) for x in refs),
    )


def alt(code, state="excluded", *, binding=BINDING, refs=("6",)):
    return AlternativeAssertion(
        alternative=code,
        state=state,
        binding=binding,
        evidence_ids=tuple(digest(x) for x in refs),
    )


def assess(*, spec=None, requirements=None, alternatives=None, binding=BINDING):
    spec = spec or make_spec()
    request = RuleEvidenceInput(
        spec=spec,
        binding=binding,
        requirement_assertions=tuple(
            requirements
            if requirements is not None
            else (req("source_binding"), req("authorized_scope"))
        ),
        alternative_assertions=tuple(
            alternatives
            if alternatives is not None
            else (alt("wrong_resource_or_tenant"),)
        ),
    )
    return evaluate_rule_evidence(request)


def test_evaluator_and_error_are_exported_from_public_knowledge_package():
    from srf.knowledge import RuleEvidenceError as PublicRuleEvidenceError
    from srf.knowledge import evaluate_rule_evidence as public_evaluator

    assert public_evaluator is evaluate_rule_evidence
    assert PublicRuleEvidenceError is RuleEvidenceError


def test_all_prerequisites_verified_and_all_alternatives_excluded_are_ready():
    result = assess()
    assert result.status == "READY_FOR_NATIVE_REVIEW"
    assert result.diagnostics == ("READY_FOR_NATIVE_REVIEW",)
    assert result.missing_requirements == ()
    assert result.missing_alternatives == ()
    assert len(result.supporting_evidence) == 3
    assert result.blocking_evidence == ()
    assert result.unresolved_evidence == ()
    assert result.post_readiness_gates == ("explicit_analyst_assessment",)
    assert result.finding_created is False
    assert result.dispatch_enabled is False


def test_missing_required_assertion_is_not_ready_not_safe_or_refuted():
    result = assess(requirements=(req("source_binding"),))
    assert result.status == "NOT_READY"
    assert result.missing_requirements == ("authorized_scope",)
    assert "REQUIRED_ASSERTION_MISSING" in result.diagnostics
    assert result.finding_created is False


@pytest.mark.parametrize("state", ["unsatisfied"])
def test_verified_unmet_requirement_blocks_readiness(state):
    result = assess(
        requirements=(
            req("source_binding", state, refs=("5",)),
            req("authorized_scope"),
        )
    )
    assert result.status == "NOT_READY"
    assert result.blocking_evidence[0].code == "source_binding"
    assert result.blocking_evidence[0].state == "unsatisfied"
    assert "REQUIRED_ASSERTION_UNSATISFIED" in result.diagnostics


@pytest.mark.parametrize("state", ["unknown", "conflicting"])
def test_unresolved_requirement_yields_unknown(state):
    result = assess(
        requirements=(
            req("source_binding", state, refs=()),
            req("authorized_scope"),
        )
    )
    assert result.status == "UNKNOWN"
    assert result.unresolved_evidence[0].code == "source_binding"
    assert "REQUIRED_ASSERTION_UNRESOLVED" in result.diagnostics


def test_established_alternative_blocks_readiness_without_proving_safety():
    result = assess(alternatives=(alt("wrong_resource_or_tenant", "established"),))
    assert result.status == "NOT_READY"
    assert result.blocking_evidence[0].state == "established"
    assert "ALTERNATIVE_ESTABLISHED" in result.diagnostics


@pytest.mark.parametrize("state", ["possible", "unknown", "conflicting"])
def test_unresolved_alternative_yields_unknown(state):
    refs = () if state in ("unknown", "conflicting") else ("6",)
    result = assess(alternatives=(alt("wrong_resource_or_tenant", state, refs=refs),))
    assert result.status == "UNKNOWN"
    assert result.unresolved_evidence[0].state == state
    expected = (
        "ALTERNATIVE_POSSIBLE"
        if state == "possible"
        else "ALTERNATIVE_ASSERTION_UNRESOLVED"
    )
    assert expected in result.diagnostics


def test_missing_alternative_assertion_is_unknown_not_ready():
    result = assess(alternatives=())
    assert result.status == "UNKNOWN"
    assert result.missing_alternatives == ("wrong_resource_or_tenant",)
    assert "ALTERNATIVE_ASSERTION_MISSING" in result.diagnostics


@pytest.mark.parametrize("which", ["requirement", "alternative"])
@pytest.mark.parametrize("foreign", [FOREIGN_CASE, FOREIGN_SCOPE, FOREIGN_CONTEXT])
def test_foreign_context_never_contributes_evidence(which, foreign):
    if which == "requirement":
        foreign_ref = digest("9")
        result = assess(
            requirements=(
                req("source_binding", binding=foreign, refs=("9",)),
                req("authorized_scope", refs=("7",)),
            )
        )
    else:
        foreign_ref = digest("8")
        result = assess(
            alternatives=(
                alt("wrong_resource_or_tenant", binding=foreign, refs=("8",)),
            )
        )
    assert result.status == "UNKNOWN"
    assert "CONTEXT_MISMATCH" in result.diagnostics
    assert all(
        foreign_ref not in item.evidence_ids
        for item in result.supporting_evidence + result.blocking_evidence
    )


@pytest.mark.parametrize("which", ["requirement", "alternative"])
def test_duplicate_assertions_are_rejected(which):
    if which == "requirement":
        result = assess(
            requirements=(
                req("source_binding"),
                req("source_binding"),
                req("authorized_scope"),
            )
        )
    else:
        result = assess(
            alternatives=(
                alt("wrong_resource_or_tenant"),
                alt("wrong_resource_or_tenant"),
            )
        )
    assert result.status == "UNSUPPORTED"
    assert "DUPLICATE_ASSERTION" in result.diagnostics
    assert result.supporting_evidence == ()


@pytest.mark.parametrize("which", ["requirement", "alternative"])
def test_assertion_outside_declared_spec_is_rejected(which):
    if which == "requirement":
        result = assess(
            requirements=(
                req("source_binding"),
                req("authorized_scope"),
                req("delegation_absent"),
            )
        )
    else:
        result = assess(
            alternatives=(
                alt("wrong_resource_or_tenant"),
                alt("authorized_owner"),
            )
        )
    assert result.status == "UNSUPPORTED"
    assert "ASSERTION_OUTSIDE_SPEC" in result.diagnostics


@pytest.mark.parametrize(
    "spec,diagnostic",
    [
        (make_spec(requirements=()), "EMPTY_REQUIREMENTS"),
        (make_spec(alternatives=()), "EMPTY_ALTERNATIVES"),
        (
            make_spec(requirements=("source_binding", "source_binding")),
            "UNSUPPORTED_RULE_SPEC",
        ),
        (
            make_spec(
                alternatives=("wrong_resource_or_tenant", "wrong_resource_or_tenant")
            ),
            "UNSUPPORTED_RULE_SPEC",
        ),
    ],
)
def test_empty_or_ambiguous_spec_never_becomes_ready(spec, diagnostic):
    result = assess(spec=spec)
    assert result.status == "UNSUPPORTED"
    assert diagnostic in result.diagnostics
    assert result.supporting_evidence == ()


def test_exhaustive_requirement_alternative_truth_table():
    from itertools import product

    requirement_states = (
        "satisfied",
        "unsatisfied",
        "unknown",
        "conflicting",
        "missing",
    )
    alternative_states = (
        "excluded",
        "established",
        "possible",
        "unknown",
        "conflicting",
        "missing",
    )
    for requirement_state, alternative_state in product(
        requirement_states, alternative_states
    ):
        requirement_assertions = (
            ()
            if requirement_state == "missing"
            else (
                req(
                    "source_binding",
                    requirement_state,
                    refs=()
                    if requirement_state in ("unknown", "conflicting")
                    else ("5",),
                ),
                req("authorized_scope", refs=("7",)),
            )
        )
        alternative_assertions = (
            ()
            if alternative_state == "missing"
            else (
                alt(
                    "wrong_resource_or_tenant",
                    alternative_state,
                    refs=()
                    if alternative_state in ("unknown", "conflicting")
                    else ("6",),
                ),
            )
        )
        unresolved = requirement_state in (
            "unknown",
            "conflicting",
        ) or alternative_state in ("possible", "unknown", "conflicting", "missing")
        blocked = (
            requirement_state in ("unsatisfied", "missing")
            or alternative_state == "established"
        )
        expected = (
            "UNKNOWN"
            if unresolved
            else "NOT_READY"
            if blocked
            else "READY_FOR_NATIVE_REVIEW"
        )
        result = assess(
            requirements=requirement_assertions,
            alternatives=alternative_assertions,
        )
        assert result.status == expected, (requirement_state, alternative_state, result)


def test_unknown_precedence_over_a_known_blocker():
    result = assess(
        requirements=(
            req("source_binding", "unsatisfied"),
            req("authorized_scope"),
        ),
        alternatives=(alt("wrong_resource_or_tenant", "possible"),),
    )
    assert result.status == "UNKNOWN"


def test_missing_requirement_with_all_alternatives_excluded_is_not_ready():
    result = assess(requirements=(req("source_binding"),))
    assert result.status == "NOT_READY"
    assert result.missing_requirements == ("authorized_scope",)


def test_deterministic_output_independent_of_assertion_input_order():
    spec = make_spec(
        requirements=("source_binding", "authorized_scope", "subject_binding"),
        alternatives=("wrong_resource_or_tenant", "permitted_delegation"),
    )
    reqs = (req("source_binding"), req("authorized_scope"), req("subject_binding"))
    alts = (alt("wrong_resource_or_tenant"), alt("permitted_delegation"))
    first = assess(spec=spec, requirements=reqs, alternatives=alts)
    second = assess(
        spec=spec,
        requirements=tuple(reversed(reqs)),
        alternatives=tuple(reversed(alts)),
    )
    assert first == second


def test_unknown_native_rule_id_is_unsupported():
    result = assess(spec=make_spec())
    assert result.status == "READY_FOR_NATIVE_REVIEW"
    unsupported = assess(
        spec=RuleEvidenceSpec(
            rule_id="local.unregistered.v1",
            revision=1,
            descriptor_digest=digest("b"),
            requirements=("source_binding",),
            alternatives=("wrong_resource_or_tenant",),
        ),
        requirements=(req("source_binding"),),
    )
    assert unsupported.status == "UNSUPPORTED"
    assert "UNSUPPORTED_RULE_SPEC" in unsupported.diagnostics


def test_rule_identity_and_binding_are_preserved_exactly():
    result = assess()
    assert result.rule_id == "I01.owner-only-read.v1"
    assert result.revision == 2
    assert result.descriptor_digest == digest("a")
    assert result.binding == BINDING


def test_verified_assertions_require_evidence_ids():
    with pytest.raises(ValidationError):
        req("source_binding", refs=())
    with pytest.raises(ValidationError):
        alt("wrong_resource_or_tenant", "excluded", refs=())


def test_duplicate_evidence_ids_are_rejected():
    with pytest.raises(ValidationError):
        req("source_binding", refs=("5", "5"))
    with pytest.raises(ValidationError):
        alt("wrong_resource_or_tenant", refs=("6", "6"))


def test_unknown_vocabulary_is_rejected_at_typed_boundary():
    with pytest.raises(ValidationError):
        RequirementAssertion(
            requirement="arbitrary_predicate",
            state="satisfied",
            binding=BINDING,
            evidence_ids=(digest("5"),),
        )
    with pytest.raises(ValidationError):
        AlternativeAssertion(
            alternative="arbitrary_predicate",
            state="excluded",
            binding=BINDING,
            evidence_ids=(digest("6"),),
        )


def test_raw_evidence_values_cannot_be_carried_by_typed_models():
    with pytest.raises(ValidationError):
        RequirementAssertion(
            requirement="source_binding",
            state="satisfied",
            binding=BINDING,
            evidence_ids=("secret-value",),
        )


def test_wrong_input_type_fails_with_fixed_error():
    with pytest.raises(RuleEvidenceError, match="^invalid_input$"):
        evaluate_rule_evidence({"rule_id": "I01.owner-only-read.v1"})


@pytest.mark.parametrize(
    "field,value",
    [
        ("rule_id", object()),
        ("descriptor_digest", object()),
        ("revision", True),
        ("requirements", ["source_binding", "authorized_scope"]),
    ],
)
def test_model_construct_invalid_scalar_or_collection_is_fixed_invalid_input(
    field, value
):
    values = {
        "rule_id": "I01.owner-only-read.v1",
        "revision": 2,
        "descriptor_digest": digest("a"),
        "requirements": ("source_binding", "authorized_scope"),
        "alternatives": ("wrong_resource_or_tenant",),
        "post_readiness_gates": ("explicit_analyst_assessment",),
    }
    values[field] = value
    spec = RuleEvidenceSpec.model_construct(**values)
    request = RuleEvidenceInput.model_construct(
        spec=spec,
        binding=BINDING,
        requirement_assertions=(req("source_binding"), req("authorized_scope")),
        alternative_assertions=(alt("wrong_resource_or_tenant"),),
    )
    with pytest.raises(RuleEvidenceError, match="^invalid_input$") as exc:
        evaluate_rule_evidence(request)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_model_construct_overlong_post_readiness_gates_is_fixed_invalid_input():
    spec = RuleEvidenceSpec.model_construct(
        rule_id="I01.owner-only-read.v1",
        revision=2,
        descriptor_digest=digest("a"),
        requirements=("source_binding", "authorized_scope"),
        alternatives=("wrong_resource_or_tenant",),
        post_readiness_gates=("explicit_analyst_assessment",) * (MAX_REQUIREMENTS + 1),
    )
    request = RuleEvidenceInput.model_construct(
        spec=spec,
        binding=BINDING,
        requirement_assertions=(req("source_binding"), req("authorized_scope")),
        alternative_assertions=(alt("wrong_resource_or_tenant"),),
    )
    with pytest.raises(RuleEvidenceError, match="^invalid_input$") as exc:
        evaluate_rule_evidence(request)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_model_construct_malformed_assertion_is_rejected_without_echoing_input():
    malformed = RequirementAssertion.model_construct(
        requirement="secret-untrusted-value",
        state="satisfied",
        binding=BINDING,
        evidence_ids=(digest("5"),),
    )
    request = RuleEvidenceInput.model_construct(
        spec=make_spec(),
        binding=BINDING,
        requirement_assertions=(malformed, req("authorized_scope")),
        alternative_assertions=(alt("wrong_resource_or_tenant"),),
    )
    with pytest.raises(RuleEvidenceError, match="^invalid_input$") as exc:
        evaluate_rule_evidence(request)
    assert "secret-untrusted-value" not in str(exc.value)
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None


def test_model_construct_requirement_limit_returns_unsupported():
    spec = RuleEvidenceSpec.model_construct(
        rule_id="I01.owner-only-read.v1",
        revision=2,
        descriptor_digest=digest("a"),
        requirements=("source_binding",) * (MAX_REQUIREMENTS + 1),
        alternatives=("wrong_resource_or_tenant",),
        post_readiness_gates=("explicit_analyst_assessment",),
    )
    request = RuleEvidenceInput.model_construct(
        spec=spec,
        binding=BINDING,
        requirement_assertions=(),
        alternative_assertions=(),
    )
    result = evaluate_rule_evidence(request)
    assert result.status == "UNSUPPORTED"
    assert result.diagnostics == ("LIMIT_REACHED",)
    assert result.supporting_evidence == ()
    assert result.blocking_evidence == ()
    assert result.unresolved_evidence == ()


def test_model_construct_evidence_reference_limit_returns_unsupported():
    refs = tuple(
        hashlib.sha256(str(index).encode("ascii")).hexdigest() for index in range(33)
    )
    oversized = RequirementAssertion.model_construct(
        requirement="source_binding",
        state="satisfied",
        binding=BINDING,
        evidence_ids=refs,
    )
    request = RuleEvidenceInput.model_construct(
        spec=make_spec(),
        binding=BINDING,
        requirement_assertions=(oversized, req("authorized_scope")),
        alternative_assertions=(alt("wrong_resource_or_tenant"),),
    )
    result = evaluate_rule_evidence(request)
    assert result.status == "UNSUPPORTED"
    assert result.diagnostics == ("LIMIT_REACHED",)
    assert result.supporting_evidence == ()
    assert result.finding_created is False
    assert result.dispatch_enabled is False


@pytest.mark.parametrize(
    "result",
    [
        assess(),
        assess(requirements=(req("source_binding"),)),
        assess(alternatives=(alt("wrong_resource_or_tenant", "possible"),)),
        assess(
            requirements=(
                req("source_binding"),
                req("source_binding"),
                req("authorized_scope"),
            )
        ),
    ],
)
def test_no_status_creates_finding_or_enables_dispatch(result):
    assert result.finding_created is False
    assert result.dispatch_enabled is False


def test_pure_algorithm_does_not_call_io_or_native_decision_engines(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("side effect is forbidden")

    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    result = assess()
    assert result.status == "READY_FOR_NATIVE_REVIEW"
    assert result.finding_created is False
    assert result.dispatch_enabled is False
