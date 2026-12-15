"""Independent H13d tests: numeric type is not an accepted semantic domain."""

import hashlib
import json
from copy import deepcopy

import pytest
from pydantic import ValidationError

from scripts import benchmark_conditional_reasoning_v11 as v11
from srf.engines import (
    AcceptedContext,
    evaluate_guided,
    prepare_verification,
    reason_over_question_rule,
    review_question_rule_bindings,
)
from srf.engines._decision_models import OwnerDocument
from srf.engines.guided_verification import _read_configuration, _rule
from srf.engines.policy_premise_models import PolicyPremiseInput, PremiseValue
from srf.engines.policy_premise_reasoning import analyze_policy_premises


def numeric_profile(name, value=91):
    corpus = v11.load_corpus()
    profile = deepcopy(corpus["profiles"][name])
    profile["entries"][profile["target"]]["body"]["id"] = value
    profile["policy"]["resource_id"] = value
    if name == "property":
        profile["entries"][0]["body"]["resource_id"] = value
    return corpus["host"], profile


def prepared(name="property", value=91):
    host, profile = numeric_profile(name, value)
    source, args = v11._prepare(host, profile)
    return source, args, profile, v11._document(source, host, profile)


def invoke(source, profile, scenario):
    return evaluate_guided(
        source,
        rule=profile["rule"],
        positions=(profile["target"],),
        member_ordinals=tuple(profile["ordinals"]),
        context_bytes=scenario.context_bytes,
        accepted_context=scenario.accepted_context,
    )


@pytest.mark.parametrize("name", ["owner", "operation", "property", "credential"])
def test_all_four_read_rules_require_explicit_domain(name, monkeypatch):
    monkeypatch.setattr("socket.socket", v11._offline)
    monkeypatch.setattr("socket.getaddrinfo", v11._offline)
    source, args, profile, doc = prepared(name)
    before = source.case.model_dump()
    for override in ({}, {"resource_numeric_domain": "unspecified"}):
        result = invoke(source, profile, v11._scenario(source, doc, override))
        assert (
            result.status == "inconclusive" and result.diagnostic == "coverage_missing"
        )
    accepted = {"resource_numeric_domain": "sequence_number"}
    positive = invoke(source, profile, v11._scenario(source, doc, accepted))
    assert positive.status == "evidence_satisfied", positive.diagnostic
    assert positive.confirmed_count == 0
    authorized = (
        {"effective_subject": "account-alpha"}
        if name in ("owner", "credential")
        else {"effective_role": "manager"}
    )
    negative = invoke(
        source, profile, v11._scenario(source, doc, accepted | authorized)
    )
    assert negative.status == "refuted"
    assert negative.case is None
    assert source.case.model_dump() == before and not source.case.findings
    plan = prepare_verification(
        source, rule=profile["rule"], positions=(profile["target"],)
    )
    assert json.loads(plan.draft_bytes)["resource_numeric_domain"] == "unspecified"
    assert "resource_numeric_domain" not in plan.missing_fields


@pytest.mark.parametrize("name", ["owner", "operation", "property", "credential"])
def test_direct_native_mapping_cannot_supply_missing_semantic_authority(
    name, monkeypatch
):
    source, _, profile, doc = prepared(name)
    spec = _rule(profile["rule"])
    explicit = doc | {"resource_numeric_domain": "sequence_number"}
    config = _read_configuration(
        spec.document.model_validate(explicit), spec, tuple(profile["ordinals"])
    )
    assert config["policy"].mappings[0].numeric_domain == "sequence_number"
    legacy = v11._scenario(source, doc, {})

    def forbidden(*args, **kwargs):
        pytest.fail("unattested numeric identity reached source coverage")

    monkeypatch.setattr("srf.engines.evidence_decision.CoverageContext", forbidden)
    result = spec.evaluate(
        source,
        **config,
        context_bytes=legacy.context_bytes,
        accepted_context=legacy.accepted_context,
    )
    assert result.status == "inconclusive" and result.diagnostic == "coverage_missing"
    assert result.case is None


@pytest.mark.parametrize("value", [-1, 100_000_000, 4111111111111111])
def test_numeric_bounds_and_privacy_are_not_bypassed(value):
    source, _, profile, doc = prepared("owner", value)
    result = invoke(
        source,
        profile,
        v11._scenario(source, doc, {"resource_numeric_domain": "sequence_number"}),
    )
    assert result.status == "inconclusive" and result.case is None


@pytest.mark.parametrize("value", ["91", True, 91.0, None])
def test_sequence_declaration_requires_exact_integer(value):
    _, _, _, doc = prepared("owner")
    with pytest.raises(ValidationError):
        OwnerDocument.model_validate(
            doc | {"resource_id": value, "resource_numeric_domain": "sequence_number"}
        )


@pytest.mark.parametrize(
    "domain", ["quantity", "signed_delta", "SEQUENCE_NUMBER", True, None, {}]
)
def test_invalid_semantic_domains_are_rejected(domain):
    _, _, _, doc = prepared("owner")
    with pytest.raises(ValidationError):
        OwnerDocument.model_validate(doc | {"resource_numeric_domain": domain})


def test_context_digest_binds_new_domain_and_locator():
    source, _, profile, doc = prepared()
    scenario = v11._scenario(
        source, doc, {"resource_numeric_domain": "sequence_number"}
    )
    raw = json.dumps(doc).encode()
    forged = AcceptedContext(
        case=source.case.case,
        document_digest=hashlib.sha256(raw).hexdigest(),
        authority="accepted_fixture_owner",
    )
    result = invoke(
        source, profile, scenario.model_copy(update={"accepted_context": forged})
    )
    assert (
        result.status == "context_required"
        and result.diagnostic == "context_unaccepted"
    )
    wrong = v11._scenario(
        source, doc, {"resource_numeric_domain": "sequence_number", "resource_id": 92}
    )
    assert invoke(source, profile, wrong).status == "inconclusive"
    invalid = evaluate_guided(
        source,
        rule=profile["rule"],
        positions=(profile["target"],),
        member_ordinals=(2, 3),
        context_bytes=scenario.context_bytes,
        accepted_context=scenario.accepted_context,
    )
    assert invalid.status == "inconclusive"


def test_question_locator_metadata_and_domain_comparison():
    source, args, profile, doc = prepared()
    before = source.case.model_dump()
    report = review_question_rule_bindings(source, **args)
    q, b = v11._select(report, profile["family"], profile["kind"])
    assert b.root_locator_status == "AVAILABLE"
    assert b.integer_root_ordinals == (1,)
    assert not report.semantic_equivalence_verified
    scenarios = (
        v11._scenario(source, doc, {}),
        v11._scenario(source, doc, {"resource_numeric_domain": "sequence_number"}),
    )
    result = reason_over_question_rule(
        source,
        **args,
        question_id=q.question_id,
        rule_id=b.rule_id,
        member_ordinals=(1, 3),
        scenarios=scenarios,
    )
    assert result.resource_locator_type == "integer"
    assert result.explicit_numeric_domain_required
    assert result.native.context_reasoning.conclusion == "UNRESOLVED"
    assert {o.status for o in result.native.context_reasoning.outcomes} == {
        "evidence_satisfied",
        "inconclusive",
    }
    (pair,) = result.native.premise_report.comparisons
    assert pair.changed_fields == ("resource_numeric_domain",)
    assert not pair.causality_verified
    assert not result.native.premise_report.equivalent_context_groups
    assert not result.report.suppression_allowed
    assert all(
        o.status == "UNVERIFIED"
        for q in result.report.obligations.rows
        for o in q.obligations
    )
    assert source.case.model_dump() == before


def test_premise_domain_rejects_bad_label_and_mixed_vectors():
    from test_policy_premise_models import input_for, scenario

    rule = "I01.owner-only-read.v1"
    with pytest.raises(ValidationError):
        PremiseValue(field="resource_numeric_domain", value="quantity")
    a = scenario(rule, "a")
    b = scenario(rule, "b")
    old_a = a.model_copy(
        update={
            "premises": tuple(
                p for p in a.premises if p.field != "resource_numeric_domain"
            )
        }
    )
    old_b = b.model_copy(
        update={
            "premises": tuple(
                p for p in b.premises if p.field != "resource_numeric_domain"
            )
        }
    )
    assert isinstance(input_for(rule, [old_a, old_b]), PolicyPremiseInput)
    legacy = analyze_policy_premises(input_for(rule, [old_a, old_b]))
    assert legacy.equivalent_context_groups
    assert all(
        "resource_numeric_domain" not in r.premise_fields for r in legacy.scenarios
    )
    with pytest.raises(ValidationError):
        input_for(rule, [old_a, b])
    with pytest.raises(ValidationError):
        input_for(
            rule,
            [
                scenario(
                    rule, "c", changes={"resource_numeric_domain": "sequence_number"}
                )
            ],
        )


def test_catalog_inspects_each_related_target_once(monkeypatch):
    from srf.engines import question_rule_binding as module

    source, args, _, _ = prepared("credential")
    original = module._json_body
    seen = []

    def spy(message, *a, **kw):
        seen.append(message.core.id)
        return original(message, *a, **kw)

    monkeypatch.setattr(module, "_json_body", spy)
    report = review_question_rule_bindings(source, **args)
    related = [b for b in report.bindings if b.status == "RELATED_TARGET_ONLY"]
    assert len(related) >= 2
    assert len(seen) == len({b.target_occurrence_id for b in related}) == 1
    assert all(
        b.root_locator_status == "AVAILABLE" and b.integer_root_ordinals == (0,)
        for b in related
    )
    assert all(
        b.root_locator_status == "NOT_INSPECTED" and not b.integer_root_ordinals
        for b in report.bindings
        if b.status == "UNSUPPORTED"
    )


def test_catalog_parse_unavailable_is_not_numeric_absence(monkeypatch):
    from srf.engines import question_rule_binding as module

    source, args, profile, _ = prepared("property")
    monkeypatch.setattr(
        module, "_json_body", lambda *a, **kw: (None, "budget_exhausted", 0)
    )
    report = review_question_rule_bindings(source, **args)
    _, b = v11._select(report, profile["family"], profile["kind"])
    assert b.status == "RELATED_TARGET_ONLY"
    assert b.root_locator_status == "UNAVAILABLE" and not b.integer_root_ordinals
    assert not report.semantic_equivalence_verified


def test_catalog_excludes_boolean_from_integer_locators():
    source, args, profile, _ = prepared("operation")
    report = review_question_rule_bindings(source, **args)
    _, b = v11._select(report, profile["family"], profile["kind"])
    assert b.integer_root_ordinals == (0,)
    assert b.root_locator_status == "AVAILABLE"


def test_explicit_domain_with_wrong_caller_mapping_abstains(monkeypatch):
    source, _, profile, doc = prepared("owner")
    spec = _rule(profile["rule"])
    config = _read_configuration(
        spec.document.model_validate(doc), spec, tuple(profile["ordinals"])
    )
    assert config["policy"].mappings[0].numeric_domain == "quantity"
    accepted = v11._scenario(
        source, doc, {"resource_numeric_domain": "sequence_number"}
    )

    def forbidden(*args, **kwargs):
        pytest.fail("mismatched domain reached source coverage")

    monkeypatch.setattr("srf.engines.evidence_decision.CoverageContext", forbidden)
    result = spec.evaluate(
        source,
        **config,
        context_bytes=accepted.context_bytes,
        accepted_context=accepted.accepted_context,
    )
    assert result.status == "inconclusive" and result.diagnostic == "coverage_missing"


def test_frozen_numeric_extension_and_known_original_baseline():
    from scripts import benchmark_numeric_identity_v11_extension as extension

    report = extension.run()
    assert report["metrics"] == {
        "cases": 13,
        "correct": 13,
        "conclusions": {
            "CONDITIONAL_SUPPORT": 1,
            "CONDITIONAL_REFUTATION": 1,
            "CONTEXT_DEPENDENT": 1,
            "UNRESOLVED": 10,
        },
        "outcomes": {
            "evidence_satisfied": 4,
            "refuted": 2,
            "inconclusive": 8,
            "context_required": 2,
        },
        "visible_captures": 1,
    }
    assert report["base_corpus_digest"] == v11.DIGEST
    assert report["corpus_digest"] == extension.DIGEST


def test_extension_integrity_rejects_modified_file(tmp_path, monkeypatch):
    from scripts import benchmark_numeric_identity_v11_extension as extension

    path = tmp_path / "altered.json"
    path.write_bytes(extension.CORPUS.read_bytes() + b" ")
    monkeypatch.setattr(extension, "CORPUS", path)
    with pytest.raises(ValueError, match="frozen_extension_mismatch"):
        extension.load_corpus()
