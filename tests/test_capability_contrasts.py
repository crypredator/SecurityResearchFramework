"""Independent tests of explicit operation/property assertion contrasts."""

from dataclasses import replace

import pytest
from pydantic import ValidationError
from test_cross_evidence_review import session_for
from test_response_identity_contrasts import build, row

from srf.analyzers import build_research_review
from srf.analyzers.capability_contrasts import CapabilityReport
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.gui.policy_review_view import policy_rows

CAP = {"role": "reader", "can_publish": False, "can_list": True}
OP = {"operation": "publish", "enabled": True}
PROPERTY = {
    "resource_type": "fixture_document",
    "resource_id": 53,
    "property_permissions": {"private_note": False, "title": True, "cost": False},
}
OBJECT = {
    "resource_type": "fixture_document",
    "id": 53,
    "title": "Synthetic",
    "private_note": "SYNTHETIC_ANNOTATION",
    "cost": 0,
}


def report(*entries):
    return build(*entries)[2].inventory.capabilities


def test_function_explicit_mapping_and_exact_pair(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, review = build(row(CAP, 0), row(OP, 1, "/data/entry"))
    r = review.inventory.capabilities
    (q,) = r.questions
    assert q.kind == "function_policy"
    assert q.relation == "false_capability_enabled_operation"
    assert q.field_pairs == ((1, 0),)
    assert q.anchor_occurrence_id == source.exchanges[0].occurrence_id
    assert q.anchor_response_id == source.exchanges[0].messages[1].core.id
    assert q.target_occurrence_id == source.exchanges[1].occurrence_id
    assert q.target_response_id == source.exchanges[1].messages[1].core.id
    assert q.state == "REVIEW_ONLY" and q.rule_applicability == "UNKNOWN"
    assert "operation_description_not_execution" in q.unassessed_alternatives
    assert (
        not r.finding_created
        and not r.authorization_verified
        and not r.dispatch_enabled
    )
    assert not r.applicability_verified and not r.evidence_provenance_verified
    assert not r.independent_corroboration_verified and not source.case.findings
    assert review == build_research_review(source, **args)
    assert "can_publish" not in review.model_dump_json() + repr(review)
    groups = [g for g in project_cross_evidence(review) if q.id in g.contrast_ids]
    assert len(groups) == 1
    assert groups[0].occurrence_ids == tuple(
        sorted(e.occurrence_id for e in source.exchanges)
    )
    assert "capability_contrast:function_policy" in groups[0].labels
    assert not groups[0].signal_ids
    assert (
        dict(
            (p, labels)
            for p, _, labels, _ in policy_rows(session_for(source, args, review))
        )[1]
        == "function_policy"
    )


@pytest.mark.parametrize(
    "target",
    [
        {"operation": "list", "enabled": True},
        {"operation": "publish_all", "enabled": True},
        {"operation": "Publish", "enabled": True},
        {"operation": "publish", "enabled": False},
        {"operation": "publish", "enabled": 1},
        {"operation": "publish", "enabled": "true"},
        {"enabled": True},
        {"operation": ["publish"], "enabled": True},
        {"operation": "publish", "enabled": True, "role": "owner"},
        {"operation": "publish", "enabled": True, "error": "denied"},
        {"operation": "publish", "enabled": True, "success": False},
        {"operation": "publish", "enabled": True, "ok": "yes"},
    ],
)
def test_function_negative_controls(target):
    assert not report(row(CAP, 0), row(target, 1)).questions


def test_role_and_path_alone_are_not_policy():
    assert not report(row({"role": "member"}, 0), row(OP, 1, "/admin/manage")).questions
    assert not report(
        row({"role": "member", "can_view_internal": False}, 0),
        row({"internal_note": "Synthetic"}, 1),
    ).questions


@pytest.mark.parametrize(
    "anchor",
    [
        CAP | {"can_publish": "false"},
        CAP | {"can_publish": 0},
        CAP | {"role": True},
        CAP | {"can_": False},
        CAP | {"operation": "publish"},
        CAP | {"can_" + str(i): False for i in range(65)},
    ],
)
def test_invalid_capability_contract_abstains(anchor):
    r = report(row(anchor, 0), row(OP, 1))
    assert r.invalid_anchors == 1 and r.incomplete and not r.questions


def test_conflicting_and_repeated_contracts():
    r = report(row(CAP, 0), row(OP, 1), row(CAP | {"can_publish": True}, 2))
    assert r.ambiguous_groups == 1 and not r.questions
    source, _, review = build(row(CAP, 0), row(CAP, 1), row(OP, 2))
    (q,) = review.inventory.capabilities.questions
    assert q.anchor_occurrence_id == source.exchanges[0].occurrence_id


def test_property_exact_typed_resource_and_ordinal_binding():
    source, args, review = build(row(PROPERTY, 0), row(OBJECT, 1))
    (q,) = review.inventory.capabilities.questions
    assert q.kind == "property_policy"
    assert q.relation == "false_property_visibility_present"
    assert q.field_pairs == ((0, 3), (2, 4))
    assert q.anchor_response_id == source.exchanges[0].messages[1].core.id
    assert q.target_response_id == source.exchanges[1].messages[1].core.id
    out = review.model_dump_json() + repr(review)
    for marker in ("SYNTHETIC_ANNOTATION", "fixture_document", "private_note"):
        assert marker not in out
    labels = dict(
        (p, labels)
        for p, _, labels, _ in policy_rows(session_for(source, args, review))
    )
    assert labels[1] == "property_policy"


@pytest.mark.parametrize(
    "target",
    [
        OBJECT | {"id": 54},
        OBJECT | {"id": "53"},
        OBJECT | {"resource_type": "fixture_other"},
        OBJECT | {"resource_type": None},
        OBJECT | {"resource_id": 53},
        {"resource_type": "fixture_document", "id": 53, "title": "Synthetic"},
        OBJECT | {"private_note": None, "cost": None},
        OBJECT | {"private_note": "", "cost": []},
        OBJECT | {"private_note": {}, "cost": []},
        {
            "resource_type": "fixture_document",
            "id": 53,
            "nested": {"private_note": "Synthetic"},
        },
    ],
)
def test_property_no_unbound_or_empty_disclosure(target):
    assert not report(row(PROPERTY, 0), row(target, 1)).questions


@pytest.mark.parametrize(
    "permissions",
    [
        {"private_note": "false"},
        {"private_note": 0},
        {"id": False},
        [],
        {},
        {"field" + str(i): False for i in range(65)},
    ],
)
def test_invalid_property_map(permissions):
    r = report(row(PROPERTY | {"property_permissions": permissions}, 0), row(OBJECT, 1))
    assert r.invalid_anchors == 1 and r.incomplete and not r.questions


def test_conflicting_property_maps_and_unknown_resource():
    assert not report(
        row(PROPERTY, 0),
        row(OBJECT, 1),
        row(PROPERTY | {"property_permissions": {"private_note": True}}, 2),
    ).questions
    assert not report(
        row(PROPERTY, 0), row(OBJECT, 1), row(PROPERTY | {"resource_id": None}, 2)
    ).questions
    r = report(
        row(PROPERTY, 0),
        row(OBJECT, 1),
        row(
            PROPERTY
            | {"resource_id": 54, "property_permissions": {"private_note": True}},
            2,
        ),
    )
    assert len(r.questions) == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"status": 403},
        {"status": 404},
        {"method": "POST"},
        {"redirect": "https://example.invalid/else"},
        {"host": "outside.invalid"},
        {"include_text": False},
        {"mime": "text/plain"},
    ],
)
def test_transport_scope_and_representation(kwargs):
    assert not report(row(CAP, 0), row(OP, 1, **kwargs)).questions


def test_context_temporal_and_semantic_gates():
    assert not report(row(CAP, 1), row(OP, 0)).questions
    assert not report(row(CAP, 0), row(OP, 0)).questions
    assert not report(row(CAP | {"ok": False}, 0), row(OP, 1)).questions
    a, b = row(CAP, 0), row(OP, 1)
    a["request"]["headers"].append({"name": "X-Context", "value": "fixture-a"})
    b["request"]["headers"].append({"name": "X-Context", "value": "fixture-b"})
    assert not report(a, b).questions
    b["request"]["headers"][-1]["value"] = "fixture-a"
    assert len(report(a, b).questions) == 1


def test_model_and_cross_report_guards():
    source, args, review = build(row(CAP, 0), row(OP, 1))
    r = review.inventory.capabilities
    q = r.questions[0]
    for updates in (
        {"state": "CONFIRMED"},
        {"relation": "false_property_visibility_present"},
        {"field_pairs": ((0, 0), (1, 1))},
        {"id": "f" * 64},
        {"target_occurrence_id": q.anchor_occurrence_id},
    ):
        with pytest.raises(ValidationError):
            CapabilityReport(
                **(dict(r) | {"questions": (q.model_copy(update=updates),)})
            )
    for changes in (
        {"authorization_verified": 0},
        {"questions": (q, q)},
        {"scope_gap": True},
    ):
        with pytest.raises(ValidationError):
            CapabilityReport(**(dict(r) | changes))
    changed = CapabilityReport(
        **(
            dict(r)
            | {"questions": (q.model_copy(update={"anchor_response_id": "f" * 64}),)}
        )
    )
    inv = type(review.inventory)(**(dict(review.inventory) | {"capabilities": changed}))
    with pytest.raises(ValidationError, match="invalid_contrast_membership"):
        type(review)(**(dict(review) | {"inventory": inv}))
    with pytest.raises(ValueError, match="invalid_contrast_membership"):
        policy_rows(replace(session_for(source, args, review), inventory_review=inv))


def test_frozen_v9_gain_and_prior_preservation():
    from scripts.evaluate_capability_contrasts_v9 import run
    from scripts.evaluate_response_identity_v9 import run as run_h7

    result = run()
    old = run_h7()
    assert result["metrics"]["before"] == old["metrics"]["after"]
    assert result["metrics"]["after"] == {
        "exact_positive_questions": 4,
        "positive_targets_marked": 4,
        "negative_targets_marked": 0,
        "all_marked": 6,
        "background_marked": 2,
    }
    assert result["contrast_count"] == result["pair_count"] == 1
    extra = [r for r in result["results"] if r["contrast_count"]]
    assert len(extra) == 1
    assert (extra[0]["family"], extra[0]["variant"]) == ("function", "faulty")
    assert extra[0]["pairs"] == [(1, 2)]


def test_mixed_contract_and_reused_message_rejected():
    # A mixed capability/property anchor is not an unambiguous contract.
    mixed = PROPERTY | CAP
    result = report(row(mixed, 0), row(OP, 1), row(OBJECT, 2))
    assert result.invalid_anchors == 1 and not result.questions
    r = report(row(CAP, 0), row(OP, 1), row(OP, 2))
    q1, q2 = r.questions
    q2 = q2.model_copy(update={"target_response_id": q1.target_response_id})
    with pytest.raises(ValidationError, match="invalid_capability_binding"):
        CapabilityReport(**(dict(r) | {"questions": (q1, q2)}))


def test_property_same_name_is_not_same_resource():
    source, args, review = build(row(PROPERTY, 0), row(OBJECT, 1))
    other, _, foreign = build(
        row(PROPERTY | {"resource_id": 99}, 0), row(OBJECT | {"id": 99}, 1)
    )
    assert foreign.inventory.capabilities.questions
    with pytest.raises(ValidationError, match="invalid_inventory_binding"):
        type(review.inventory)(
            **(
                dict(review.inventory)
                | {
                    "capabilities": foreign.inventory.capabilities,
                }
            )
        )
    assert not source.case.findings and not other.case.findings
