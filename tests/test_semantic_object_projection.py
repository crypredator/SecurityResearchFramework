"""Independent tests of explicit structural projection and permission maps."""

import pytest
from pydantic import ValidationError
from test_capability_contrasts import OBJECT, PROPERTY
from test_response_identity_contrasts import ANCHOR, TARGET, build, row

from srf.analyzers import build_research_review
from srf.analyzers.capability_contrasts import CapabilityReport
from srf.analyzers.response_identity_contrasts import ResponseIdentityReport
from srf.analyzers.semantic_object_projection import project_object, resolve_object


def test_exact_object_ordinal_path_and_no_mutation():
    leaf = {"sample": 1}
    raw = {"success": True, "data": {"result": {"ok": True, "payload": leaf}}}
    obj = project_object(raw, lambda _: True)
    assert obj.root is leaf and obj.path == (1, 0, 1)
    assert resolve_object(raw, obj.path) is leaf
    assert raw["data"]["result"]["payload"] is leaf
    assert "sample" not in repr(obj)
    for path in ((True,), (-1,), (2,), (0,), (1, 1), [1], (0,) * 17):
        assert resolve_object(raw, path) is None


@pytest.mark.parametrize(
    "root",
    [
        {"data": {"id": 1}, "result": {"id": 2}},
        {"data": {"id": 1}, "metadata": {"source": "other"}},
        {"data": [{"id": 1}]},
        {"data": "text"},
        {"directory": {"id": 1}},
    ],
)
def test_no_arbitrary_flattening(root):
    obj = project_object(root, lambda _: True)
    assert obj.root is root and obj.path == ()


def test_projection_bounds_and_application_gate():
    root = {}
    for _ in range(17):
        root = {"data": root}
    assert project_object(root, lambda _: True) is None
    assert project_object([], lambda _: True) is None
    assert (
        project_object({"data": {"ok": False}}, lambda r: r.get("ok") is not False)
        is None
    )


def test_nested_identity_contrast_has_exact_locator():
    a = {"ok": True, "data": {"payload": ANCHOR}}
    b = {"result": TARGET}
    source, args, review = build(row(a, 0), row(b, 1))
    report = review.inventory.response_identity
    assert len(report.questions) == 2
    for q in report.questions:
        assert q.anchor_object_path == (1, 0)
        assert q.target_object_path == (0,)
        assert q.anchor_response_id == source.exchanges[0].messages[1].core.id
        assert q.target_response_id == source.exchanges[1].messages[1].core.id
        assert resolve_object(a, q.anchor_object_path) is ANCHOR
        assert resolve_object(b, q.target_object_path) is TARGET
        assert q.rule_applicability == "UNKNOWN"
    assert review == build_research_review(source, **args)
    assert not source.case.findings
    out = review.model_dump_json() + repr(review)
    assert all(
        v not in out for v in ("SELF_FIXTURE", "OTHER_FIXTURE", "OTHER_TEAM_FIXTURE")
    )
    q = report.questions[0]
    for path in ((), (0,), (True,), (2048,), (0,) * 17):
        changed = q.model_copy(update={"anchor_object_path": path})
        with pytest.raises(ValidationError):
            ResponseIdentityReport(**(dict(report) | {"questions": (changed,)}))


@pytest.mark.parametrize(
    "target",
    [
        {"ok": False, "data": TARGET},
        {"ok": True, "data": TARGET | {"success": False}},
        {"result": {"error": "denied", "payload": TARGET}},
        {"data": TARGET, "result": TARGET},
        {"data": [TARGET]},
        {"unrelated": TARGET},
        {"data": TARGET, "meta": {"ok": True}},
        {"data": {"owner_id": "OTHER_FIXTURE"}, "id": 29},
    ],
)
def test_nested_failure_or_ambiguity_abstains(target):
    _, _, review = build(row(ANCHOR, 0), row(target, 1))
    assert not review.inventory.response_identity.questions


def test_explicit_permission_map_no_role_inference():
    a = {"success": True, "data": {"permissions": {"read": True, "export": False}}}
    b = {"payload": {"operation": "export", "enabled": True}}
    source, _, review = build(row(a, 0), row(b, 1))
    report = review.inventory.capabilities
    (q,) = report.questions
    assert q.kind == "function_policy"
    assert q.relation == "false_permission_enabled_operation"
    assert q.anchor_object_path == (1,) and q.target_object_path == (0,)
    assert q.field_pairs == ((1, 0),)
    assert q.anchor_response_id == source.exchanges[0].messages[1].core.id
    assert q.target_response_id == source.exchanges[1].messages[1].core.id
    assert resolve_object(a, q.anchor_object_path)["permissions"]["export"] is False
    assert not report.authorization_verified and not report.applicability_verified
    assert not report.dispatch_enabled and not report.finding_created
    assert "export" not in report.model_dump_json() + repr(report)
    for changes in (
        {"anchor_object_path": ()},
        {"relation": "false_capability_enabled_operation"},
    ):
        with pytest.raises(ValidationError):
            CapabilityReport(
                **(dict(report) | {"questions": (q.model_copy(update=changes),)})
            )


@pytest.mark.parametrize(
    "anchor,target",
    [
        ({"permissions": {"export": True}}, {"operation": "export", "enabled": True}),
        (
            {"permissions": {"export": "false"}},
            {"operation": "export", "enabled": True},
        ),
        (
            {"permissions": {"export": False}},
            {"operation": "export_all", "enabled": True},
        ),
        ({"permissions": {"export": False}}, {"operation": "export", "enabled": False}),
        (
            {"permissions": {"export": False}},
            {"operation": "export", "enabled": True, "role": "reader"},
        ),
        (
            {"permissions": {"export": False}, "role": "owner"},
            {"operation": "export", "enabled": True, "role": "reader"},
        ),
        (
            {"permissions": {"export": False}, "resource_id": 1},
            {"operation": "export", "enabled": True},
        ),
        (
            {"permissions": {"fields": {"export": False}}},
            {"operation": "export", "enabled": True},
        ),
        (
            {"permissions": {"export": False}, "role": "reader", "can_export": False},
            {"operation": "export", "enabled": True},
        ),
    ],
)
def test_permission_map_negative_controls(anchor, target):
    _, _, review = build(row(anchor, 0), row(target, 1))
    assert not review.inventory.capabilities.questions


def test_conflicting_permission_maps_and_legacy_contract():
    anchor = {"permissions": {"export": False}, "role": "reader"}
    target = {"operation": "export", "enabled": True}
    for other in (
        {"permissions": {"export": True}, "role": "reader"},
        {"role": "reader", "can_export": True},
        {"permissions": {"export": None}, "role": "reader"},
    ):
        _, _, review = build(row(anchor, 0), row(target, 1), row(other, 2))
        assert not review.inventory.capabilities.questions
    _, _, review = build(
        row(anchor, 0), row(target, 1), row({"role": "reader", "can_export": False}, 2)
    )
    assert len(review.inventory.capabilities.questions) == 1


def test_nested_property_contract_and_no_cross_resource_guess():
    _, _, review = build(row({"data": PROPERTY}, 0), row({"result": OBJECT}, 1))
    (q,) = review.inventory.capabilities.questions
    assert q.kind == "property_policy"
    assert q.anchor_object_path == q.target_object_path == (0,)
    assert q.field_pairs == ((0, 3), (2, 4))
    _, _, review = build(
        row({"data": PROPERTY}, 0), row({"result": OBJECT | {"id": 54}}, 1)
    )
    assert not review.inventory.capabilities.questions


def test_nested_projection_does_not_change_raw_business_snapshots():
    import json

    from test_business_invariant_review import build as build_business
    from test_business_invariant_review import repeated

    entries = repeated()
    for i in (0, 2, 4):
        content = entries[i]["response"]["content"]
        content["text"] = json.dumps({"data": json.loads(content["text"])})
        content["size"] = len(content["text"].encode())
        entries[i]["response"]["bodySize"] = content["size"]
    _, _, review = build_business(entries)
    assert not review.inventory.invariants.questions
