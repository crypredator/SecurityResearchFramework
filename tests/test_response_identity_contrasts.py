"""Independent tests of bounded passive response assertion contrasts."""

import json
from dataclasses import replace

import pytest
from pydantic import ValidationError
from test_business_effect_context import capture, setup
from test_cross_evidence_review import session_for

from srf.analyzers import build_research_review
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.analyzers.response_identity_contrasts import ResponseIdentityReport
from srf.gui.policy_review_view import policy_rows
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

ANCHOR = {"user_id": "SELF_FIXTURE", "tenant_id": "TEAM_FIXTURE", "role": "reader"}
TARGET = {"id": 29, "owner_id": "OTHER_FIXTURE", "tenant_id": "OTHER_TEAM_FIXTURE"}


def row(data, second, path="/api/sample", **kw):
    return capture(path, json.dumps(data), second=second, **kw)


def build(*entries):
    source, args = setup(entries)
    return source, args, build_research_review(source, **args)


def report(*entries):
    return build(*entries)[2].inventory.response_identity


def test_new_questions_exact_pair_no_raw_or_authority(monkeypatch):
    def offline(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr("socket.socket", offline)
    monkeypatch.setattr("socket.getaddrinfo", offline)
    source, args, review = build(row(ANCHOR, 0), row(TARGET, 1, "/data/entry"))
    contrasts = review.inventory.response_identity
    assert contrasts.assessed_rows == 2 and contrasts.anchor_rows == 1
    assert [q.kind for q in contrasts.questions] == ["object_policy", "tenant_policy"]
    for q in contrasts.questions:
        assert q.anchor_occurrence_id == source.exchanges[0].occurrence_id
        assert q.target_occurrence_id == source.exchanges[1].occurrence_id
        assert q.anchor_response_id == source.exchanges[0].messages[1].core.id
        assert q.target_response_id == source.exchanges[1].messages[1].core.id
        assert q.context_hint == "no_standard_credential_observed"
        assert q.state == "REVIEW_ONLY" and q.rule_applicability == "UNKNOWN"
        assert "applicable_policy" in q.unverified_premises
        assert "shared_or_delegated_access" in q.unassessed_alternatives
    assert not any(
        getattr(contrasts, f)
        for f in (
            "identity_verified",
            "authorization_verified",
            "finding_created",
            "dispatch_enabled",
            "evidence_provenance_verified",
            "independent_corroboration_verified",
        )
    )
    serialized = review.model_dump_json() + repr(review)
    for value in (
        *ANCHOR.values(),
        "OTHER_FIXTURE",
        "OTHER_TEAM_FIXTURE",
        "/data/entry",
    ):
        assert value not in serialized
    assert not source.case.findings
    assert review == build_research_review(source, **args)
    pairs = [g for g in project_cross_evidence(review) if g.contrast_ids]
    assert len(pairs) == 1
    assert set(pairs[0].contrast_ids) == {q.id for q in contrasts.questions}
    assert pairs[0].occurrence_ids == tuple(
        sorted(e.occurrence_id for e in source.exchanges)
    )
    assert not pairs[0].signal_ids
    session = session_for(source, args, review)
    labels = {p: text for p, _, text, _ in policy_rows(session)}
    assert labels[1] == "object_policy, tenant_policy"


@pytest.mark.parametrize(
    "target",
    [
        {"id": 29, "owner_id": "SELF_FIXTURE", "tenant_id": "TEAM_FIXTURE"},
        {"id": 29, "owner_id": True, "tenant_id": 7},
        {"id": 29, "owner_id": 17, "tenant_id": None},
        {"owner_id": "OTHER_FIXTURE"},
        {"tenant_id": "OTHER_TEAM_FIXTURE", "role": "reader"},
        {"user_id": "other", "tenant_id": "OTHER_TEAM_FIXTURE"},
        {"data": TARGET, "result": TARGET},
        {"id": 29, "owner_id": " "},
        {"id": 29, "owner_id": "x" * 129},
    ],
)
def test_equal_incompatible_or_unsupported_assertions(target):
    assert not report(row(ANCHOR, 0), row(target, 1)).questions


@pytest.mark.parametrize(
    "field,value",
    [
        ("user_id", False),
        ("tenant_id", None),
        ("role", 1),
    ],
)
def test_malformed_anchor_abstains(field, value):
    r = report(row(ANCHOR | {field: value}, 0), row(TARGET, 1))
    assert r.ambiguous_contexts == 1 and r.incomplete and not r.questions


def test_conflicting_anchors_and_duplicate_equivalent_anchor():
    conflict = report(
        row(ANCHOR, 0), row(TARGET, 1), row(ANCHOR | {"role": "administrator"}, 2)
    )
    assert conflict.anchor_rows == 2 and conflict.ambiguous_contexts == 1
    assert not conflict.questions and conflict.incomplete
    source, _, review = build(row(ANCHOR, 0), row(ANCHOR, 1), row(TARGET, 2))
    assert all(
        q.anchor_occurrence_id == source.exchanges[0].occurrence_id
        for q in review.inventory.response_identity.questions
    )
    assert len(review.inventory.response_identity.questions) == 2


@pytest.mark.parametrize(
    "kwargs",
    [
        {"status": 403},
        {"status": 404},
        {"method": "POST"},
        {"redirect": "https://example.invalid/else"},
        {"include_text": False},
        {"mime": "text/plain"},
    ],
)
def test_transport_gates(kwargs):
    assert not report(row(ANCHOR, 0), row(TARGET, 1, **kwargs)).questions


def test_order_overlap_unknown_and_reverse():
    untimed = row(TARGET, 1)
    del untimed["startedDateTime"]
    assert not report(row(ANCHOR, 0), untimed).questions
    assert not report(row(ANCHOR, 0), row(TARGET, 0)).questions
    assert not report(row(ANCHOR, 2), row(TARGET, 1)).questions
    r = report(row(ANCHOR, 0), row(TARGET, 1))
    assert len(r.questions) == 2


def test_exact_visible_headers_and_cookie_context():
    a, b = row(ANCHOR, 0), row(TARGET, 1)
    a["request"]["headers"].append(
        {"name": "Authorization", "value": "Bearer FIXTURE_A"}
    )
    b["request"]["headers"].append(
        {"name": "Authorization", "value": "Bearer FIXTURE_B"}
    )
    assert not report(a, b).questions
    b["request"]["headers"][-1]["value"] = "Bearer FIXTURE_A"
    r = report(a, b)
    assert len(r.questions) == 2
    assert all(q.context_hint == "same_visible_request_metadata" for q in r.questions)
    assert "FIXTURE_A" not in r.model_dump_json() + repr(r)
    b["request"]["headers"].append({"name": "X-Tenant", "value": "OTHER"})
    assert not report(a, b).questions


def test_origin_and_scope_gap():
    a, b = row(ANCHOR, 0), row(TARGET, 1, host="other.invalid")
    source, args = setup([a, b])
    gap = build_research_review(source, **args).inventory.response_identity
    assert gap.scope_gap and gap.incomplete and not gap.questions
    manifest = ScopeManifest(
        program="Fixture",
        source_reference="Local",
        includes=tuple(
            ScopeRule(scheme="https", host=h, methods=("GET",))
            for h in ("example.invalid", "other.invalid")
        ),
    )
    r = build_research_review(
        source,
        manifest=manifest,
        acceptance=accept_import_scope(manifest, source, analyst_accepted=True),
    ).inventory.response_identity
    assert not r.scope_gap and not r.questions


def test_strict_ids_and_cross_report_binding():
    source, args, review = build(row(ANCHOR, 0), row(TARGET, 1))
    r = review.inventory.response_identity
    q = r.questions[0]
    for changes in (
        {"identity_verified": 0},
        {"scope_gap": True},
        {"questions": (q, q)},
        {"questions": (q.model_copy(update={"id": "f" * 64}),)},
    ):
        with pytest.raises(ValidationError):
            ResponseIdentityReport(**(dict(r) | changes))
    q2 = q.model_copy(update={"anchor_response_id": "f" * 64})
    altered = ResponseIdentityReport(**(dict(r) | {"questions": (q2,)}))
    inv = type(review.inventory)(
        **(dict(review.inventory) | {"response_identity": altered})
    )
    with pytest.raises(ValidationError, match="invalid_contrast_membership"):
        type(review)(**(dict(review) | {"inventory": inv}))
    bad_session = replace(session_for(source, args, review), inventory_review=inv)
    with pytest.raises(ValueError, match="invalid_contrast_membership"):
        policy_rows(bad_session)


@pytest.mark.parametrize(
    "extra",
    [
        {"success": False},
        {"ok": False},
        {"error": "denied"},
        {"errors": ["denied"], "success": True},
        {"ok": "yes"},
    ],
)
def test_application_failure_and_ambiguous_flags(extra):
    assert not report(row(ANCHOR, 0), row(TARGET | extra, 1)).questions
    assert not report(row(ANCHOR | extra, 0), row(TARGET, 1)).questions


def test_context_cookie_and_resource_limits():
    a, b = row(ANCHOR, 0), row(TARGET, 1)
    a["request"]["cookies"] = [{"name": "session", "value": "SYNTH_COOKIE_A"}]
    b["request"]["cookies"] = [{"name": "session", "value": "SYNTH_COOKIE_B"}]
    assert not report(a, b).questions
    b["request"]["cookies"][0]["value"] = "SYNTH_COOKIE_A"
    assert len(report(a, b).questions) == 2
    for entry in (a, b):
        entry["request"]["headers"].append({"name": "X-Large", "value": "x" * 17000})
    bounded = report(a, b)
    assert bounded.unassessed_rows == 2 and bounded.incomplete and not bounded.questions


def test_missing_and_invalid_json_accounting():
    missing = row(TARGET, 1)
    del missing["response"]
    r = report(row(ANCHOR, 0), missing)
    assert not r.questions and r.incomplete
    r = report(row(ANCHOR, 0), capture(body='{"tenant_id":1,"tenant_id":2}', second=1))
    assert not r.questions and r.unassessed_rows == 1
    r = report(row(ANCHOR, 0), row([TARGET], 1))
    assert not r.questions and r.assessed_rows == 2


def test_integer_type_boundaries():
    a = {"user_id": 1, "tenant_id": 2, "role": "reader"}
    assert (
        len(
            report(
                row(a, 0), row({"id": 9, "owner_id": 3, "tenant_id": 4}, 1)
            ).questions
        )
        == 2
    )
    assert not report(
        row(a, 0), row({"id": 9, "owner_id": "1", "tenant_id": "2"}, 1)
    ).questions
    assert not report(
        row(a, 0), row({"id": 9, "owner_id": 2**64, "tenant_id": True}, 1)
    ).questions


def test_nested_question_revalidation():
    r = report(row(ANCHOR, 0), row(TARGET, 1))
    q = r.questions[0]
    for updates in (
        {"state": "CONFIRMED"},
        {"anchor_occurrence_id": q.target_occurrence_id},
        {"rule_applicability": "APPLICABLE"},
    ):
        with pytest.raises(ValidationError):
            ResponseIdentityReport(
                **(dict(r) | {"questions": (q.model_copy(update=updates),)})
            )


def test_v9_same_corpus_positive_gain():
    from scripts.evaluate_response_identity_v9 import run

    result = run()
    before, after = (result["metrics"][m] for m in ("before", "after"))
    assert before["exact_positive_questions"] == 2
    assert after["exact_positive_questions"] >= 3
    assert after["negative_targets_marked"] == before["negative_targets_marked"] == 0
    assert result["pair_count"] >= 2
