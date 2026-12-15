"""Independent tests for source-bound, non-dispatching target coverage plans."""

import json

import pytest

from scripts import benchmark_controlled_application_v12 as v12
from srf.analyzers import plan_target_evidence
from srf.knowledge import SourceReplayError

GOALS = {
    "owner": "object_policy",
    "nested_owner": "object_policy",
    "tenant": "tenant_policy",
    "operation": "function_policy",
    "property": "property_policy",
    "workflow": "business_transition",
    "ledger": "business_repeat",
}


def prepared(world, change=None):
    doc = v12.load_corpus()
    execution = v12.execute_case(next(c for c in doc["cases"] if c["id"] == world))
    raw = v12.capture_execution(doc["host"], execution)
    if change:
        har = json.loads(raw)
        change(har["log"]["entries"])
        raw = json.dumps(har).encode()
    source, args, _, _ = v12.discover(raw, doc["host"])
    return (
        source,
        args,
        source.exchanges[execution.visible_target].occurrence_id,
        GOALS[execution.family],
    )


def invoke(source, args, target, goal):
    return plan_target_evidence(source, **args, target_occurrence_id=target, goal=goal)


def requirement(plan, code):
    return next(x for x in plan.requirements if x.code == code)


@pytest.mark.parametrize("family", tuple(GOALS))
def test_limited_capture_gap_is_not_absence_or_vulnerability(family, monkeypatch):
    monkeypatch.setattr("socket.socket", v12._offline)
    monkeypatch.setattr("socket.getaddrinfo", v12._offline)
    business = family in ("workflow", "ledger")
    source, args, target, goal = prepared(
        family + ("-missing-final" if business else "-missing-anchor")
    )
    before = source.case.model_dump()
    out = invoke(source, args, target, goal)
    req = requirement(out, "post_state_read" if business else "prior_context_read")
    assert req.status == "NOT_OBSERVED" and req.matching_count == 0 and not req.members
    assert not out.question_ids
    assert requirement(out, "independent_policy").status == "INDEPENDENT_REQUIRED"
    assert (
        out.replay.normalized_projection_matched
        and out.acceptance == args["acceptance"]
    )
    assert out.target.occurrence_id == target
    assert not any(
        (
            out.authorization_verified,
            out.applicability_verified,
            out.effect_verified,
            out.finding_created,
            out.dispatch_enabled,
            out.suppression_allowed,
            out.proof_sufficiency_verified,
        )
    )
    assert source.case.model_dump() == before and not source.case.findings
    assert out == invoke(source, args, target, goal)
    for value in ("/lab/", "p71", "p82", "fixture-record", "settled"):
        assert value not in out.model_dump_json()


@pytest.mark.parametrize("family", tuple(GOALS))
def test_complete_capture_members_are_linked_or_possible_not_proven(family):
    source, args, target, goal = prepared(family + "-faulty")
    out = invoke(source, args, target, goal)
    req = requirement(
        out,
        "post_state_read" if family in ("workflow", "ledger") else "prior_context_read",
    )
    assert req.status == (
        "POSSIBLE_CONTEXT_ONLY" if family == "nested_owner" else "LINKED_REVIEW"
    )
    assert req.matching_count >= 1 and req.members
    for member in req.members:
        e = next(e for e in source.exchanges if e.occurrence_id == member.occurrence_id)
        assert member.request_id == e.messages[0].core.id
        assert member.response_id == e.messages[1].core.id
    assert requirement(out, "independent_policy").status == "INDEPENDENT_REQUIRED"
    if family == "ledger":
        assert requirement(out, "prior_mutation").status == "LINKED_REVIEW"
        assert requirement(out, "baseline_state_read").status == "LINKED_REVIEW"


def test_invalid_target_goal_raw_and_scope():
    source, args, target, goal = prepared("owner-faulty")
    with pytest.raises(ValueError, match="invalid_evidence_selection"):
        invoke(source, args, "f" * 64, goal)
    with pytest.raises(ValueError, match="invalid_evidence_selection"):
        invoke(source, args, target, "anything")
    with pytest.raises(SourceReplayError):
        invoke(source, args | {"raw": args["raw"] + b" "}, target, goal)
    from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

    manifest = ScopeManifest(
        program="test",
        source_reference="test",
        includes=(ScopeRule(scheme="https", host="outside.invalid", methods=("GET",)),),
    )
    scope = accept_import_scope(manifest, source, analyst_accepted=True)
    with pytest.raises(ValueError, match="evidence_scope_not_fully_matched"):
        invoke(source, args | {"manifest": manifest, "acceptance": scope}, target, goal)


def test_wrong_target_shape_and_unavailable_response_do_not_imply_absence():
    source, args, target, goal = prepared("owner-enforced")
    out = invoke(source, args, target, goal)
    assert requirement(out, "target_observation").status == "UNAVAILABLE"
    assert requirement(out, "prior_context_read").status == "UNAVAILABLE"
    source, args, target, goal = prepared(
        "owner-faulty", change=lambda rows: rows[0]["response"].update(status=403)
    )
    out = invoke(source, args, target, goal)
    assert requirement(out, "prior_context_read").status == "UNAVAILABLE"


def test_unknown_or_overlapping_time_cannot_justify_missing_evidence():
    def change(rows):
        rows[-1]["startedDateTime"] = rows[0]["startedDateTime"]

    source, args, target, goal = prepared("workflow-missing-final", change=change)
    out = invoke(source, args, target, goal)
    assert not out.order_available
    assert requirement(out, "post_state_read").status == "UNAVAILABLE"


def test_different_request_context_not_linked():
    def change(rows):
        rows[0]["request"]["headers"].append(
            {"name": "X-Context", "value": "different"}
        )

    source, args, target, goal = prepared("owner-faulty", change=change)
    out = invoke(source, args, target, goal)
    assert requirement(out, "prior_context_read").status == "NOT_OBSERVED"


def test_ack_only_is_not_backend_effect():
    source, args, target, goal = prepared("workflow-ack-no-effect")
    out = invoke(source, args, target, goal)
    assert requirement(out, "post_state_read").status == "POSSIBLE_CONTEXT_ONLY"
    assert (
        requirement(out, "backend_effect_and_causality").status
        == "INDEPENDENT_REQUIRED"
    )
    assert not out.effect_verified and not out.question_ids


def test_interleaved_evidence_membership_preserved():
    source, args, target, goal = prepared("ledger-faulty")
    out = invoke(source, args, target, goal)
    (member,) = out.linked_intervening_members
    assert member.occurrence_id == source.exchanges[3].occurrence_id
    assert member.request_id == source.exchanges[3].messages[0].core.id
    assert member.response_id == source.exchanges[3].messages[1].core.id
    assert requirement(out, "intervening_context").status == "INDEPENDENT_REQUIRED"


def test_bound_member_budget_not_silently_truncated():
    from copy import deepcopy

    from scripts.benchmark_discovery_diversity_v10 import capture

    doc = v12.load_corpus()
    world = next(c for c in doc["cases"] if c["id"] == "nested_owner-faulty")
    entries = v12.execute_case(world).visible()
    entries = [deepcopy(entries[0]) for _ in range(10)] + [entries[1]]
    source, args, _, _ = v12.discover(
        capture({"host": doc["host"], "entries": entries}), doc["host"]
    )
    out = invoke(source, args, source.exchanges[-1].occurrence_id, "object_policy")
    req = requirement(out, "prior_context_read")
    assert req.status == "POSSIBLE_CONTEXT_ONLY"
    assert req.matching_count == 10 and len(req.members) == 8
    assert tuple(m.occurrence_id for m in req.members) == tuple(
        e.occurrence_id for e in source.exchanges[:8]
    )


def test_serialized_plan_cannot_claim_independent_policy_or_authority():
    from pydantic import ValidationError

    from srf.analyzers import TargetEvidencePlan

    source, args, target, goal = prepared("ledger-faulty")
    out = invoke(source, args, target, goal)
    for field in (
        "authorization_verified",
        "effect_verified",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
        "proof_sufficiency_verified",
    ):
        with pytest.raises(ValidationError):
            TargetEvidencePlan.model_validate(out.model_dump() | {field: True})
    for code in ("independent_policy", "target_observation"):
        rows = tuple(
            r.model_dump()
            | {"status": "UNAVAILABLE", "matching_count": 0, "members": ()}
            if r.code == code
            else r.model_dump()
            for r in out.requirements
        )
        if code == "independent_policy":
            with pytest.raises(ValidationError):
                TargetEvidencePlan.model_validate(
                    out.model_dump() | {"requirements": rows}
                )
    bad = out.model_dump()
    bad["linked_intervening_members"] = (out.target.model_dump(),)
    with pytest.raises(ValidationError):
        TargetEvidencePlan.model_validate(bad)


def test_wrong_goal_cannot_reuse_other_native_question():
    source, args, target, _ = prepared("ledger-faulty")
    out = invoke(source, args, target, "business_transition")
    assert not out.question_ids and not out.linked_intervening_members
    assert requirement(out, "target_observation").status == "UNAVAILABLE"


def test_frozen_coverage_extension_and_integrity(tmp_path, monkeypatch):
    from scripts import benchmark_evidence_coverage_v12_extension as ext

    result = ext.run()
    assert result["metrics"] == dict(
        cases=14,
        correct=14,
        statuses={"NOT_OBSERVED": 7, "LINKED_REVIEW": 6, "POSSIBLE_CONTEXT_ONLY": 1},
        limited_gaps=7,
        baseline_exact=6,
        unique_captures=14,
    )
    path = tmp_path / "changed.json"
    path.write_bytes(ext.CORPUS.read_bytes() + b" ")
    monkeypatch.setattr(ext, "CORPUS", path)
    with pytest.raises(ValueError, match="frozen_corpus_mismatch"):
        ext.load_corpus()
