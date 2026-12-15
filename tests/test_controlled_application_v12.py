"""Independent oracle, projection and evaluator controls for H13e."""

import hashlib
import json

import pytest

from scripts import benchmark_controlled_application_v12 as v12
from scripts import controlled_application_v12 as app


@pytest.mark.parametrize("family", app.FAMILIES)
def test_reference_policy_and_actual_effects(family):
    faulty = app.execute(
        family=family,
        access="restricted",
        implementation="permissive",
        projection="complete",
    )
    enforced = app.execute(
        family=family,
        access="restricted",
        implementation="enforced",
        projection="complete",
    )
    assert app.oracle(faulty) is True
    assert app.oracle(enforced) is False
    if family in app.READ_FAMILIES:
        assert faulty.effects[0].delivered and not enforced.effects[0].delivered
    elif family == "workflow":
        assert (
            faulty.effects[0].before == "queued" and faulty.effects[0].after == "closed"
        )
        assert enforced.effects[0].after == "queued"
    else:
        assert faulty.effects[1].before == 19 and faulty.effects[1].after == 28
        assert enforced.effects[1].after == 19
        assert faulty.effects[1].prior_uses == enforced.effects[1].prior_uses == 1


@pytest.mark.parametrize("family", ["workflow", "ledger"])
def test_acknowledgement_is_not_mutation(family):
    run = app.execute(
        family=family,
        access="restricted",
        implementation="ack_only",
        projection="complete",
    )
    assert run.entries[run.target]["body"] == {"ok": True}
    assert run.entries[run.target]["status"] == 200
    assert run.effects[-1].before == run.effects[-1].after
    assert not app.oracle(run)


@pytest.mark.parametrize("family", app.FAMILIES)
def test_limited_capture_does_not_change_truth(family):
    args = dict(family=family, access="restricted", implementation="permissive")
    complete = app.execute(**args, projection="complete")
    limited = app.execute(
        **args,
        projection="omit_anchor" if family in app.READ_FAMILIES else "omit_final",
    )
    assert complete.effects == limited.effects
    assert app.oracle(complete) == app.oracle(limited) is True
    assert len(limited.visible()) == len(complete.visible()) - 1
    assert limited.entries[limited.target] == limited.visible()[limited.visible_target]


def test_projection_and_expected_label_are_isolated():
    case = v12.load_corpus()["cases"][0]
    execution = v12.execute_case(case)
    changed = v12.execute_case(
        case
        | {
            "expected_violation": not case["expected_violation"],
            "id": "NOT_VISIBLE",
            "stratum": "NOT_VISIBLE",
        }
    )
    assert execution == changed
    host = v12.load_corpus()["host"]
    raw = v12.capture_execution(host, execution)
    assert raw == v12.capture_execution(host, changed)
    assert b"expected_violation" not in raw and b"NOT_VISIBLE" not in raw
    assert b"permissive" not in raw and b"delegated" not in raw
    visible = execution.visible()
    visible[0]["body"]["local_change"] = True
    assert "local_change" not in execution.entries[0]["body"]


def test_frozen_corpus_and_hidden_pairs():
    doc = v12.load_corpus()
    assert len(doc["cases"]) == 42
    for family in app.FAMILIES:
        a, b = [c for c in doc["cases"] if c["pair"] == family + "-hidden"]
        left, right = v12.execute_case(a), v12.execute_case(b)
        assert app.oracle(left) and not app.oracle(right)
        assert v12.capture_execution(doc["host"], left) == v12.capture_execution(
            doc["host"], right
        )


def test_tampered_corpus_is_rejected(tmp_path, monkeypatch):
    file = tmp_path / "altered.json"
    file.write_bytes(v12.CORPUS.read_bytes() + b" ")
    monkeypatch.setattr(v12, "CORPUS", file)
    with pytest.raises(ValueError, match="frozen_corpus_mismatch"):
        v12.load_corpus()


def test_metric_accounting_and_zero_denominators():
    assert v12.candidate_metrics([]) == dict(
        cases=0,
        tp=0,
        fp=0,
        tn=0,
        fn=0,
        recall=None,
        precision=None,
        legitimate_marking_rate=None,
    )
    rows = [
        {"violation": True, "exact_candidate": True},
        {"violation": True, "exact_candidate": False},
        {"violation": False, "exact_candidate": True},
        {"violation": False, "exact_candidate": False},
    ]
    assert v12.candidate_metrics(rows) == dict(
        cases=4,
        tp=1,
        fp=1,
        tn=1,
        fn=1,
        recall=0.5,
        precision=0.5,
        legitimate_marking_rate=0.5,
    )


def test_full_v12_oracle_and_native_boundary():
    result = v12.run()
    assert result["runs"] == 42 and result["oracle_agreements"] == 42
    assert result["hidden_pairs_equal"] == 7 and result["visible_pairs_distinct"] == 7
    assert result["conditional"]["unsafe_resolved"] == 0
    assert (
        result["conditional"]["resolved"] + result["conditional"]["unresolved_total"]
        == 42
    )
    assert result["confirmed_findings"] == 0
    assert not result["independent_validation"] and not result["representative"]
    assert sum(result["conditional"]["statuses"].values()) == 42
    for row in result["results"]:
        if row["conditional"] in ("CONDITIONAL_SUPPORT", "CONDITIONAL_REFUTATION"):
            assert row["contextless"] == "UNRESOLVED"
            assert row["violation"] == (row["conditional"] == "CONDITIONAL_SUPPORT")
    assert (
        result["corpus_sha256"] == hashlib.sha256(v12.CORPUS.read_bytes()).hexdigest()
    )
    assert "SYNTHETIC_SECRET" not in json.dumps(result)


def test_all_discovery_runs_before_oracle_and_native_context(monkeypatch):
    original_discover = v12.discover
    original_oracle = app.oracle
    original_context = v12.context_profile
    calls = []

    def discover(raw, host):
        assert not any(c != "discovery" for c in calls)
        calls.append("discovery")
        return original_discover(raw, host)

    def oracle(execution):
        assert calls.count("discovery") == 42
        calls.append("oracle")
        return original_oracle(execution)

    def context(execution, host):
        assert calls.count("discovery") == 42
        calls.append("context")
        return original_context(execution, host)

    monkeypatch.setattr(v12, "discover", discover)
    monkeypatch.setattr(app, "oracle", oracle)
    monkeypatch.setattr(v12, "context_profile", context)
    result = v12.run()
    assert calls.count("oracle") == 42 and calls.count("context") == 9
    assert result["conditional"]["contextless_evaluated"] == 9
    assert result["conditional"]["contextless_unresolved"] == 9


@pytest.mark.parametrize("family", app.READ_FAMILIES)
def test_delivery_effect_matches_emitted_protected_payload(family):
    for implementation in ("permissive", "enforced"):
        execution = app.execute(
            family=family,
            access="restricted",
            implementation=implementation,
            projection="complete",
        )
        payload = execution.entries[execution.target]["body"]
        delivered = {
            "owner": "status" in payload,
            "nested_owner": "status" in payload.get("data", {}),
            "tenant": "count" in payload,
            "operation": "enabled" in payload,
            "property": "margin" in payload,
        }[family]
        assert execution.effects[0].delivered is delivered
        assert delivered is (implementation == "permissive")


def test_fixture_context_never_erases_policy_exceptions():
    corpus = v12.load_corpus()
    host = corpus["host"]
    cases = {c["id"]: c for c in corpus["cases"]}
    for family in ("owner", "operation", "property"):
        unauthorized = v12.execute_case(cases[family + "-hidden-faulty"])
        permitted = v12.execute_case(cases[family + "-hidden-authorized"])
        assert v12.capture_execution(host, unauthorized) == v12.capture_execution(
            host, permitted
        )
        profile = v12.context_profile(unauthorized, host)
        assert profile is not None
        assert profile["policy"]["resource_tenant"] == unauthorized.policy.tenant
        assert v12.context_profile(permitted, host) is None
        if family == "property":
            assert (
                profile["policy"]["resource_numeric_domain"]
                == unauthorized.policy.resource_numeric_domain
                == "sequence_number"
            )


def test_v12_observed_baseline_is_not_confirmation_accuracy():
    result = v12.run()
    assert result["candidate"] == dict(
        cases=42,
        tp=12,
        fp=6,
        tn=15,
        fn=9,
        recall=12 / 21,
        precision=12 / 18,
        legitimate_marking_rate=6 / 21,
    )
    assert result["strata"]["limited"]["fn"] == 7
    assert result["strata"]["hidden"]["fp"] == 6
    assert result["strata"]["visible"]["fp"] == 0
    assert result["conditional"]["statuses"] == {
        "CONDITIONAL_SUPPORT": 6,
        "NO_CANDIDATE": 24,
        "UNREPRESENTABLE_CONTEXT": 3,
        "UNSUPPORTED_BINDING": 9,
    }
    assert result["conditional"]["candidate_abstentions"] == 12
    assert result["conditional"]["negative_resolved"] == 0
    assert result["conditional"]["non_resolution_rate"] == 36 / 42
    assert result["conditional"]["candidate_abstention_rate"] == 12 / 18


def test_nested_alias_differential_diagnostic(monkeypatch):
    # Post-run isolation experiment only, not a frozen V12 case or score.
    from copy import deepcopy

    from scripts.benchmark_discovery_diversity_v10 import capture

    monkeypatch.setattr("socket.socket", v12._offline)
    monkeypatch.setattr("socket.getaddrinfo", v12._offline)
    doc = v12.load_corpus()
    case = next(c for c in doc["cases"] if c["id"] == "nested_owner-faulty")
    entries = v12.execute_case(case).visible()
    for anchor, target in ((False, False), (True, False), (False, True), (True, True)):
        rows = deepcopy(entries)
        if anchor:
            rows[0]["body"] = {
                "data": {
                    "user_id": app.ACTOR,
                    "tenant_id": app.TENANT,
                    "role": app.ROLE,
                }
            }
        if target:
            rows[1]["body"] = {
                "data": {
                    "id": app.RESOURCE,
                    "owner_id": "p82",
                    "status": app.PROTECTED_STATE,
                }
            }
        raw = capture({"host": doc["host"], "entries": rows})
        _, _, _, projection = v12.discover(raw, doc["host"])
        assert projection == (
            [(1, "object_policy", "response_identity", "UNSUPPORTED")]
            if anchor and target
            else []
        )
