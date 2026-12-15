"""V9 independent checks of executed model, oracle, and frozen baseline."""

import copy
import hashlib
import json

import pytest

from scripts import benchmark_discovery_lab_v9 as v9
from scripts import discovery_lab_v9 as lab
from scripts.discovery_lab_oracle_v9 import violates


@pytest.mark.parametrize("family", lab.FAMILIES)
def test_fixed_and_faulty_actual_outcomes(family):
    healthy, fixed_target, fixed_state = lab.execute(family, False)
    broken, faulty_target, faulty_state = lab.execute(family, True)
    assert fixed_target == faulty_target
    assert tuple(r for r, _ in healthy) == tuple(r for r, _ in broken)
    assert not violates(
        family, healthy, fixed_target, fixed_state, summary_restricted=False
    )
    assert violates(
        family, broken, faulty_target, faulty_state, summary_restricted=True
    )
    if family == "hidden_function":
        assert healthy == broken and fixed_state == faulty_state
        assert v9.capture(healthy) == v9.capture(broken)
    else:
        assert v9.capture(healthy) != v9.capture(broken)
        # Oracle's answer is independent of the out-of-band summary policy.
        assert not violates(
            family, healthy, fixed_target, fixed_state, summary_restricted=True
        )
        assert violates(
            family, broken, faulty_target, faulty_state, summary_restricted=False
        )


def test_stateful_effects_are_executed_not_labels():
    for faulty, expected in ((False, ("draft", 1)), (True, ("approved", 2))):
        events, _, state = lab.execute("workflow", faulty)
        assert events[1][1].body == {"state": "draft", "revision": 1}
        assert (state["state"], state["revision"]) == expected
        assert events[-1][1].body == dict(
            zip(("state", "revision"), expected, strict=True)
        )
    for faulty, expected in ((False, (20,)), (True, (20, 20))):
        events, _, state = lab.execute("billing", faulty)
        assert state["charges"] == expected
        assert events[-1][1].body["amount"] == sum(expected)
        assert events[-1][1].body["entries"] == len(expected)


def test_manifest_and_exact_byte_capture_isolation():
    frozen = json.loads(v9.FREEZE.read_text(encoding="utf-8"))
    assert frozen == v9.manifest()
    assert hashlib.sha256(v9.FREEZE.read_bytes()).hexdigest() == (
        "ca1398daa8d8504a9239169d8a14725e06192a287fd7c7967bba93ee1e6a7223"
    )
    for meta, raw in v9.cases():
        assert all(
            x not in raw
            for x in (
                b'"violation"',
                b'"variant"',
                b'"faulty"',
                b'"fixed"',
                b'"visible_contrast"',
            )
        )
        capture = json.loads(raw)["log"]["entries"]
        assert 0 <= meta["target"] < len(capture)
        for e in capture:
            assert e["request"]["url"].startswith("https://workspace-model.invalid/")
    hidden = [x for x in frozen["cases"] if x["family"] == "hidden_function"]
    assert hidden[0]["har_sha256"] == hidden[1]["har_sha256"]
    assert hidden[0]["violation"] is False and hidden[1]["violation"] is True


def test_freeze_is_immutable_and_tamper_rejected(monkeypatch, tmp_path):
    path = tmp_path / "manifest.json"
    monkeypatch.setattr(v9, "FREEZE", path)
    v9.freeze()
    with pytest.raises(FileExistsError):
        v9.freeze()
    changed = copy.deepcopy(v9.manifest())
    changed["cases"][0]["violation"] = True
    path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(ValueError, match="^frozen_lab_mismatch$"):
        v9.run()


def test_v9_accounting_and_determinism():
    result = v9.run()
    assert result == v9.run()
    assert result["model_executed"] and result["hidden_pair_identical_output"]
    assert not result["representative"] and not result["external_oracle"]
    assert (result["cases"], result["unique_captures"], result["exchanges"]) == (
        16,
        15,
        50,
    )
    assert (result["visible_positive_targets"], result["visible_negative_targets"]) == (
        7,
        7,
    )
    assert all(r["findings"] == 0 and r["incomplete"] for r in result["results"])
    for mode, metrics in result["metrics"].items():
        assert metrics["all_marked"] == sum(
            row[mode] for r in result["results"] for row in r["rows"]
        )
        assert metrics["background_marked"] == sum(
            row[mode]
            for r in result["results"]
            for row in r["rows"]
            if not row["target"]
        )
    # Preserve accounting, not an expectation that future engines miss cases.
    assert result["exact_positive_questions"] <= 7
