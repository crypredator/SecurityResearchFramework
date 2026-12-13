"""Synthetic report controls; no real source or research material."""

import json
import subprocess
import sys
from dataclasses import replace

import pytest

from srf.integrations.local_review_packet import build_packet, main
from srf.integrations.local_review_report import (
    draft_review_report,
    review_report_from_inputs,
)

SOURCE = b"def private_example() -> int: return 1"
PC = (
    b'[{"name":"private_example","kind":"function","docstring":false,'
    b'"return_annotation":true}]'
)
CONFIG = b"[private]\nquantity=13"
TC = b'[{"path":["private","quantity"],"equals":12}]'
INPUTS = (SOURCE, PC, CONFIG, TC)


def test_draft_reproduces_and_preserves_observations():
    packet = build_packet(*INPUTS)
    result = draft_review_report(packet, *INPUTS)
    assert result["replay"] == {"python": "reproduced", "toml": "reproduced"}
    assert result["declared_contract_disposition"] == "review_required"
    assert result["observations"] == [
        {
            "material_role": "python",
            "requirement_index": 0,
            "status": "match",
            "reasons": [],
        },
        {"material_role": "toml", "requirement_index": 0, "status": "value_mismatch"},
    ]
    assert result["report_disposition"] == "hold"
    assert result["assessment"] == "unresolved"


def test_explicit_context_and_privacy():
    packet = build_packet(*INPUTS)
    result = draft_review_report(packet, *INPUTS)
    assert result["authority_context"]["origin"] == "caller_supplied"
    assert all(
        value == "not_verified"
        for key, value in result["authority_context"].items()
        if key != "origin"
    )
    assert set(result["missing_context"]) == {
        "source_to_configuration_relationship",
        "runtime_bindings_and_behavior",
        "effective_configuration_and_overrides",
        "contract_completeness_and_applicability",
    }
    assert result["privacy_review"]["sharing_approval"] == "not_established"
    assert result["privacy_review"]["human_review"] == "pending"
    assert result["privacy_review"]["potentially_sensitive"] is True
    encoded = json.dumps(result)
    assert "private_example" not in encoded
    assert '"private"' not in encoded
    assert "quantity" not in encoded
    assert packet.python_review.source_receipt.sha256_hex not in encoded
    assert packet.toml_review.contract_receipt.sha256_hex not in encoded


@pytest.mark.parametrize("index", range(4))
def test_changed_input_withholds_all_observations(index):
    packet = build_packet(*INPUTS)
    modified = list(INPUTS)
    modified[index] += b"\n"
    result = draft_review_report(packet, *modified)
    role = "python" if index < 2 else "toml"
    assert result["replay"][role] == "input_mismatch"
    assert result["observations"] is None
    assert result["declared_contract_disposition"] is None
    assert "reproducible_packet" in result["missing_context"]
    assert result["report_disposition"] == "hold"


def test_tampered_result_withheld():
    packet = build_packet(*INPUTS)
    modified = replace(packet, python_review=replace(packet.python_review, entries=()))
    result = draft_review_report(modified, *INPUTS)
    assert result["replay"]["python"] == "result_mismatch"
    assert result["observations"] is None
    assert result["declared_contract_disposition"] is None


@pytest.mark.parametrize(
    ("pc", "tc", "expected"),
    [
        (PC, TC.replace(b"12", b"13"), "declared_match"),
        (PC, b"[]", "incomplete_contracts"),
        (b"[]", b"[]", "no_requirements"),
    ],
)
def test_no_automatic_report_approval(pc, tc, expected):
    inputs = (SOURCE, pc, CONFIG, tc)
    result = draft_review_report(build_packet(*inputs), *inputs)
    assert result["declared_contract_disposition"] == expected
    assert result["assessment"] == "unresolved"
    assert result["report_disposition"] == "hold"
    assert result["privacy_review"]["sharing_approval"] == "not_established"


def test_report_is_fresh_projection():
    packet = build_packet(*INPUTS)
    first = draft_review_report(packet, *INPUTS)
    first["observations"].clear()
    first["missing_context"].clear()
    second = draft_review_report(packet, *INPUTS)
    assert len(second["observations"]) == 2
    assert len(second["missing_context"]) == 4


def _paths(tmp_path):
    paths = [tmp_path / f"synthetic-input-{index}" for index in range(4)]
    for path, data in zip(paths, INPUTS, strict=True):
        path.write_bytes(data)
    return list(map(str, paths))


def test_fresh_report_matches_existing_packet():
    assert review_report_from_inputs(*INPUTS) == draft_review_report(
        build_packet(*INPUTS), *INPUTS
    )


def test_cli_report_subprocess(tmp_path):
    paths = _paths(tmp_path)
    output = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.integrations.local_review_packet",
            *paths,
            "--report",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert json.loads(output.stdout) == review_report_from_inputs(*INPUTS)
    assert not output.stderr


def test_cli_report_conflicting_options(tmp_path, capsys):
    with pytest.raises(SystemExit) as caught:
        main(_paths(tmp_path) + ["--report", "--details"])
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


def test_cli_report_invalid_input(tmp_path, capsys):
    paths = _paths(tmp_path)
    (tmp_path / "synthetic-input-3").write_bytes(b"invalid")
    with pytest.raises(SystemExit) as caught:
        main(paths + ["--report"])
    assert caught.value.code == 1
    assert capsys.readouterr().out == ""
