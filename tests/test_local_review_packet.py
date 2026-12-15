"""Synthetic tests of separate declaration reviews and local packet replay."""

import json
import subprocess
import sys
from dataclasses import replace

import pytest

from srf.integrations import config_contract_review as config
from srf.integrations import local_review_packet as packet
from srf.integrations import python_contract_review as source
from srf.integrations.local_contract_workflow import ReplayStatus

PYTHON = b"def private_example() -> int: return 1"
PC = (
    b'[{"name":"private_example","kind":"function","docstring":false,'
    b'"return_annotation":true}]'
)
TOML = b'[private]\nvalue="synthetic-private-value"'
TC = b'[{"path":["private","value"],"equals":"synthetic-private-value"}]'


@pytest.mark.parametrize(
    ("pc", "tc", "expected"),
    [
        (PC, TC, packet.ReviewDisposition.DECLARED_MATCH),
        (b"[]", b"[]", packet.ReviewDisposition.NO_REQUIREMENTS),
        (PC, b"[]", packet.ReviewDisposition.INCOMPLETE_CONTRACTS),
        (b"[]", TC, packet.ReviewDisposition.INCOMPLETE_CONTRACTS),
        (PC.replace(b"false", b"true"), TC, packet.ReviewDisposition.REVIEW_REQUIRED),
        (
            PC,
            TC.replace(b"synthetic-private-value", b"other"),
            packet.ReviewDisposition.REVIEW_REQUIRED,
        ),
        (
            PC.replace(b"private_example", b"missing"),
            b"[]",
            packet.ReviewDisposition.REVIEW_REQUIRED,
        ),
        (
            b"[]",
            TC.replace(b'"value"', b'"missing"'),
            packet.ReviewDisposition.REVIEW_REQUIRED,
        ),
    ],
)
def test_disposition(pc, tc, expected):
    result = packet.packet_result(packet.build_packet(PYTHON, pc, TOML, tc))
    assert result["disposition"] == expected.value
    assert "security conclusion" in result["limitations"]


def test_separate_receipts_and_indexed_observations():
    review = packet.build_packet(PYTHON, PC, TOML, TC)
    assert review.python_review.source_receipt.matches(PYTHON)
    assert review.python_review.contract_receipt.matches(PC)
    assert review.toml_review.config_receipt.matches(TOML)
    assert review.toml_review.contract_receipt.matches(TC)
    default = packet.packet_result(review)
    detailed = packet.packet_result(review, details=True)
    assert "local_observations" not in default
    assert detailed["local_observations"] == [
        {
            "material_role": "python",
            "requirement_index": 0,
            "status": "match",
            "reasons": [],
        },
        {"material_role": "toml", "requirement_index": 0, "status": "match"},
    ]
    for result in (default, detailed):
        encoded = json.dumps(result)
        assert "private" not in encoded
        assert "receipt" not in encoded
        assert "sha256" not in encoded


def test_ambiguous_stays_ambiguous():
    review = packet.build_packet(PYTHON + b"\n" + PYTHON, PC, TOML, TC)
    result = packet.packet_result(review, details=True)
    assert result["disposition"] == "review_required"
    assert result["local_observations"][0]["status"] == "ambiguous"
    assert result["local_observations"][0]["reasons"] == [
        "multiple_direct_declarations"
    ]


@pytest.mark.parametrize("index", range(4))
def test_replay_drift_is_role_specific(index):
    inputs = [PYTHON, PC, TOML, TC]
    review = packet.build_packet(*inputs)
    assert packet.replay_packet(review, *inputs) == packet.PacketReplay(
        ReplayStatus.REPRODUCED, ReplayStatus.REPRODUCED
    )
    inputs[index] += b"\n"
    actual = packet.replay_packet(review, *inputs)
    assert actual.python is (
        ReplayStatus.INPUT_MISMATCH if index < 2 else ReplayStatus.REPRODUCED
    )
    assert actual.toml is (
        ReplayStatus.REPRODUCED if index < 2 else ReplayStatus.INPUT_MISMATCH
    )


def test_replay_modified_entries():
    review = packet.build_packet(PYTHON, PC, TOML, TC)
    changed_python = replace(
        review, python_review=replace(review.python_review, entries=())
    )
    changed_toml = replace(review, toml_review=replace(review.toml_review, entries=()))
    assert packet.replay_packet(changed_python, PYTHON, PC, TOML, TC).python is (
        ReplayStatus.RESULT_MISMATCH
    )
    assert packet.replay_packet(changed_toml, PYTHON, PC, TOML, TC).toml is (
        ReplayStatus.RESULT_MISMATCH
    )


@pytest.mark.parametrize("bad", [None, {}, packet.LocalReviewPacket(None, None)])
def test_wrong_packet(bad):
    with pytest.raises(packet.PacketError):
        packet.packet_result(bad)
    with pytest.raises(packet.PacketError):
        packet.replay_packet(bad, PYTHON, PC, TOML, TC)


@pytest.mark.parametrize("index", range(4))
def test_invalid_input(index):
    inputs = [PYTHON, PC, TOML, TC]
    inputs[index] = b""
    with pytest.raises((source.ContractError, config.ConfigReviewError)):
        packet.build_packet(*inputs)


def _paths(tmp_path):
    paths = [tmp_path / f"synthetic-private-{i}" for i in range(4)]
    for path, data in zip(paths, (PYTHON, PC, TOML, TC), strict=True):
        path.write_bytes(data)
    return paths


def test_cli_subprocess(tmp_path):
    paths = _paths(tmp_path)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.integrations.local_review_packet",
            *map(str, paths),
            "--details",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert json.loads(result.stdout)["disposition"] == "declared_match"
    assert "private" not in result.stdout
    assert result.stderr == ""
    assert [path.read_bytes() for path in paths] == [PYTHON, PC, TOML, TC]


def test_cli_failure_has_no_partial_result(tmp_path, capsys):
    paths = _paths(tmp_path)
    paths[-1].write_bytes(b"invalid")
    with pytest.raises(SystemExit) as caught:
        packet.main(list(map(str, paths)))
    assert caught.value.code == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "private" not in output.err


def test_cli_default_and_exact_flag(tmp_path, capsys):
    args = list(map(str, _paths(tmp_path)))
    assert packet.main(args) == 0
    assert "local_observations" not in json.loads(capsys.readouterr().out)
    with pytest.raises(SystemExit) as caught:
        packet.main(args + ["--d"])
    assert caught.value.code == 2
    assert "private" not in capsys.readouterr().err
