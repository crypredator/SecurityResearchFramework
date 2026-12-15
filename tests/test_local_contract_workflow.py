"""Synthetic replay and end-to-end local contract workflow controls."""

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from srf.integrations import config_contract_review as config
from srf.integrations import local_contract_workflow as workflow
from srf.integrations import python_contract_review as source
from srf.integrations.artifact_integrity import ArtifactKind, record_artifact

PYTHON = b"def private_example() -> int:\n    return 1\n"
PYTHON_CONTRACT = (
    b'[{"name":"private_example","kind":"function","docstring":false,'
    b'"return_annotation":true}]'
)
TOML = b'[private]\nvalue="synthetic-private-value"'
TOML_CONTRACT = b'[{"path":["private","value"],"equals":"synthetic-private-value"}]'


@pytest.mark.parametrize(
    ("evaluate", "material", "contract"),
    [
        (source.review_source_contract, PYTHON, PYTHON_CONTRACT),
        (config.review_config_contract, TOML, TOML_CONTRACT),
    ],
)
def test_reproduce_and_input_changes(evaluate, material, contract):
    previous = evaluate(material, contract)
    assert workflow.reproduce_review(previous, material, contract) is (
        workflow.ReplayStatus.REPRODUCED
    )
    assert workflow.reproduce_review(previous, material + b"\n", contract) is (
        workflow.ReplayStatus.INPUT_MISMATCH
    )
    assert workflow.reproduce_review(previous, material, contract + b" ") is (
        workflow.ReplayStatus.INPUT_MISMATCH
    )


def test_tampered_source_result():
    previous = source.review_source_contract(PYTHON, PYTHON_CONTRACT)
    altered = replace(previous, entries=())
    assert workflow.reproduce_review(altered, PYTHON, PYTHON_CONTRACT) is (
        workflow.ReplayStatus.RESULT_MISMATCH
    )


def test_tampered_config_status():
    previous = config.review_config_contract(TOML, TOML_CONTRACT)
    altered = replace(
        previous,
        entries=(
            replace(previous.entries[0], status=config.ConfigStatus.TYPE_MISMATCH),
        ),
    )
    assert workflow.reproduce_review(altered, TOML, TOML_CONTRACT) is (
        workflow.ReplayStatus.RESULT_MISMATCH
    )


def test_invalid_receipts():
    previous = source.review_source_contract(PYTHON, PYTHON_CONTRACT)
    invalid = replace(
        previous,
        source_receipt=record_artifact(PYTHON, kind=ArtifactKind.CONFIGURATION),
    )
    with pytest.raises(workflow.WorkflowError, match="receipts"):
        workflow.reproduce_review(invalid, PYTHON, PYTHON_CONTRACT)
    with pytest.raises(workflow.WorkflowError, match="receipts"):
        workflow.reproduce_review(
            replace(previous, contract_receipt=None), PYTHON, PYTHON_CONTRACT
        )


def test_wrong_type_and_budget():
    previous = source.review_source_contract(PYTHON, PYTHON_CONTRACT)
    with pytest.raises(workflow.WorkflowError):
        workflow.reproduce_review({}, PYTHON, PYTHON_CONTRACT)
    with pytest.raises(workflow.WorkflowError):
        workflow.reproduce_review(previous, bytearray(PYTHON), PYTHON_CONTRACT)
    assert workflow.reproduce_review(
        previous, b"x" * (source.MAX_SOURCE_BYTES + 1), PYTHON_CONTRACT
    ) is (workflow.ReplayStatus.INPUT_MISMATCH)
    assert workflow.reproduce_review(
        previous, PYTHON, b" " * (source.MAX_CONTRACT_BYTES + 1)
    ) is (workflow.ReplayStatus.INPUT_MISMATCH)


@pytest.mark.parametrize(
    ("mode", "material", "contract"),
    [("python", PYTHON, PYTHON_CONTRACT), ("toml", TOML, TOML_CONTRACT)],
)
def test_result_projection(mode, material, contract):
    default = workflow.review_material(mode, material, contract)
    detailed = workflow.review_material(mode, material, contract, details=True)
    assert default["counts"]["match"] == 1
    assert "local_entries" not in default
    assert detailed["local_entries"][0]["requirement_index"] == 0
    assert detailed["local_entries"][0]["status"] == "match"
    assert ("structure" in default) == (mode == "python")
    for result in (default, detailed):
        encoded = json.dumps(result)
        assert "private" not in encoded
        assert "receipt" not in encoded
        assert "sha256" not in encoded


def test_invalid_mode():
    with pytest.raises(workflow.WorkflowError):
        workflow.review_material("invalid", PYTHON, PYTHON_CONTRACT)


def _paths(tmp_path, material=PYTHON, contract=PYTHON_CONTRACT):
    first = tmp_path / "synthetic-private-input"
    second = tmp_path / "synthetic-private-contract"
    first.write_bytes(material)
    second.write_bytes(contract)
    return first, second


@pytest.mark.parametrize(
    ("mode", "material", "contract"),
    [("python", PYTHON, PYTHON_CONTRACT), ("toml", TOML, TOML_CONTRACT)],
)
def test_cli_subprocess(tmp_path, mode, material, contract):
    first, second = _paths(tmp_path, material, contract)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.integrations.local_contract_workflow",
            mode,
            str(first),
            str(second),
            "--details",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    output = json.loads(result.stdout)
    assert output["counts"]["match"] == 1
    assert "private" not in result.stdout
    assert result.stderr == ""
    assert first.read_bytes() == material
    assert second.read_bytes() == contract


@pytest.mark.parametrize(
    "bad", ["missing", "directory", "invalid", "oversize", "contract"]
)
def test_failed_cli_no_partial_stdout(tmp_path, capsys, bad):
    first, second = _paths(tmp_path)
    if bad == "missing":
        first.unlink()
    elif bad == "directory":
        first.unlink()
        first.mkdir()
    elif bad == "invalid":
        first.write_bytes(b"def broken(")
    elif bad == "oversize":
        first.write_bytes(b" " * (source.MAX_SOURCE_BYTES + 1))
    else:
        second.write_bytes(b"not-json")
    with pytest.raises(SystemExit) as caught:
        workflow.main(["python", str(first), str(second)])
    assert caught.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private" not in captured.err


def test_direct_main_and_exact_option(tmp_path, capsys):
    first, second = _paths(tmp_path)
    args = ["python", str(first), str(second)]
    assert workflow.main(args) == 0
    assert "local_entries" not in json.loads(capsys.readouterr().out)
    with pytest.raises(SystemExit) as caught:
        workflow.main(args + ["--d"])
    assert caught.value.code == 2
    assert "private" not in capsys.readouterr().err


def test_second_read_changed(tmp_path, monkeypatch):
    first, _ = _paths(tmp_path)
    original = workflow.record_local_file

    def change(handle, **kwargs):
        receipt = original(handle, **kwargs)
        first.write_bytes(b"pass")
        return receipt

    monkeypatch.setattr(workflow, "record_local_file", change)
    with pytest.raises(workflow.WorkflowError, match="changed"):
        workflow._read_selected(first, ArtifactKind.SOURCE, source.MAX_SOURCE_BYTES)


def test_read_os_error_no_context(tmp_path, monkeypatch):
    first, _ = _paths(tmp_path)

    def fail(*args, **kwargs):
        raise OSError("private-error")

    monkeypatch.setattr(workflow, "FileIO", fail)
    with pytest.raises(workflow.WorkflowError) as caught:
        workflow._read_selected(
            Path(first), ArtifactKind.SOURCE, source.MAX_SOURCE_BYTES
        )
    assert caught.value.__context__ is None
    assert "private-error" not in str(caught.value)
