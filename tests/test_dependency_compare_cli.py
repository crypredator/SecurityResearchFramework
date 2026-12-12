"""Local file and command-line comparison tests using synthetic declarations."""

import json
import subprocess
import sys

import pytest

from srf.integrations import dependency_compare_cli as cli
from srf.integrations.artifact_integrity import ArtifactKind, record_artifact
from srf.integrations.dependency_snapshot import MAX_SNAPSHOT_BYTES, SnapshotError


def _write(path, *pairs):
    path.write_text(
        json.dumps([{"name": name, "version": version} for name, version in pairs]),
        encoding="utf-8",
    )
    return path


def test_file_receipt_matches_exact_bytes(tmp_path):
    path = _write(tmp_path / "before.json", ("Example_Tools", "1.0"))
    snapshot = cli.load_selected_snapshot(path)
    assert snapshot.receipt.matches(path.read_bytes())
    assert snapshot.packages[0].name == "example-tools"


@pytest.mark.parametrize("kind", ["missing", "directory", "oversize", "bad-json"])
def test_invalid_local_input(tmp_path, kind):
    path = tmp_path / "synthetic-private-path"
    if kind == "directory":
        path.mkdir()
    elif kind == "oversize":
        path.write_bytes(b"[]" + b" " * MAX_SNAPSHOT_BYTES)
    elif kind == "bad-json":
        path.write_bytes(b"not-json")
    with pytest.raises(SnapshotError) as caught:
        cli.load_selected_snapshot(path)
    assert "synthetic-private-path" not in str(caught.value)
    assert caught.value.__context__ is None


def test_receipt_mismatch_rejected(tmp_path, monkeypatch):
    path = _write(tmp_path / "before.json", ("a", "1"))
    other = record_artifact(b"[]", kind=ArtifactKind.DEPENDENCY_METADATA)
    monkeypatch.setattr(cli, "record_local_file", lambda *a, **kw: other)
    with pytest.raises(SnapshotError, match="snapshot content changed"):
        cli.load_selected_snapshot(path)


def test_same_declarations_different_receipts(tmp_path):
    a = _write(tmp_path / "a.json", ("Alpha_Tools", "1"), ("Beta", "2"))
    b = _write(tmp_path / "b.json", ("beta", "2"), ("alpha-tools", "1"))
    result = cli.comparison_result(
        cli.load_selected_snapshot(a), cli.load_selected_snapshot(b)
    )
    assert result["matching_declarations"] is True
    assert result["matching_receipts"] is False
    assert result["unchanged_count"] == 2


def test_same_receipt_and_declarations(tmp_path):
    a = _write(tmp_path / "a.json", ("a", "1"))
    snapshot = cli.load_selected_snapshot(a)
    result = cli.comparison_result(snapshot, snapshot)
    assert result["matching_receipts"] is True
    assert result["matching_declarations"] is True


def test_cli_default_counts_and_opt_in_details(tmp_path, capsys):
    before = _write(
        tmp_path / "before.json",
        ("synthetic-private-a", "1.0"),
        ("b", "1"),
        ("c", "3"),
    )
    after = _write(
        tmp_path / "after.json",
        ("synthetic-private-a", "1.1"),
        ("b", "1"),
        ("d", "4"),
    )
    assert cli.main([str(before), str(after)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    data = json.loads(captured.out)
    assert data["matching_receipts"] is False
    assert data["matching_declarations"] is False
    assert data["before_count"] == data["after_count"] == 3
    assert data["added_count"] == data["removed_count"] == 1
    assert data["changed_version_text_count"] == data["unchanged_count"] == 1
    assert "local_details" not in data
    assert "synthetic-private-a" not in captured.out
    assert str(tmp_path) not in captured.out
    assert cli.load_selected_snapshot(before).receipt.sha256_hex not in captured.out
    assert cli.main([str(before), str(after), "--details"]) == 0
    captured = capsys.readouterr()
    details = json.loads(captured.out)["local_details"]
    assert details == {
        "added": [{"name": "d", "version": "4"}],
        "removed": [{"name": "c", "version": "3"}],
        "changed": [{"name": "synthetic-private-a", "before": "1.0", "after": "1.1"}],
    }


def test_invalid_second_input_no_partial_output(tmp_path, capsys):
    before = _write(tmp_path / "before.json", ("synthetic-private-name", "1"))
    after = tmp_path / "synthetic-private-path"
    with pytest.raises(SystemExit) as caught:
        cli.main([str(before), str(after), "--details"])
    assert caught.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "synthetic-private" not in captured.err


def test_argument_error_no_echo(capsys):
    with pytest.raises(SystemExit) as caught:
        cli.main(["--synthetic-private-option"])
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "synthetic-private" not in captured.err


def test_module_entrypoint(tmp_path):
    before = _write(tmp_path / "before.json", ("a", "1"))
    after = _write(tmp_path / "after.json", ("a", "2"))
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.integrations.dependency_compare_cli",
            str(before),
            str(after),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert result.stderr == ""
    assert json.loads(result.stdout)["changed_version_text_count"] == 1


def test_abbreviated_details_flag_rejected(tmp_path, capsys):
    before = _write(tmp_path / "before.json", ("synthetic-private-name", "1"))
    after = _write(tmp_path / "after.json", ("synthetic-private-name", "2"))
    with pytest.raises(SystemExit) as caught:
        cli.main([str(before), str(after), "--d"])
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "synthetic-private-name" not in captured.err
