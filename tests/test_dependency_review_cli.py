"""Synthetic three-source dependency review workflow tests."""

import json
import subprocess
import sys

import pytest

from srf.integrations import dependency_review_cli as cli
from srf.integrations.dependency_policy_review import PolicyError, ReviewStatus
from srf.integrations.dependency_snapshot import parse_dependency_snapshot


def _manifest(*requirements):
    return ("[project]\ndependencies = " + json.dumps(requirements) + "\n").encode()


def _inventory(*pairs):
    return parse_dependency_snapshot(_json(*pairs))


def _json(*pairs):
    return json.dumps(
        [{"name": name, "version": version} for name, version in pairs]
    ).encode()


def _transition(before, after):
    return f"{before.value} -> {after.value}"


def test_three_source_review():
    manifest = _manifest("a>=2", "b<2", "c", "d[extra]", "e>=1")
    before = _inventory(("a", "1"), ("b", "1"), ("c", "1"), ("e", "1"))
    after = _inventory(("a", "2"), ("b", "2"), ("e", "1"), ("f", "1"))
    result = cli.review_dependency_change(manifest, before, after)
    s = ReviewStatus
    assert result["status_transitions"] == {
        _transition(s.MISMATCH, s.SATISFIED): 1,
        _transition(s.SATISFIED, s.MISMATCH): 1,
        _transition(s.SATISFIED, s.NOT_LISTED): 1,
        _transition(s.NOT_EVALUATED, s.NOT_EVALUATED): 1,
        _transition(s.SATISFIED, s.SATISFIED): 1,
    }
    assert result["inventory_comparison"]["added_count"] == 1
    assert result["inventory_comparison"]["removed_count"] == 1
    assert result["inventory_comparison"]["changed_version_text_count"] == 2
    assert sum(result["status_transitions"].values()) == 5
    assert result["before_policy"]["counts"][s.SATISFIED.value] == 3
    assert result["after_policy"]["counts"][s.SATISFIED.value] == 2


def test_duplicate_declarations_keep_separate_identity():
    result = cli.review_dependency_change(
        _manifest("a>=2", "A<2"),
        _inventory(("a", "1")),
        _inventory(("a", "2")),
        details=True,
    )
    changes = result["local_status_changes"]
    assert [row["declaration_index"] for row in changes] == [0, 1]
    assert [row["name"] for row in changes] == ["a", "a"]
    assert [row["constraint"] for row in changes] == [">=2", "<2"]
    assert changes[0]["after_status"] == ReviewStatus.SATISFIED.value
    assert changes[1]["after_status"] == ReviewStatus.MISMATCH.value


def test_default_output_does_not_disclose_identifiers():
    manifest = _manifest("synthetic-private>=2")
    before = _inventory(("synthetic-private", "1"))
    after = _inventory(("synthetic-private", "2"))
    result = cli.review_dependency_change(manifest, before, after)
    encoded = json.dumps(result)
    assert "synthetic-private" not in encoded
    assert "local_details" not in encoded
    assert "local_status_changes" not in encoded
    assert before.receipt.sha256_hex not in encoded
    assert after.receipt.sha256_hex not in encoded


def test_empty_policy_and_identical_inventory():
    inventory = _inventory()
    result = cli.review_dependency_change(
        _manifest(), inventory, inventory, details=True
    )
    assert result["status_transitions"] == {}
    assert result["local_status_changes"] == []
    assert result["inventory_comparison"]["matching_receipts"] is True


def test_unchanged_status_not_same_version():
    result = cli.review_dependency_change(
        _manifest("a>=1"),
        _inventory(("a", "1")),
        _inventory(("a", "2")),
        details=True,
    )
    assert result["local_status_changes"] == []
    assert result["inventory_comparison"]["changed_version_text_count"] == 1


def test_unsupported_policy_is_not_evaluated():
    with pytest.raises(PolicyError):
        cli.review_dependency_change(b"[project]", _inventory(), _inventory())


def _files(tmp_path):
    paths = [tmp_path / name for name in ("policy.toml", "before.json", "after.json")]
    for path, data in zip(
        paths, [_manifest("a>=2"), _json(("a", "1")), _json(("a", "2"))], strict=True
    ):
        path.write_bytes(data)
    return paths


@pytest.mark.parametrize("index", [0, 1, 2])
def test_bad_input_no_partial_result(tmp_path, capsys, index):
    paths = _files(tmp_path)
    paths[index].write_bytes(b"invalid")
    with pytest.raises(SystemExit) as caught:
        cli.main([str(path) for path in paths])
    assert caught.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert str(tmp_path) not in captured.err


def test_details_opt_in(tmp_path, capsys):
    args = [str(path) for path in _files(tmp_path)]
    assert cli.main(args + ["--details"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["local_status_changes"][0]["name"] == "a"
    with pytest.raises(SystemExit) as caught:
        cli.main(args + ["--d"])
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


def test_subprocess(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.integrations.dependency_review_cli",
            *map(str, _files(tmp_path)),
        ],
        check=True,
        text=True,
        capture_output=True,
        timeout=15,
    )
    assert result.stderr == ""
    assert json.loads(result.stdout)["status_transitions"] == {
        _transition(ReviewStatus.MISMATCH, ReviewStatus.SATISFIED): 1
    }
