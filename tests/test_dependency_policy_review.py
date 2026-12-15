"""Synthetic tests for offline direct dependency policy comparison."""

import json
import subprocess
import sys

import pytest

from srf.integrations import dependency_policy_review as policy
from srf.integrations.artifact_integrity import ArtifactKind, record_artifact
from srf.integrations.dependency_policy_review import ReviewStatus
from srf.integrations.dependency_snapshot import parse_dependency_snapshot


def manifest(*requirements):
    return ("[project]\ndependencies = " + json.dumps(requirements) + "\n").encode()


def inventory(*pairs):
    return parse_dependency_snapshot(
        json.dumps(
            [{"name": name, "version": version} for name, version in pairs]
        ).encode()
    )


def test_different_sources_and_statuses():
    data = manifest("Alpha_Tools>=1,<2", "b==3", "c>=1", "d")
    observed = inventory(("alpha-tools", "1.5"), ("B", "2"), ("d", "1"))
    result = policy.review_dependency_policy(data, observed)
    assert result.manifest_receipt.kind is ArtifactKind.CONFIGURATION
    assert result.manifest_receipt.matches(data)
    assert result.inventory_receipt == observed.receipt
    assert [entry.status for entry in result.entries] == [
        ReviewStatus.SATISFIED,
        ReviewStatus.MISMATCH,
        ReviewStatus.NOT_LISTED,
        ReviewStatus.SATISFIED,
    ]
    assert result.entries[0].name == "alpha-tools"


@pytest.mark.parametrize(
    ("requirement", "version", "expected"),
    [
        ("a~=1.4", "1.8", ReviewStatus.SATISFIED),
        ("a~=1.4", "2.0", ReviewStatus.MISMATCH),
        ("a!=1.1", "1.1", ReviewStatus.MISMATCH),
        ("a==1.0", "1", ReviewStatus.SATISFIED),
        ("a==1.*", "1.9", ReviewStatus.SATISFIED),
        ("a>=1.0rc1,<2", "1.0rc2", ReviewStatus.SATISFIED),
        ("a>=2", "2.0rc1", ReviewStatus.MISMATCH),
        ("a===1.0", "1", ReviewStatus.MISMATCH),
    ],
)
def test_specifier_membership(requirement, version, expected):
    result = policy.review_dependency_policy(
        manifest(requirement), inventory(("a", version))
    )
    assert result.entries[0].status is expected


@pytest.mark.parametrize(
    ("requirement", "reason"),
    [
        ("a; python_version < '3.12'", "conditional_requirement"),
        ("a[feature]>=1", "extras_requirement"),
        ("a @ https://example.invalid/synthetic-private", "direct_reference"),
    ],
)
def test_not_evaluated_even_when_absent(requirement, reason):
    result = policy.review_dependency_policy(manifest(requirement), inventory())
    assert result.entries[0].status is ReviewStatus.NOT_EVALUATED
    assert result.entries[0].reason == reason
    assert "synthetic-private" not in json.dumps(
        policy.policy_result(result, details=True)
    )


def test_duplicate_declarations_preserved():
    result = policy.review_dependency_policy(
        manifest("a>=1", "A<1"), inventory(("a", "1"))
    )
    assert [entry.status for entry in result.entries] == [
        ReviewStatus.SATISFIED,
        ReviewStatus.MISMATCH,
    ]


def test_empty_explicit_list_and_ignored_optional():
    data = manifest() + b'[project.optional-dependencies]\nextra = ["a"]\n'
    result = policy.review_dependency_policy(data, inventory())
    assert result.entries == ()
    assert all(value == 0 for value in policy.policy_result(result)["counts"].values())


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff",
        b"[",
        b"[other]\na=1",
        b"project=1",
        b"[project]\nname='a'",
        b"[project]\ndependencies=1",
        b"[project]\ndependencies=[1]",
        b"[project]\ndynamic='dependencies'\ndependencies=[]",
        b"[project]\ndynamic=[1]\ndependencies=[]",
        b"[project]\ndynamic=['dependencies']\ndependencies=[]",
        b"[project]\ndependencies=[]\ndependencies=[]",
        manifest(""),
        manifest("a" * 513),
        manifest("a\n"),
        manifest("é"),
        manifest("a>>1"),
        manifest(*(["a"] * 257)),
    ],
)
def test_bad_manifest_fixed_errors(data):
    with pytest.raises(policy.PolicyError) as caught:
        policy.review_dependency_policy(data, inventory())
    assert caught.value.__context__ is None


def test_manifest_budget():
    data = manifest()
    payload = data + b" " * (policy.MAX_SNAPSHOT_BYTES - len(data))
    assert policy.review_dependency_policy(
        payload, inventory()
    ).manifest_receipt.matches(payload)
    with pytest.raises(policy.PolicyError):
        policy.review_dependency_policy(payload + b" ", inventory())


def test_exact_input_types():
    with pytest.raises(policy.PolicyError):
        policy.review_dependency_policy(bytearray(manifest()), inventory())
    with pytest.raises(policy.PolicyError):
        policy.review_dependency_policy(manifest(), None)


def test_cli_default_and_details(tmp_path, capsys):
    source = tmp_path / "synthetic-private-manifest.toml"
    source.write_bytes(manifest("synthetic-private-package>=2"))
    listing = tmp_path / "inventory.json"
    listing.write_text('[{"name":"synthetic-private-package","version":"1"}]')
    assert policy.main([str(source), str(listing)]) == 0
    captured = capsys.readouterr()
    assert "synthetic-private" not in captured.out
    assert captured.err == ""
    data = json.loads(captured.out)
    assert data["counts"][ReviewStatus.MISMATCH.value] == 1
    assert "local_details" not in data
    assert policy.main([str(source), str(listing), "--details"]) == 0
    assert json.loads(capsys.readouterr().out)["local_details"] == [
        {
            "name": "synthetic-private-package",
            "constraint": ">=2",
            "declared_version": "1",
            "status": ReviewStatus.MISMATCH.value,
            "reason": "specifier_membership",
        }
    ]


@pytest.mark.parametrize("kind", ["missing", "directory", "oversize", "bad-toml"])
def test_failed_manifest_cli_no_partial_stdout(tmp_path, capsys, kind):
    source = tmp_path / "synthetic-private-source"
    if kind == "directory":
        source.mkdir()
    elif kind == "oversize":
        source.write_bytes(b" " * (policy.MAX_SNAPSHOT_BYTES + 1))
    elif kind == "bad-toml":
        source.write_bytes(b"[")
    listing = tmp_path / "inventory.json"
    listing.write_bytes(b"[]")
    with pytest.raises(SystemExit) as caught:
        policy.main([str(source), str(listing), "--details"])
    assert caught.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "synthetic-private" not in captured.err


def test_second_read_receipt_mismatch(tmp_path, monkeypatch):
    source = tmp_path / "manifest.toml"
    source.write_bytes(manifest("a"))
    other = record_artifact(manifest("b"), kind=ArtifactKind.CONFIGURATION)
    monkeypatch.setattr(policy, "record_local_file", lambda *a, **k: other)
    with pytest.raises(policy.PolicyError, match="manifest content changed"):
        policy._read_manifest(source)


def test_abbreviated_flag_rejected(capsys):
    with pytest.raises(SystemExit) as caught:
        policy.main(["a", "b", "--d"])
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


def test_actual_subprocess(tmp_path):
    source = tmp_path / "pyproject.toml"
    source.write_bytes(manifest("a>=2"))
    listing = tmp_path / "inventory.json"
    listing.write_bytes(b'[{"name":"a","version":"1"}]')
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.integrations.dependency_policy_review",
            str(source),
            str(listing),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert json.loads(completed.stdout)["counts"][ReviewStatus.MISMATCH.value] == 1
    assert completed.stderr == ""
