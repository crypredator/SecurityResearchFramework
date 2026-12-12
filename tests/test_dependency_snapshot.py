"""Synthetic tests for local dependency declarations and exact-byte provenance."""

import json
from dataclasses import FrozenInstanceError

import pytest

from srf.integrations.artifact_integrity import ArtifactKind
from srf.integrations.artifact_metadata_export import export_public_metadata
from srf.integrations.dependency_snapshot import (
    MAX_PACKAGES,
    MAX_SNAPSHOT_BYTES,
    PackageDeclaration,
    SnapshotError,
    VersionTextChange,
    compare_dependency_snapshots,
    parse_dependency_snapshot,
)


def _payload(*pairs):
    return json.dumps(
        [{"name": name, "version": version} for name, version in pairs]
    ).encode()


def _snapshot(*pairs):
    return parse_dependency_snapshot(_payload(*pairs))


def test_normalized_sorted_inventory_and_receipt():
    payload = _payload(("Zeta", "2.0"), ("Alpha__Tools", "1.0rc1"))
    result = parse_dependency_snapshot(payload)
    assert result.packages == (
        PackageDeclaration("alpha-tools", "1.0rc1"),
        PackageDeclaration("zeta", "2.0"),
    )
    assert result.receipt.kind is ArtifactKind.DEPENDENCY_METADATA
    assert result.receipt.matches(payload)


def test_same_inventory_different_original_bytes():
    first = _snapshot(("Alpha_Tools", "1"), ("Beta", "2"))
    second = _snapshot(("beta", "2"), ("alpha-tools", "1"))
    assert first.packages == second.packages
    assert first.receipt != second.receipt
    diff = compare_dependency_snapshots(first, second)
    assert (diff.added, diff.removed, diff.changed) == ((), (), ())


def test_difference_sorted_and_directional():
    before = _snapshot(("z-old", "1"), ("B", "1"), ("a-old", "2"), ("C", "3"))
    after = _snapshot(("Z-New", "2"), ("c", "4"), ("b", "1"), ("A-New", "1"))
    diff = compare_dependency_snapshots(before, after)
    assert diff.added == (
        PackageDeclaration("a-new", "1"),
        PackageDeclaration("z-new", "2"),
    )
    assert diff.removed == (
        PackageDeclaration("a-old", "2"),
        PackageDeclaration("z-old", "1"),
    )
    assert diff.changed == (VersionTextChange("c", "3", "4"),)
    reverse = compare_dependency_snapshots(after, before)
    assert reverse.added == diff.removed
    assert reverse.removed == diff.added
    assert reverse.changed == (VersionTextChange("c", "4", "3"),)


def test_equivalent_version_text_is_not_silently_discarded():
    diff = compare_dependency_snapshots(_snapshot(("a", "1")), _snapshot(("A", "1.0")))
    assert diff.changed == (VersionTextChange("a", "1", "1.0"),)


def test_empty_inventory():
    empty = _snapshot()
    one = _snapshot(("a", "1"))
    assert empty.packages == ()
    assert compare_dependency_snapshots(empty, empty).changed == ()
    assert compare_dependency_snapshots(empty, one).added == one.packages
    assert compare_dependency_snapshots(one, empty).removed == one.packages


@pytest.mark.parametrize("version", ["1!2.0", "1.2+local.1", "v1.0", "2.0.post1"])
def test_valid_version_preserved(version):
    assert _snapshot(("a", version)).packages[0].version == version


@pytest.mark.parametrize("payload", [b"", b"\xff", b"{", b"[" * 1500 + b"]" * 1500])
def test_bad_json_rejected_without_caught_context(payload):
    with pytest.raises(SnapshotError) as caught:
        parse_dependency_snapshot(payload)
    assert caught.value.__context__ is None


@pytest.mark.parametrize("payload", [None, "[]", bytearray(b"[]"), memoryview(b"[]")])
def test_not_exact_bytes(payload):
    with pytest.raises(SnapshotError, match="invalid snapshot payload"):
        parse_dependency_snapshot(payload)


@pytest.mark.parametrize(
    "payload",
    [
        b"{}",
        b"null",
        b"42",
        b"[null]",
        b"[1]",
        b'[{"name":"a"}]',
        b'[{"version":"1"}]',
        b'[{"name":"a","version":"1","extra":true}]',
    ],
)
def test_invalid_schema(payload):
    with pytest.raises(SnapshotError):
        parse_dependency_snapshot(payload)


def test_duplicate_json_key_rejected():
    with pytest.raises(SnapshotError, match="duplicate snapshot field"):
        parse_dependency_snapshot(b'[{"name":"a","name":"b","version":"1"}]')


def test_duplicate_normalized_name_rejected():
    with pytest.raises(SnapshotError, match="duplicate package name"):
        _snapshot(("Alpha.Tools", "1"), ("alpha__tools", "1"))


@pytest.mark.parametrize("name", ["", "-abc", "abc-", "a b", "a/b", "é", "x" * 129, 1])
def test_bad_names(name):
    with pytest.raises(SnapshotError, match="invalid package name"):
        _snapshot((name, "1"))


@pytest.mark.parametrize("version", ["", " 1", "1\n", "https://x", "abc", "1" * 129, 1])
def test_bad_versions(version):
    with pytest.raises(SnapshotError, match="invalid package version") as caught:
        _snapshot(("a", version))
    assert caught.value.__context__ is None


def test_byte_budget_boundary():
    payload = b"[]" + b" " * (MAX_SNAPSHOT_BYTES - 2)
    assert parse_dependency_snapshot(payload).receipt.matches(payload)
    with pytest.raises(SnapshotError, match="invalid snapshot payload"):
        parse_dependency_snapshot(payload + b" ")


def test_inventory_count_boundary():
    entries = [(f"p{i}", "1") for i in range(MAX_PACKAGES)]
    assert len(_snapshot(*entries).packages) == MAX_PACKAGES
    with pytest.raises(SnapshotError, match="invalid snapshot inventory"):
        _snapshot(*entries, ("extra", "1"))


def test_invalid_comparison_input():
    valid = _snapshot()
    for before, after in ((valid, None), (None, valid)):
        with pytest.raises(SnapshotError, match="invalid snapshot"):
            compare_dependency_snapshots(before, after)


def test_local_fields_not_in_repr_or_public_projection():
    snapshot = _snapshot(("synthetic-private-name", "1.2+private"))
    diff = compare_dependency_snapshots(_snapshot(), snapshot)
    for value in (snapshot, snapshot.packages[0], diff):
        assert "synthetic-private-name" not in repr(value)
        assert "1.2+private" not in repr(value)
    assert json.loads(export_public_metadata(snapshot.receipt)) == {
        "schema_version": 1,
        "declared_kind": "dependency_metadata",
        "origin": "caller_supplied",
    }
    assert snapshot.receipt.sha256_hex not in export_public_metadata(snapshot.receipt)


def test_immutable_snapshot_and_declarations():
    snapshot = _snapshot(("a", "1"))
    with pytest.raises(FrozenInstanceError):
        snapshot.packages = ()
    with pytest.raises(FrozenInstanceError):
        snapshot.packages[0].version = "2"
