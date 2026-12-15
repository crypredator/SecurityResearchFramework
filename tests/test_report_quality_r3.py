"""R3 synthetic report-input quality diagnostic against actual R2 APIs."""

import io
import json
from itertools import combinations

import pytest

from srf.integrations.artifact_integrity import ArtifactKind
from srf.integrations.artifact_metadata_export import export_public_metadata
from srf.integrations.local_artifact_input import record_local_file


def _receipt(path, kind):
    with io.FileIO(path, "rb") as handle:
        return record_local_file(handle, kind=kind)


@pytest.mark.parametrize("kind", list(ArtifactKind))
def test_distinct_bytes_have_same_public_metadata(tmp_path, kind):
    first_path = tmp_path / "synthetic-first"
    second_path = tmp_path / "synthetic-second"
    first_path.write_bytes(b"synthetic benign alpha")
    second_path.write_bytes(b"synthetic benign beta")
    first = _receipt(first_path, kind)
    second = _receipt(second_path, kind)
    assert first != second
    assert export_public_metadata(first) == export_public_metadata(second)
    for receipt in (first, second):
        assert json.loads(export_public_metadata(receipt)) == {
            "schema_version": 1,
            "declared_kind": kind.value,
            "origin": "caller_supplied",
        }


@pytest.mark.parametrize("kind", list(ArtifactKind))
def test_equal_bytes_at_two_paths_are_not_origin_proof(tmp_path, kind):
    first_path = tmp_path / "synthetic-first"
    second_path = tmp_path / "synthetic-second"
    for path in (first_path, second_path):
        path.write_bytes(b"synthetic benign shared bytes")
    first = _receipt(first_path, kind)
    second = _receipt(second_path, kind)
    assert first == second
    exported = export_public_metadata(first)
    assert exported == export_public_metadata(second)
    assert json.loads(exported)["origin"] == "caller_supplied"
    assert first.sha256_hex not in exported
    assert str(first_path) not in exported
    assert str(second_path) not in exported
    assert "synthetic benign shared bytes" not in exported


@pytest.mark.parametrize("first_kind,second_kind", list(combinations(ArtifactKind, 2)))
def test_same_bytes_different_declarations(tmp_path, first_kind, second_kind):
    path = tmp_path / "synthetic-shared"
    path.write_bytes(b"synthetic benign shared bytes")
    first = _receipt(path, first_kind)
    second = _receipt(path, second_kind)
    assert first.sha256_hex == second.sha256_hex
    assert first.byte_length == second.byte_length
    assert export_public_metadata(first) != export_public_metadata(second)
    assert json.loads(export_public_metadata(first))["origin"] == "caller_supplied"
    assert json.loads(export_public_metadata(second))["origin"] == "caller_supplied"
