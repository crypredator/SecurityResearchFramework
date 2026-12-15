"""Standalone receipt privacy regression tests using synthetic data."""

import io
import json
from types import SimpleNamespace

import pytest

from srf.integrations import local_artifact_input as intake
from srf.integrations.artifact_integrity import ArtifactKind, record_artifact


@pytest.mark.parametrize("kind", list(ArtifactKind))
def test_public_projection_is_closed(kind):
    first = record_artifact(b"synthetic-private-marker", kind=kind)
    second = record_artifact(b"another fixture", kind=kind)
    assert first != second
    assert (
        first.public_summary()
        == second.public_summary()
        == {
            "declared_kind": kind.value,
            "origin": "caller_supplied",
        }
    )
    encoded = json.dumps(first.public_summary())
    assert first.sha256_hex not in encoded
    assert "synthetic-private-marker" not in encoded


def test_matching_digest_does_not_change_declared_origin():
    data = b"synthetic"
    receipt = record_artifact(data, kind=ArtifactKind.SOURCE)
    assert receipt.matches(data)
    assert receipt.public_summary()["origin"] == "caller_supplied"


def test_os_exception_context_not_retained(tmp_path, monkeypatch):
    path = tmp_path / "synthetic-private-marker"
    path.write_bytes(b"fixture")

    def fail(_fd):
        raise OSError("synthetic-private-marker")

    with io.FileIO(path, "rb") as handle:
        monkeypatch.setattr(intake, "os", SimpleNamespace(fstat=fail))
        with pytest.raises(intake.LocalArtifactInputError) as caught:
            intake.record_local_file(handle, kind=ArtifactKind.SOURCE)

    error = caught.value
    assert str(error) == "artifact read failed"
    assert error.__cause__ is None
    assert error.__context__ is None
    assert error.__suppress_context__
