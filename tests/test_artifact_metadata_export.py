"""Synthetic public metadata export tests."""

import json

import pytest

from srf.integrations.artifact_integrity import ArtifactKind, record_artifact
from srf.integrations.artifact_metadata_export import export_public_metadata


@pytest.mark.parametrize("kind", list(ArtifactKind))
def test_closed_deterministic_export(kind):
    first = record_artifact(b"synthetic-private-marker", kind=kind)
    second = record_artifact(b"different", kind=kind)
    assert first != second
    exported = export_public_metadata(first)
    assert exported == export_public_metadata(first)
    assert exported == export_public_metadata(second)
    assert json.loads(exported) == {
        "schema_version": 1,
        "declared_kind": kind.value,
        "origin": "caller_supplied",
    }
    assert first.sha256_hex not in exported
    assert "synthetic-private-marker" not in exported


@pytest.mark.parametrize("value", [None, {}, "synthetic-private-marker", 1])
def test_invalid_receipt(value):
    with pytest.raises(TypeError, match="^invalid artifact receipt$"):
        export_public_metadata(value)


def test_invalid_kind():
    receipt = record_artifact(b"fixture", kind=ArtifactKind.SOURCE)
    object.__setattr__(receipt, "kind", "synthetic-private-marker")
    with pytest.raises(ValueError, match="^invalid artifact kind$"):
        export_public_metadata(receipt)


def test_does_not_copy_public_summary(monkeypatch):
    receipt = record_artifact(b"fixture", kind=ArtifactKind.SOURCE)
    monkeypatch.setattr(
        type(receipt),
        "public_summary",
        lambda self: {"private": self.sha256_hex},
    )
    assert json.loads(export_public_metadata(receipt)) == {
        "schema_version": 1,
        "declared_kind": "source",
        "origin": "caller_supplied",
    }
