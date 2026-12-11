"""Synthetic tests for the standalone local integrity primitive."""

from dataclasses import FrozenInstanceError
from hashlib import sha256

import pytest

from srf.integrations.artifact_integrity import (
    MAX_ARTIFACT_BYTES,
    ArtifactKind,
    ArtifactReceipt,
    record_artifact,
)


@pytest.mark.parametrize("kind", list(ArtifactKind))
def test_exact_bytes(kind):
    data = b"synthetic fixture\r\n"
    receipt = record_artifact(data, kind=kind)
    assert receipt.byte_length == len(data)
    assert receipt.sha256_hex == sha256(data).hexdigest()
    assert receipt.matches(data)
    assert not receipt.matches(data.replace(b"\r", b""))
    assert not receipt.matches(b"x" + data[1:])
    assert receipt == record_artifact(data, kind=kind)


def test_empty_and_exact_budget():
    kind = ArtifactKind.SOURCE
    assert record_artifact(b"", kind=kind).matches(b"")
    assert record_artifact(b"abc", kind=kind, max_bytes=3).matches(b"abc")
    with pytest.raises(ValueError, match="exceeds budget"):
        record_artifact(b"abcd", kind=kind, max_bytes=3)


def test_hard_cap():
    kind = ArtifactKind.CONFIGURATION
    data = bytes(MAX_ARTIFACT_BYTES)
    assert record_artifact(data, kind=kind).matches(data)
    with pytest.raises(ValueError, match="exceeds budget"):
        record_artifact(data + b"x", kind=kind)


@pytest.mark.parametrize("budget", [0, -1, True, 1.0, "8", MAX_ARTIFACT_BYTES + 1])
def test_bad_budget(budget):
    with pytest.raises(ValueError, match="invalid artifact budget"):
        record_artifact(b"", kind=ArtifactKind.SOURCE, max_bytes=budget)


@pytest.mark.parametrize("data", ["synthetic", bytearray(b"x"), memoryview(b"x"), None])
def test_bad_payload(data):
    with pytest.raises(TypeError, match="immutable bytes"):
        record_artifact(data, kind=ArtifactKind.SOURCE)


def test_declared_kind_and_invalid_kind():
    with pytest.raises(TypeError, match="invalid artifact kind"):
        record_artifact(b"x", kind="source")
    with pytest.raises(TypeError, match="invalid artifact kind"):
        ArtifactReceipt("source", 1, "a" * 64)


@pytest.mark.parametrize("digest", ["", "A" * 64, "g" * 64, None])
def test_invalid_digest(digest):
    with pytest.raises(ValueError, match="invalid artifact digest"):
        ArtifactReceipt(ArtifactKind.SOURCE, 1, digest)


@pytest.mark.parametrize("length", [-1, True, 1.0, MAX_ARTIFACT_BYTES + 1])
def test_invalid_length(length):
    with pytest.raises(ValueError, match="invalid artifact length"):
        ArtifactReceipt(ArtifactKind.SOURCE, length, "a" * 64)


def test_privacy_and_immutability():
    data = b"synthetic-private-marker"
    receipt = record_artifact(data, kind=ArtifactKind.CONFIGURATION)
    assert receipt.public_summary() == {
        "declared_kind": "configuration",
        "origin": "caller_supplied",
    }
    assert receipt.sha256_hex not in repr(receipt)
    assert "synthetic-private-marker" not in repr(receipt)
    assert not hasattr(receipt, "payload")
    summary = receipt.public_summary()
    summary["origin"] = "modified"
    assert receipt.public_summary()["origin"] == "caller_supplied"
    with pytest.raises(FrozenInstanceError):
        receipt.byte_length = 1
