"""Synthetic tests of bounded local file integrity recording."""

import io
import os
from types import SimpleNamespace

import pytest

from srf.integrations import local_artifact_input as intake
from srf.integrations.artifact_integrity import (
    MAX_ARTIFACT_BYTES,
    ArtifactKind,
    record_artifact,
)

KIND = ArtifactKind.CONFIGURATION


@pytest.mark.parametrize("data", [b"", b"fixture\r\n\x00\xff", bytes(1024)])
@pytest.mark.parametrize("kind", list(ArtifactKind))
def test_exact_receipt(tmp_path, data, kind):
    path = tmp_path / "synthetic.bin"
    path.write_bytes(data)
    with io.FileIO(path, "rb") as handle:
        receipt = intake.record_local_file(handle, kind=kind)
        assert not handle.closed
        assert handle.tell() == len(data)
    assert receipt == record_artifact(data, kind=kind)


def test_hard_cap(tmp_path):
    path = tmp_path / "synthetic.bin"
    path.write_bytes(bytes(MAX_ARTIFACT_BYTES))
    with io.FileIO(path, "rb") as handle:
        receipt = intake.record_local_file(handle, kind=KIND)
        assert receipt.byte_length == MAX_ARTIFACT_BYTES
    with path.open("ab") as stream:
        stream.write(b"x")
    with io.FileIO(path, "rb") as handle:
        with pytest.raises(intake.LocalArtifactInputError, match="exceeds budget"):
            intake.record_local_file(handle, kind=KIND)
        assert handle.tell() == 0


def test_reduced_budget(tmp_path):
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"abc")
    with io.FileIO(path, "rb") as handle:
        with pytest.raises(intake.LocalArtifactInputError, match="exceeds budget"):
            intake.record_local_file(handle, kind=KIND, max_bytes=2)
        assert handle.tell() == 0
        assert intake.record_local_file(handle, kind=KIND, max_bytes=3).byte_length == 3


@pytest.mark.parametrize("budget", [0, -1, True, 1.0, MAX_ARTIFACT_BYTES + 1])
def test_bad_budget(budget):
    with pytest.raises(ValueError, match="invalid artifact budget"):
        intake.record_local_file(None, kind=KIND, max_bytes=budget)


def test_bad_kind():
    with pytest.raises(TypeError, match="invalid artifact kind"):
        intake.record_local_file(None, kind="configuration")


@pytest.mark.parametrize("value", [None, "synthetic/path", io.BytesIO(b"x"), 1])
def test_bad_handle(value):
    with pytest.raises(TypeError, match="open binary FileIO"):
        intake.record_local_file(value, kind=KIND)


def test_nonzero_and_closed_handle(tmp_path):
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"abc")
    with io.FileIO(path, "rb") as handle:
        handle.seek(1)
        with pytest.raises(intake.LocalArtifactInputError, match="start at zero"):
            intake.record_local_file(handle, kind=KIND)
        assert handle.tell() == 1
    with pytest.raises(intake.LocalArtifactInputError, match="not readable"):
        intake.record_local_file(handle, kind=KIND)


def test_write_only_handle(tmp_path):
    with io.FileIO(tmp_path / "synthetic.bin", "wb") as handle:
        with pytest.raises(intake.LocalArtifactInputError, match="not readable"):
            intake.record_local_file(handle, kind=KIND)


def test_pipe_rejected_without_read():
    read_fd, write_fd = os.pipe()
    try:
        with io.FileIO(read_fd, "rb") as handle:
            with pytest.raises(
                intake.LocalArtifactInputError, match="not a regular file"
            ):
                intake.record_local_file(handle, kind=KIND)
    finally:
        os.close(write_fd)


def _stat_copy(info, **changes):
    values = {
        name: getattr(info, name)
        for name in (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
    }
    values.update(changes)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("field", ["st_ino", "st_mtime_ns", "st_ctime_ns", "st_size"])
def test_changed_metadata(tmp_path, monkeypatch, field):
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"abc")
    with io.FileIO(path, "rb") as handle:
        before = os.fstat(handle.fileno())
        after = _stat_copy(before, **{field: getattr(before, field) + 1})
        values = iter((before, after))
        monkeypatch.setattr(
            intake, "os", SimpleNamespace(fstat=lambda _fd: next(values))
        )
        with pytest.raises(intake.LocalArtifactInputError, match="metadata changed"):
            intake.record_local_file(handle, kind=KIND)


@pytest.mark.parametrize("reported_size", [2, 4])
def test_inconsistent_size(tmp_path, monkeypatch, reported_size):
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"abc")
    with io.FileIO(path, "rb") as handle:
        before = _stat_copy(os.fstat(handle.fileno()), st_size=reported_size)
        monkeypatch.setattr(intake, "os", SimpleNamespace(fstat=lambda _fd: before))
        with pytest.raises(intake.LocalArtifactInputError, match="length changed"):
            intake.record_local_file(handle, kind=KIND)


def test_read_failure_sanitized(tmp_path, monkeypatch):
    path = tmp_path / "synthetic-private-name"
    path.write_bytes(b"synthetic-private-content")

    def fail(_fd):
        raise OSError("synthetic-private-name")

    with io.FileIO(path, "rb") as handle:
        monkeypatch.setattr(intake, "os", SimpleNamespace(fstat=fail))
        with pytest.raises(intake.LocalArtifactInputError) as error:
            intake.record_local_file(handle, kind=KIND)
    assert str(error.value) == "artifact read failed"
    assert error.value.__suppress_context__


def test_privacy_summary(tmp_path):
    path = tmp_path / "synthetic-private-name"
    path.write_bytes(b"synthetic-private-content")
    with io.FileIO(path, "rb") as handle:
        receipt = intake.record_local_file(handle, kind=KIND)
    assert receipt.public_summary() == {
        "declared_kind": "configuration",
        "origin": "caller_supplied",
    }
    assert "synthetic-private" not in repr(receipt)
    assert receipt.sha256_hex not in repr(receipt)


def test_growth_detected_at_eof_check(tmp_path, monkeypatch):
    """Model an extra byte arriving between the two bounded reads."""
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"abc")
    info = path.stat()

    class SyntheticHandle:
        closed = False

        def __init__(self):
            self.read_sizes = []

        def readable(self):
            return True

        def fileno(self):
            return 0

        def tell(self):
            return 0

        def read(self, size):
            self.read_sizes.append(size)
            return b"abc" if len(self.read_sizes) == 1 else b"x"

    # Replace the adapter's type and stat dependencies only. This models
    # read ordering, not real filesystem concurrency or snapshot guarantees.
    handle = SyntheticHandle()
    monkeypatch.setattr(intake, "FileIO", SyntheticHandle)
    monkeypatch.setattr(intake, "os", SimpleNamespace(fstat=lambda _fd: info))

    with pytest.raises(intake.LocalArtifactInputError, match="length changed"):
        intake.record_local_file(handle, kind=KIND, max_bytes=3)
    assert handle.read_sizes == [4, 1]
