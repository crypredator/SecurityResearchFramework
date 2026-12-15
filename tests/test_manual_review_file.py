"""Synthetic tests for caller-controlled review file persistence."""

import io
import os
from types import SimpleNamespace

import pytest

from srf.storage import manual_review_file as adapter
from srf.storage.manual_review_record import (
    MAX_RECORD_BYTES,
    ManualReviewRecord,
    ReviewRating,
    ReviewRecordError,
    encode_local_record,
)

RECORD = ManualReviewRecord(
    "case-01",
    "reviewer-01",
    "v1",
    (ReviewRating.PASS, ReviewRating.FAIL, ReviewRating.UNKNOWN) * 2
    + (ReviewRating.PASS, ReviewRating.UNKNOWN),
)


def test_exclusive_create_round_trip(tmp_path):
    path = tmp_path / "synthetic.json"
    payload = encode_local_record(RECORD)
    with io.FileIO(path, "xb") as handle:
        adapter.save_local_review(handle, RECORD)
        assert not handle.closed
        assert handle.tell() == len(payload)
    assert path.read_bytes() == payload
    with io.FileIO(path, "rb") as handle:
        assert adapter.load_local_review(handle) == RECORD
        assert not handle.closed
        assert handle.tell() == len(payload)


def test_exclusive_create_refuses_existing_file(tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        io.FileIO(path, "xb")
    assert path.read_bytes() == b"existing"


def test_nonempty_destination_not_modified(tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"existing")
    with io.FileIO(path, "r+b") as handle:
        with pytest.raises(adapter.ReviewFileError, match="destination is not empty"):
            adapter.save_local_review(handle, RECORD)
        assert handle.tell() == 0
    assert path.read_bytes() == b"existing"


def test_invalid_record_does_not_write(tmp_path):
    path = tmp_path / "synthetic.json"
    with io.FileIO(path, "xb") as handle:
        with pytest.raises(ReviewRecordError):
            adapter.save_local_review(handle, None)
        assert handle.tell() == 0
    assert path.read_bytes() == b""


@pytest.mark.parametrize("value", [None, "synthetic/path", io.BytesIO(), 1])
@pytest.mark.parametrize("writing", [False, True])
def test_wrong_handle(value, writing):
    with pytest.raises(adapter.ReviewFileError, match="binary FileIO"):
        if writing:
            adapter.save_local_review(value, RECORD)
        else:
            adapter.load_local_review(value)


@pytest.mark.parametrize("writing", [False, True])
def test_closed_handle(tmp_path, writing):
    path = tmp_path / "synthetic.json"
    with io.FileIO(path, "xb") as handle:
        pass
    with pytest.raises(adapter.ReviewFileError, match="not accessible"):
        if writing:
            adapter.save_local_review(handle, RECORD)
        else:
            adapter.load_local_review(handle)


def test_wrong_access_modes(tmp_path):
    path = tmp_path / "synthetic.json"
    with io.FileIO(path, "xb") as handle:
        with pytest.raises(adapter.ReviewFileError, match="not accessible"):
            adapter.load_local_review(handle)
    with io.FileIO(path, "rb") as handle:
        with pytest.raises(adapter.ReviewFileError, match="not accessible"):
            adapter.save_local_review(handle, RECORD)


@pytest.mark.parametrize("writing", [False, True])
def test_nonzero_offset(tmp_path, writing):
    path = tmp_path / "synthetic.json"
    path.write_bytes(encode_local_record(RECORD))
    with io.FileIO(path, "r+b") as handle:
        handle.seek(1)
        with pytest.raises(adapter.ReviewFileError, match="start at zero"):
            if writing:
                adapter.save_local_review(handle, RECORD)
            else:
                adapter.load_local_review(handle)
        assert handle.tell() == 1


@pytest.mark.parametrize("writing", [False, True])
def test_pipe_rejected_without_io(writing):
    read_fd, write_fd = os.pipe()
    try:
        if writing:
            with io.FileIO(write_fd, "wb", closefd=False) as handle:
                with pytest.raises(adapter.ReviewFileError, match="regular file"):
                    adapter.save_local_review(handle, RECORD)
        else:
            with io.FileIO(read_fd, "rb", closefd=False) as handle:
                with pytest.raises(adapter.ReviewFileError, match="regular file"):
                    adapter.load_local_review(handle)
    finally:
        os.close(read_fd)
        os.close(write_fd)


@pytest.mark.parametrize("size", [0, MAX_RECORD_BYTES + 1])
def test_invalid_file_size(tmp_path, size):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b" " * size)
    with io.FileIO(path, "rb") as handle:
        with pytest.raises(adapter.ReviewFileError, match="invalid review file size"):
            adapter.load_local_review(handle)
        assert handle.tell() == 0


def test_exact_cap(tmp_path):
    path = tmp_path / "synthetic.json"
    payload = encode_local_record(RECORD)
    path.write_bytes(payload + b" " * (MAX_RECORD_BYTES - len(payload)))
    with io.FileIO(path, "rb") as handle:
        assert adapter.load_local_review(handle) == RECORD


def test_invalid_json_propagates_decoder_failure(tmp_path):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"{invalid")
    with io.FileIO(path, "rb") as handle:
        with pytest.raises(ReviewRecordError):
            adapter.load_local_review(handle)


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


@pytest.mark.parametrize("size_delta", [-1, 1])
def test_inconsistent_read_size(tmp_path, monkeypatch, size_delta):
    path = tmp_path / "synthetic.json"
    path.write_bytes(encode_local_record(RECORD))
    with io.FileIO(path, "rb") as handle:
        info = os.fstat(handle.fileno())
        before = _stat_copy(info, st_size=info.st_size + size_delta)
        monkeypatch.setattr(adapter, "os", SimpleNamespace(fstat=lambda _: before))
        with pytest.raises(adapter.ReviewFileError, match="incomplete or changed"):
            adapter.load_local_review(handle)


def test_metadata_change(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.json"
    path.write_bytes(encode_local_record(RECORD))
    with io.FileIO(path, "rb") as handle:
        before = os.fstat(handle.fileno())
        after = _stat_copy(before, st_mtime_ns=before.st_mtime_ns + 1)
        values = iter((before, after))
        monkeypatch.setattr(
            adapter, "os", SimpleNamespace(fstat=lambda _: next(values))
        )
        with pytest.raises(adapter.ReviewFileError, match="metadata changed"):
            adapter.load_local_review(handle)


class _SyntheticHandle:
    closed = False

    def __init__(self, *, reads=(), written=0, position=0):
        self.reads = iter(reads)
        self.written = written
        self.position = position
        self.read_sizes = []
        self.write_calls = []

    def readable(self):
        return True

    def writable(self):
        return True

    def fileno(self):
        return 0

    def tell(self):
        return self.position

    def read(self, size):
        self.read_sizes.append(size)
        return next(self.reads)

    def write(self, payload):
        self.write_calls.append(payload)
        return self.written


@pytest.mark.parametrize("first,extra", [(None, b""), (b"abc", b"x")])
def test_incomplete_or_extra_read(tmp_path, monkeypatch, first, extra):
    path = tmp_path / "synthetic.json"
    path.write_bytes(b"abc")
    info = path.stat()
    handle = _SyntheticHandle(reads=(first, extra))
    monkeypatch.setattr(adapter, "FileIO", _SyntheticHandle)
    monkeypatch.setattr(adapter, "os", SimpleNamespace(fstat=lambda _: info))
    with pytest.raises(adapter.ReviewFileError, match="incomplete or changed"):
        adapter.load_local_review(handle)
    assert handle.read_sizes == (
        [MAX_RECORD_BYTES + 1] if first is None else [MAX_RECORD_BYTES + 1, 1]
    )


@pytest.mark.parametrize("written", [None, 1])
def test_short_write(tmp_path, monkeypatch, written):
    path = tmp_path / "synthetic.json"
    path.touch()
    handle = _SyntheticHandle(written=written)
    monkeypatch.setattr(adapter, "FileIO", _SyntheticHandle)
    monkeypatch.setattr(adapter, "os", SimpleNamespace(fstat=lambda _: path.stat()))
    with pytest.raises(adapter.ReviewFileError, match="incomplete review write"):
        adapter.save_local_review(handle, RECORD)
    assert handle.write_calls == [encode_local_record(RECORD)]


@pytest.mark.parametrize("wrong_size", [False, True])
def test_inconsistent_write(tmp_path, monkeypatch, wrong_size):
    path = tmp_path / "synthetic.json"
    path.touch()
    before = path.stat()
    size = len(encode_local_record(RECORD))
    after = _stat_copy(before, st_size=size - int(wrong_size))
    values = iter((before, after))
    handle = _SyntheticHandle(written=size, position=0)
    monkeypatch.setattr(adapter, "FileIO", _SyntheticHandle)
    monkeypatch.setattr(adapter, "os", SimpleNamespace(fstat=lambda _: next(values)))
    with pytest.raises(adapter.ReviewFileError, match="inconsistent review write"):
        adapter.save_local_review(handle, RECORD)


@pytest.mark.parametrize("writing", [False, True])
def test_os_error_has_fixed_message_and_no_caught_context(
    tmp_path, monkeypatch, writing
):
    path = tmp_path / "synthetic.json"

    def fail(_):
        raise OSError("synthetic-private-marker")

    with io.FileIO(path, "x+b") as handle:
        monkeypatch.setattr(adapter, "os", SimpleNamespace(fstat=fail))
        with pytest.raises(adapter.ReviewFileError) as caught:
            if writing:
                adapter.save_local_review(handle, RECORD)
            else:
                adapter.load_local_review(handle)
    assert str(caught.value) == (
        "review write failed" if writing else "review read failed"
    )
    assert caught.value.__context__ is None
