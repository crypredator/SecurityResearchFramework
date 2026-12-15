"""Bounded local persistence via caller-owned regular file handles."""

import os
import stat
from io import FileIO

from .manual_review_record import (
    MAX_RECORD_BYTES,
    ManualReviewRecord,
    decode_local_record,
    encode_local_record,
)


class ReviewFileError(ValueError):
    """Fixed-message local file adapter failure."""


def _check_handle(handle: FileIO, *, writing: bool) -> os.stat_result:
    if type(handle) is not FileIO:
        raise ReviewFileError("review requires a binary FileIO")
    if handle.closed or not (handle.writable() if writing else handle.readable()):
        raise ReviewFileError("review handle is not accessible")
    info = os.fstat(handle.fileno())
    if not stat.S_ISREG(info.st_mode):
        raise ReviewFileError("review requires a regular file")
    if handle.tell() != 0:
        raise ReviewFileError("review handle must start at zero")
    return info


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def save_local_review(handle: FileIO, record: ManualReviewRecord) -> None:
    """Write to a caller-selected empty file; failure can leave partial data."""
    payload = encode_local_record(record)
    try:
        before = _check_handle(handle, writing=True)
        if before.st_size != 0:
            raise ReviewFileError("review destination is not empty")
        if handle.write(payload) != len(payload):
            raise ReviewFileError("incomplete review write")
        after = os.fstat(handle.fileno())
        if after.st_size != len(payload) or handle.tell() != len(payload):
            raise ReviewFileError("inconsistent review write")
    except ReviewFileError:
        raise
    except (OSError, ValueError):
        pass
    else:
        return
    raise ReviewFileError("review write failed") from None


def load_local_review(handle: FileIO) -> ManualReviewRecord:
    """Read bounded bytes from a caller-selected regular file."""
    try:
        before = _check_handle(handle, writing=False)
        if not 1 <= before.st_size <= MAX_RECORD_BYTES:
            raise ReviewFileError("invalid review file size")
        payload = handle.read(MAX_RECORD_BYTES + 1)
        if payload is None or len(payload) != before.st_size:
            raise ReviewFileError("incomplete or changed review read")
        if handle.read(1) != b"":
            raise ReviewFileError("incomplete or changed review read")
        if _identity(os.fstat(handle.fileno())) != _identity(before):
            raise ReviewFileError("review file metadata changed")
    except ReviewFileError:
        raise
    except (OSError, ValueError):
        pass
    else:
        return decode_local_record(payload)
    raise ReviewFileError("review read failed") from None
