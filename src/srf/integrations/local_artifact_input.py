"""Bounded integrity recording for caller-selected, already open files."""

import os
import stat
from io import FileIO

from .artifact_integrity import (
    MAX_ARTIFACT_BYTES,
    ArtifactKind,
    ArtifactReceipt,
    record_artifact,
)


class LocalArtifactInputError(ValueError):
    """Fixed-message failure; no receipt is returned."""


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def record_local_file(
    handle: FileIO,
    *,
    kind: ArtifactKind,
    max_bytes: int = MAX_ARTIFACT_BYTES,
) -> ArtifactReceipt:
    """Record a caller-owned regular file without opening or retaining a path.

    The caller must exclusively control the handle during the call. Metadata
    checks are best effort, not a stable-snapshot or authenticity guarantee.
    """
    if type(kind) is not ArtifactKind:
        raise TypeError("invalid artifact kind")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_ARTIFACT_BYTES:
        raise ValueError("invalid artifact budget")
    if type(handle) is not FileIO:
        raise TypeError("artifact requires an open binary FileIO")
    try:
        if handle.closed or not handle.readable():
            raise LocalArtifactInputError("artifact handle is not readable")
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise LocalArtifactInputError("artifact is not a regular file")
        if handle.tell() != 0:
            raise LocalArtifactInputError("artifact handle must start at zero")
        if not 0 <= before.st_size <= max_bytes:
            raise LocalArtifactInputError("artifact exceeds budget")
        data = handle.read(max_bytes + 1)
        if data is None or len(data) != before.st_size:
            raise LocalArtifactInputError("artifact length changed or incomplete")
        if handle.read(1) != b"":
            raise LocalArtifactInputError("artifact length changed or incomplete")
        after = os.fstat(handle.fileno())
        if _identity(before) != _identity(after):
            raise LocalArtifactInputError("artifact metadata changed")
    except LocalArtifactInputError:
        raise
    except (OSError, ValueError):
        # Do not retain the caught OS exception as implicit context.
        pass
    else:
        return record_artifact(data, kind=kind, max_bytes=max_bytes)
    raise LocalArtifactInputError("artifact read failed") from None
