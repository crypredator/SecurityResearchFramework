"""Offline integrity metadata for explicitly supplied local bytes."""

from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
from hmac import compare_digest

MAX_ARTIFACT_BYTES = 8 * 1024 * 1024


class ArtifactKind(StrEnum):
    """Caller-declared kind, not a verified content classification."""

    SOURCE = "source"
    CONFIGURATION = "configuration"
    DEPENDENCY_METADATA = "dependency_metadata"


def _validate_payload(payload: bytes, max_bytes: int) -> None:
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_ARTIFACT_BYTES:
        raise ValueError("invalid artifact budget")
    if type(payload) is not bytes:
        raise TypeError("artifact must be immutable bytes")
    if len(payload) > max_bytes:
        raise ValueError("artifact exceeds budget")


@dataclass(frozen=True, slots=True)
class ArtifactReceipt:
    """Local reference metadata; not proof of authenticity or authority."""

    kind: ArtifactKind
    byte_length: int = field(repr=False)
    sha256_hex: str = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.kind) is not ArtifactKind:
            raise TypeError("invalid artifact kind")
        if type(self.byte_length) is not int or not (
            0 <= self.byte_length <= MAX_ARTIFACT_BYTES
        ):
            raise ValueError("invalid artifact length")
        digest = self.sha256_hex
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ValueError("invalid artifact digest")

    def matches(self, payload: bytes) -> bool:
        """Compare bytes with a separately trusted local reference."""
        _validate_payload(payload, MAX_ARTIFACT_BYTES)
        return len(payload) == self.byte_length and compare_digest(
            sha256(payload).hexdigest(), self.sha256_hex
        )

    def public_summary(self) -> dict[str, str]:
        """Return non-identifying declared-kind metadata only."""
        return {"declared_kind": self.kind.value, "origin": "caller_supplied"}


def record_artifact(
    payload: bytes,
    *,
    kind: ArtifactKind,
    max_bytes: int = MAX_ARTIFACT_BYTES,
) -> ArtifactReceipt:
    """Record exact supplied bytes without retaining or interpreting them."""
    if type(kind) is not ArtifactKind:
        raise TypeError("invalid artifact kind")
    _validate_payload(payload, max_bytes)
    return ArtifactReceipt(kind, len(payload), sha256(payload).hexdigest())
