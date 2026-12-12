"""Local-only serialization of human-entered report review ratings."""

import json
import re
from dataclasses import dataclass
from enum import StrEnum

MAX_RECORD_BYTES = 4096
_LABEL = re.compile(r"[A-Za-z0-9._-]{1,64}")
_KEYS = frozenset(
    {"schema_version", "case_id", "reviewer_id", "packet_version", "ratings"}
)


class ReviewRating(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


class ReviewRecordError(ValueError):
    """Fixed-message local record validation error."""


def _validate_label(value: str) -> None:
    if type(value) is not str or _LABEL.fullmatch(value) is None:
        raise ReviewRecordError("invalid review label")


@dataclass(frozen=True, slots=True, repr=False)
class ManualReviewRecord:
    """Human-entered ratings, not a finding or an authenticated review."""

    case_id: str
    reviewer_id: str
    packet_version: str
    ratings: tuple[ReviewRating, ...]

    def __post_init__(self) -> None:
        for label in (self.case_id, self.reviewer_id, self.packet_version):
            _validate_label(label)
        if (
            type(self.ratings) is not tuple
            or len(self.ratings) != 8
            or any(type(rating) is not ReviewRating for rating in self.ratings)
        ):
            raise ReviewRecordError("invalid review ratings")


def encode_local_record(record: ManualReviewRecord) -> bytes:
    """Serialize a local-only record; no storage or sharing is performed."""
    if type(record) is not ManualReviewRecord:
        raise ReviewRecordError("invalid review record")
    record.__post_init__()
    return json.dumps(
        {
            "schema_version": 1,
            "case_id": record.case_id,
            "reviewer_id": record.reviewer_id,
            "packet_version": record.packet_version,
            "ratings": [rating.value for rating in record.ratings],
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewRecordError("duplicate review field")
        result[key] = value
    return result


def decode_local_record(payload: bytes) -> ManualReviewRecord:
    """Read bounded JSON bytes without interpreting report evidence."""
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_RECORD_BYTES:
        raise ReviewRecordError("invalid review payload")
    try:
        data = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if type(data) is not dict or data.keys() != _KEYS:
            raise ReviewRecordError("invalid review schema")
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise ReviewRecordError("invalid review version")
        raw = data["ratings"]
        if type(raw) is not list or any(type(value) is not str for value in raw):
            raise ReviewRecordError("invalid review ratings")
        return ManualReviewRecord(
            case_id=data["case_id"],
            reviewer_id=data["reviewer_id"],
            packet_version=data["packet_version"],
            ratings=tuple(ReviewRating(value) for value in raw),
        )
    except ReviewRecordError:
        raise
    except (ValueError, TypeError, RecursionError):
        pass
    raise ReviewRecordError("invalid review JSON") from None
