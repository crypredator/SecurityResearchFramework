"""Synthetic tests for the local human rating record."""

import json
from dataclasses import FrozenInstanceError

import pytest

from srf.storage.manual_review_record import (
    MAX_RECORD_BYTES,
    ManualReviewRecord,
    ReviewRating,
    ReviewRecordError,
    decode_local_record,
    encode_local_record,
)

RATINGS = (
    ReviewRating.PASS,
    ReviewRating.FAIL,
    ReviewRating.UNKNOWN,
    ReviewRating.PASS,
    ReviewRating.UNKNOWN,
    ReviewRating.FAIL,
    ReviewRating.PASS,
    ReviewRating.UNKNOWN,
)


def _record():
    return ManualReviewRecord("case-01", "reviewer_1", "v.1", RATINGS)


def _payload(**changes):
    data = json.loads(encode_local_record(_record()))
    data.update(changes)
    return json.dumps(data).encode("utf-8")


def test_round_trip():
    original = _record()
    encoded = encode_local_record(original)
    assert decode_local_record(encoded) == original
    assert encode_local_record(decode_local_record(encoded)) == encoded
    assert json.loads(encoded) == {
        "schema_version": 1,
        "case_id": "case-01",
        "reviewer_id": "reviewer_1",
        "packet_version": "v.1",
        "ratings": [rating.value for rating in RATINGS],
    }


def test_immutable_and_local_only():
    record = _record()
    with pytest.raises(FrozenInstanceError):
        record.case_id = "other"
    assert "case-01" not in repr(record)
    assert "reviewer_1" not in repr(record)
    assert not hasattr(record, "public_summary")


@pytest.mark.parametrize("value", ["", "a" * 65, "a b", "a/b", "é", None, 1, True])
def test_bad_labels(value):
    with pytest.raises(ReviewRecordError, match="invalid review label"):
        ManualReviewRecord(value, "reviewer", "v1", RATINGS)


def test_label_boundary():
    record = ManualReviewRecord("a" * 64, "_", "-", RATINGS)
    assert decode_local_record(encode_local_record(record)) == record


@pytest.mark.parametrize("value", [(), RATINGS[:7], RATINGS + RATINGS, list(RATINGS)])
def test_bad_rating_shape(value):
    with pytest.raises(ReviewRecordError, match="invalid review ratings"):
        ManualReviewRecord("case", "reviewer", "v1", value)


def test_strings_are_not_enum_members():
    with pytest.raises(ReviewRecordError, match="invalid review ratings"):
        ManualReviewRecord("case", "reviewer", "v1", ("pass",) * 8)


@pytest.mark.parametrize("value", [None, {}, "private"])
def test_wrong_record(value):
    with pytest.raises(ReviewRecordError, match="invalid review record"):
        encode_local_record(value)


@pytest.mark.parametrize("value", [None, "", b"", bytearray(b"{}"), b" " * 4097])
def test_bad_payload(value):
    with pytest.raises(ReviewRecordError, match="invalid review payload"):
        decode_local_record(value)


def test_exact_payload_limit():
    encoded = encode_local_record(_record())
    padded = encoded + b" " * (MAX_RECORD_BYTES - len(encoded))
    assert decode_local_record(padded) == _record()


@pytest.mark.parametrize("value", [b"{", b"\xff", b"[" * 1500, b"NaN"])
def test_invalid_json(value):
    with pytest.raises(ReviewRecordError):
        decode_local_record(value)


@pytest.mark.parametrize("version", [True, 1.0, "1", 2, None])
def test_invalid_version(version):
    with pytest.raises(ReviewRecordError, match="invalid review version"):
        decode_local_record(_payload(schema_version=version))


def test_extra_field():
    with pytest.raises(ReviewRecordError, match="invalid review schema"):
        decode_local_record(_payload(private="synthetic-marker"))


def test_missing_field():
    data = json.loads(encode_local_record(_record()))
    del data["case_id"]
    with pytest.raises(ReviewRecordError, match="invalid review schema"):
        decode_local_record(json.dumps(data).encode())


@pytest.mark.parametrize("ratings", [None, "pass", [1] * 8, ["pass"] * 7])
def test_invalid_decoded_ratings(ratings):
    with pytest.raises(ReviewRecordError, match="invalid review ratings"):
        decode_local_record(_payload(ratings=ratings))


def test_invalid_rating_value_does_not_retain_marker():
    with pytest.raises(ReviewRecordError) as caught:
        decode_local_record(_payload(ratings=["synthetic-marker"] * 8))
    assert "synthetic-marker" not in str(caught.value)
    assert caught.value.__context__ is None


def test_duplicate_field():
    encoded = encode_local_record(_record())
    duplicate = b'{"schema_version":1,' + encoded[1:]
    with pytest.raises(ReviewRecordError, match="duplicate review field"):
        decode_local_record(duplicate)


def test_wrong_decoded_label():
    with pytest.raises(ReviewRecordError, match="invalid review label"):
        decode_local_record(_payload(reviewer_id="synthetic private marker"))
