"""Synthetic arithmetic and input controls; not independent reviewer results."""

import json
import subprocess
import sys
from dataclasses import replace

import pytest

from srf.storage.manual_review_record import (
    ManualReviewRecord,
    ReviewRating,
    encode_local_record,
)
from srf.storage.review_agreement import PilotError, main, score_review_pilot

P, F, U = ReviewRating.PASS, ReviewRating.FAIL, ReviewRating.UNKNOWN


def _manifest():
    return {
        "schema_version": 1,
        "cases": [
            {"case_id": f"synthetic-case-{i:02}", "packet_version": "v1"}
            for i in range(12)
        ],
        "reviewers": ["synthetic-a", "synthetic-b"],
    }


def _bytes(data=None):
    return json.dumps(_manifest() if data is None else data).encode()


def _records(rating=P):
    return tuple(
        ManualReviewRecord(case["case_id"], reviewer, "v1", (rating,) * 8)
        for case in _manifest()["cases"]
        for reviewer in _manifest()["reviewers"]
    )


def test_complete_agreement_does_not_close_gate():
    result = score_review_pilot(_bytes(), _records())
    assert result["received_records"] == 24
    assert result["criterion_agreement"]["matches"] == 96
    assert result["derived_disposition_agreement"]["matches"] == 12
    assert result["numeric_thresholds_met"] is True
    assert result["independent_gate"] == "hold_pending_human_validation"
    assert result["missing_cases"] == result["disagreements"] == []
    assert result["reviewer_slots"][0]["ratings"] == {
        "pass": 96,
        "fail": 0,
        "unknown": 0,
    }
    assert all(
        item["matches"] == item["paired"] == 12
        for item in result["criterion_agreement"]["per_criterion"]
    )
    assert "synthetic-" not in json.dumps(result)


def test_unknown_agreement_never_becomes_pass():
    result = score_review_pilot(_bytes(), _records(U))
    assert result["criterion_agreement"]["matches"] == 96
    assert result["numeric_thresholds_met"] is True
    assert result["reviewer_slots"][0]["ratings"]["unknown"] == 96
    assert result["reviewer_slots"][0]["derived_dispositions"] == {
        "hold": 12,
        "ready_for_human_review": 0,
    }


@pytest.mark.parametrize(("changes", "expected"), [(9, True), (10, False)])
def test_criterion_threshold(changes, expected):
    records = list(_records(U))
    records[1] = replace(records[1], ratings=(F,) * 8)
    records[3] = replace(
        records[3], ratings=(F,) * (changes - 8) + (U,) * (16 - changes)
    )
    result = score_review_pilot(_bytes(), tuple(records))
    assert result["criterion_agreement"]["matches"] == 96 - changes
    assert result["derived_disposition_agreement"]["matches"] == 12
    assert result["numeric_thresholds_met"] is expected
    assert len(result["disagreements"]) == changes


@pytest.mark.parametrize(("changes", "expected"), [(1, True), (2, False)])
def test_disposition_threshold(changes, expected):
    records = list(_records())
    for index in range(changes):
        slot = 2 * index + 1
        records[slot] = replace(records[slot], ratings=(F,) + (P,) * 7)
    result = score_review_pilot(_bytes(), tuple(records))
    assert result["derived_disposition_agreement"]["matches"] == 12 - changes
    assert result["numeric_thresholds_met"] is expected


def test_missing_records_preserve_denominators():
    result = score_review_pilot(_bytes(), _records()[:-1])
    assert result["criterion_agreement"]["matches"] == 88
    assert result["criterion_agreement"]["paired"] == 88
    assert result["criterion_agreement"]["missing_pairs"] == 8
    assert result["derived_disposition_agreement"]["missing_pairs"] == 1
    assert result["missing_cases"] == [
        {"case_index": 11, "missing_reviewer_slots": [1]}
    ]
    assert result["numeric_thresholds_met"] is False


def test_no_records_is_not_success():
    result = score_review_pilot(_bytes(), ())
    assert result["received_records"] == 0
    assert result["criterion_agreement"]["paired"] == 0
    assert result["criterion_agreement"]["missing_pairs"] == 96
    assert result["derived_disposition_agreement"]["missing_pairs"] == 12
    assert len(result["missing_cases"]) == 12
    assert result["numeric_thresholds_met"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"case_id": "unlisted"},
        {"reviewer_id": "unlisted"},
        {"packet_version": "v2"},
    ],
)
def test_wrong_binding_rejected(change):
    with pytest.raises(PilotError):
        score_review_pilot(_bytes(), (replace(_records()[0], **change),))


def test_duplicate_and_invalid_records():
    record = _records()[0]
    for records in ((record, record), (None,), [record], (record,) * 25):
        with pytest.raises(PilotError):
            score_review_pilot(_bytes(), records)


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b"[]",
        b"{",
        b'{"schema_version":1,"schema_version":1}',
        b" " * (16 * 1024 + 1),
        _bytes({**_manifest(), "schema_version": True}),
        _bytes({**_manifest(), "reviewers": ["same", "same"]}),
        _bytes({**_manifest(), "reviewers": ["x", 1]}),
        _bytes({**_manifest(), "reviewers": ["x", "bad label"]}),
        _bytes({**_manifest(), "cases": _manifest()["cases"][:-1]}),
        _bytes({**_manifest(), "cases": [_manifest()["cases"][0]] * 12}),
        _bytes({**_manifest(), "cases": [{}] * 12}),
        _bytes({**_manifest(), "extra": 1}),
    ],
)
def test_invalid_manifest(payload):
    with pytest.raises(PilotError) as caught:
        score_review_pilot(payload, ())
    assert caught.value.__context__ is None


def test_cli_subprocess(tmp_path):
    manifest = tmp_path / "synthetic-manifest.json"
    manifest.write_bytes(_bytes())
    record = tmp_path / "synthetic-rating.json"
    record.write_bytes(encode_local_record(_records()[0]))
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf.storage.review_agreement",
            str(manifest),
            str(record),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert json.loads(result.stdout) == score_review_pilot(_bytes(), (_records()[0],))
    assert result.stderr == ""
    assert "synthetic-" not in result.stdout


@pytest.mark.parametrize("invalid", ["missing", "directory", "bad", "excess"])
def test_cli_failure_has_no_partial_output(tmp_path, capsys, invalid):
    manifest = tmp_path / "synthetic-manifest.json"
    manifest.write_bytes(_bytes())
    record = tmp_path / "synthetic-rating.json"
    if invalid == "directory":
        record.mkdir()
    elif invalid == "bad":
        record.write_bytes(b"bad")
    args = [str(manifest), str(record)]
    if invalid == "excess":
        args += [str(record)] * 24
    with pytest.raises(SystemExit) as caught:
        main(args)
    assert caught.value.code == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "synthetic-" not in output.err
