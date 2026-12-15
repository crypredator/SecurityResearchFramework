"""Local agreement accounting for the fixed 12-case R3c report-quality pilot."""

import argparse
import json
from io import FileIO
from pathlib import Path

from srf.integrations.artifact_integrity import ArtifactKind
from srf.integrations.local_contract_workflow import _read_selected

from .manual_review_file import load_local_review
from .manual_review_record import ManualReviewRecord, ReviewRating

CASE_COUNT = 12
RECORD_COUNT = 24
MAX_MANIFEST_BYTES = 16 * 1024


class PilotError(ValueError):
    """Fixed-message pilot input error."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PilotError("duplicate manifest field")
        result[key] = value
    return result


def _manifest(payload: bytes):
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_MANIFEST_BYTES:
        raise PilotError("invalid pilot manifest payload")
    try:
        data = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if type(data) is not dict or set(data) != {
            "schema_version",
            "cases",
            "reviewers",
        }:
            raise PilotError("invalid pilot manifest schema")
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise PilotError("invalid pilot manifest version")
        cases = data["cases"]
        reviewers = data["reviewers"]
        if type(cases) is not list or len(cases) != CASE_COUNT:
            raise PilotError("expected twelve frozen cases")
        if (
            type(reviewers) is not list
            or len(reviewers) != 2
            or any(type(label) is not str for label in reviewers)
            or reviewers[0] == reviewers[1]
        ):
            raise PilotError("expected two distinct reviewer labels")
        frozen = {}
        for case in cases:
            if type(case) is not dict or set(case) != {"case_id", "packet_version"}:
                raise PilotError("invalid frozen case")
            # Reuse the exact existing neutral-label validation contract.
            for reviewer in reviewers:
                ManualReviewRecord(
                    case["case_id"],
                    reviewer,
                    case["packet_version"],
                    (ReviewRating.UNKNOWN,) * 8,
                )
            if case["case_id"] in frozen:
                raise PilotError("duplicate frozen case")
            frozen[case["case_id"]] = case["packet_version"]
        return frozen, tuple(reviewers)
    except PilotError:
        raise
    except (ValueError, RecursionError, TypeError):
        pass
    raise PilotError("invalid pilot manifest") from None


def _disposition(record: ManualReviewRecord) -> str:
    if all(rating is ReviewRating.PASS for rating in record.ratings):
        return "ready_for_human_review"
    return "hold"


def score_review_pilot(
    manifest: bytes, records: tuple[ManualReviewRecord, ...]
) -> dict:
    """Count supplied ratings only; no authentication or empirical gate approval."""
    cases, reviewers = _manifest(manifest)
    if type(records) is not tuple or len(records) > RECORD_COUNT:
        raise PilotError("invalid pilot record collection")
    indexed = {}
    for record in records:
        if type(record) is not ManualReviewRecord:
            raise PilotError("invalid pilot record")
        record.__post_init__()
        if (
            record.case_id not in cases
            or record.reviewer_id not in reviewers
            or record.packet_version != cases[record.case_id]
        ):
            raise PilotError("record does not match frozen manifest")
        key = (record.case_id, record.reviewer_id)
        if key in indexed:
            raise PilotError("duplicate reviewer record")
        indexed[key] = record

    reviewer_counts = []
    for reviewer in reviewers:
        ratings = dict.fromkeys((rating.value for rating in ReviewRating), 0)
        dispositions = {"hold": 0, "ready_for_human_review": 0}
        present = 0
        for case in cases:
            record = indexed.get((case, reviewer))
            if record is None:
                continue
            present += 1
            for rating in record.ratings:
                ratings[rating.value] += 1
            dispositions[_disposition(record)] += 1
        reviewer_counts.append(
            {
                "records": present,
                "missing_records": CASE_COUNT - present,
                "ratings": ratings,
                "derived_dispositions": dispositions,
            }
        )

    paired = matching_dispositions = 0
    agreements = [0] * 8
    missing = []
    disagreements = []
    for index, case in enumerate(cases):
        left = indexed.get((case, reviewers[0]))
        right = indexed.get((case, reviewers[1]))
        if left is None or right is None:
            missing.append(
                {
                    "case_index": index,
                    "missing_reviewer_slots": [
                        slot
                        for slot, record in enumerate((left, right))
                        if record is None
                    ],
                }
            )
            continue
        paired += 1
        matching_dispositions += _disposition(left) == _disposition(right)
        for criterion, (a, b) in enumerate(
            zip(left.ratings, right.ratings, strict=True)
        ):
            if a is b:
                agreements[criterion] += 1
            else:
                disagreements.append(
                    {
                        "case_index": index,
                        "criterion": criterion + 1,
                        "ratings": [a.value, b.value],
                    }
                )

    return {
        "schema_version": 1,
        "expected_records": RECORD_COUNT,
        "received_records": len(indexed),
        "reviewer_slots": reviewer_counts,
        "criterion_agreement": {
            "matches": sum(agreements),
            "paired": paired * 8,
            "expected": 96,
            "missing_pairs": 96 - paired * 8,
            "per_criterion": [
                {"criterion": i + 1, "matches": count, "paired": paired, "expected": 12}
                for i, count in enumerate(agreements)
            ],
        },
        "derived_disposition_agreement": {
            "matches": matching_dispositions,
            "paired": paired,
            "expected": CASE_COUNT,
            "missing_pairs": CASE_COUNT - paired,
        },
        "missing_cases": missing,
        "disagreements": disagreements,
        "numeric_thresholds_met": (
            paired == CASE_COUNT
            and sum(agreements) >= 87
            and matching_dispositions >= 11
        ),
        "independent_gate": "hold_pending_human_validation",
        "limitations": [
            "Labels and versions are not authenticated identities or evidence digests.",
            "Independence, rationale, adjudication and critical misses are unverified.",
            "Derived dispositions do not establish original reviewer judgments.",
            "Local counts and disagreement indices may still be sensitive.",
        ],
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Count local R3c rating agreement.", allow_abbrev=False
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("records", nargs="*", type=Path)
    args = parser.parse_args(argv)
    try:
        if len(args.records) > RECORD_COUNT:
            raise PilotError("too many rating files")
        manifest = _read_selected(
            args.manifest, ArtifactKind.CONFIGURATION, MAX_MANIFEST_BYTES
        )
        records = []
        for path in args.records:
            if not path.is_file():
                raise PilotError("invalid rating file")
            with FileIO(path, "rb") as handle:
                records.append(load_local_review(handle))
        result = score_review_pilot(manifest, tuple(records))
    except (OSError, ValueError):
        parser.exit(1, "Cannot read or validate the selected pilot inputs.\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
