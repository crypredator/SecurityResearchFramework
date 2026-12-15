"""Local contract review and reproduction against explicitly supplied materials."""

import argparse
import json
from enum import StrEnum
from io import FileIO
from pathlib import Path

from . import config_contract_review as config
from . import python_contract_review as source
from .artifact_integrity import ArtifactKind, ArtifactReceipt
from .local_artifact_input import record_local_file
from .python_source_summary import summarize_python_source, summary_result

Review = source.ContractReview | config.ConfigReview


class WorkflowError(ValueError):
    """Fixed-message local workflow error."""


class ReplayStatus(StrEnum):
    INPUT_MISMATCH = "input_mismatch"
    RESULT_MISMATCH = "result_mismatch"
    REPRODUCED = "reproduced"


def reproduce_review(
    previous: Review, material: bytes, contract: bytes
) -> ReplayStatus:
    """Compare a trusted local review with exact supplied bytes and recomputation.

    This is consistency, not authenticity. Previous records must come from
    the existing review functions or a trusted local caller.
    """
    if type(previous) is source.ContractReview:
        receipt = previous.source_receipt
        kind = ArtifactKind.SOURCE
        evaluate = source.review_source_contract
    elif type(previous) is config.ConfigReview:
        receipt = previous.config_receipt
        kind = ArtifactKind.CONFIGURATION
        evaluate = config.review_config_contract
    else:
        raise WorkflowError("invalid review type")
    policy_receipt = previous.contract_receipt
    if (
        type(receipt) is not ArtifactReceipt
        or type(policy_receipt) is not ArtifactReceipt
        or receipt.kind is not kind
        or policy_receipt.kind is not ArtifactKind.CONFIGURATION
    ):
        raise WorkflowError("invalid review receipts")
    if type(material) is not bytes or type(contract) is not bytes:
        raise WorkflowError("invalid review inputs")
    if (
        len(material) > source.MAX_SOURCE_BYTES
        or len(contract) > source.MAX_CONTRACT_BYTES
        or not receipt.matches(material)
        or not policy_receipt.matches(contract)
    ):
        return ReplayStatus.INPUT_MISMATCH
    current = evaluate(material, contract)
    if current != previous:
        return ReplayStatus.RESULT_MISMATCH
    return ReplayStatus.REPRODUCED


def _read_selected(path: Path, kind: ArtifactKind, limit: int) -> bytes:
    """Read an explicitly selected file with the existing R2 checks."""
    try:
        if not path.is_file():
            raise WorkflowError("invalid local file")
        with FileIO(path, "rb") as handle:
            receipt = record_local_file(handle, kind=kind, max_bytes=limit)
            handle.seek(0)
            payload = handle.read(limit + 1)
            if payload is None or len(payload) > limit or not receipt.matches(payload):
                raise WorkflowError("local file changed")
            return payload
    except WorkflowError:
        raise
    except (OSError, ValueError):
        pass
    raise WorkflowError("cannot read local file") from None


def review_material(
    mode: str, material: bytes, contract: bytes, *, details=False
) -> dict:
    """Return local aggregate results and optional index-based observations."""
    if mode == "python":
        review = source.review_source_contract(material, contract)
        result = source.contract_result(review)
        result["structure"] = summary_result(summarize_python_source(material))
        if details:
            result["local_entries"] = [
                {
                    "requirement_index": index,
                    "status": entry.status.value,
                    "reasons": list(entry.reasons),
                }
                for index, entry in enumerate(review.entries)
            ]
    elif mode == "toml":
        review = config.review_config_contract(material, contract)
        result = config.config_result(review)
        if details:
            result["local_entries"] = [
                {
                    "requirement_index": entry.requirement_index,
                    "status": entry.status.value,
                }
                for entry in review.entries
            ]
    else:
        raise WorkflowError("invalid review mode")
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Review explicit local Python or TOML declaration contracts.",
        allow_abbrev=False,
    )
    parser.add_argument("mode", choices=("python", "toml"))
    parser.add_argument("material", type=Path)
    parser.add_argument("contract", type=Path)
    parser.add_argument(
        "--details", action="store_true", help="Show local index/status rows."
    )
    args = parser.parse_args(argv)
    try:
        kind = (
            ArtifactKind.SOURCE if args.mode == "python" else ArtifactKind.CONFIGURATION
        )
        material = _read_selected(args.material, kind, source.MAX_SOURCE_BYTES)
        contract = _read_selected(
            args.contract, ArtifactKind.CONFIGURATION, source.MAX_CONTRACT_BYTES
        )
        result = review_material(args.mode, material, contract, details=args.details)
    except (ValueError, OSError):
        parser.exit(1, "Cannot read or validate the selected local inputs.\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
