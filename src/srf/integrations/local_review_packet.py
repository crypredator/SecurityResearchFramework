"""Combine explicit own-project contract reviews without inferring runtime facts."""

import argparse
import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from . import config_contract_review as config
from . import python_contract_review as source
from .artifact_integrity import ArtifactKind
from .local_contract_workflow import ReplayStatus, _read_selected, reproduce_review
from .python_source_summary import MAX_SOURCE_BYTES


class PacketError(ValueError):
    """Fixed-message packet error."""


class ReviewDisposition(StrEnum):
    NO_REQUIREMENTS = "no_requirements"
    INCOMPLETE_CONTRACTS = "incomplete_contracts"
    REVIEW_REQUIRED = "review_required"
    DECLARED_MATCH = "declared_match"


@dataclass(frozen=True, slots=True, repr=False)
class LocalReviewPacket:
    python_review: source.ContractReview
    toml_review: config.ConfigReview


@dataclass(frozen=True, slots=True)
class PacketReplay:
    python: ReplayStatus
    toml: ReplayStatus


def build_packet(
    python_bytes: bytes,
    python_contract: bytes,
    toml_bytes: bytes,
    toml_contract: bytes,
) -> LocalReviewPacket:
    """Evaluate two explicitly supplied materials under their separate contracts."""
    return LocalReviewPacket(
        source.review_source_contract(python_bytes, python_contract),
        config.review_config_contract(toml_bytes, toml_contract),
    )


def replay_packet(
    packet: LocalReviewPacket,
    python_bytes: bytes,
    python_contract: bytes,
    toml_bytes: bytes,
    toml_contract: bytes,
) -> PacketReplay:
    """Replay trusted local reviews; no claim of origin or authority."""
    _check_packet(packet)
    return PacketReplay(
        reproduce_review(packet.python_review, python_bytes, python_contract),
        reproduce_review(packet.toml_review, toml_bytes, toml_contract),
    )


def _check_packet(packet: LocalReviewPacket) -> None:
    if (
        type(packet) is not LocalReviewPacket
        or type(packet.python_review) is not source.ContractReview
        or type(packet.toml_review) is not config.ConfigReview
    ):
        raise PacketError("invalid local review packet")


def _disposition(packet: LocalReviewPacket) -> ReviewDisposition:
    python_entries = packet.python_review.entries
    toml_entries = packet.toml_review.entries
    if not python_entries and not toml_entries:
        return ReviewDisposition.NO_REQUIREMENTS
    if any(entry.status is not source.ContractStatus.MATCH for entry in python_entries):
        return ReviewDisposition.REVIEW_REQUIRED
    if any(entry.status is not config.ConfigStatus.MATCH for entry in toml_entries):
        return ReviewDisposition.REVIEW_REQUIRED
    if not python_entries or not toml_entries:
        return ReviewDisposition.INCOMPLETE_CONTRACTS
    return ReviewDisposition.DECLARED_MATCH


def packet_result(packet: LocalReviewPacket, *, details: bool = False) -> dict:
    """Project a trusted, locally produced packet into non-raw local observations."""
    _check_packet(packet)
    result = {
        "schema_version": 1,
        "scope": "two_separate_caller_supplied_local_contracts",
        "python": source.contract_result(packet.python_review),
        "toml": config.config_result(packet.toml_review),
        "disposition": _disposition(packet).value,
        "limitations": (
            "Declaration review only. No cross-source relationship, authenticity, "
            "runtime behavior or security conclusion established."
        ),
    }
    if details:
        result["local_observations"] = [
            {
                "material_role": "python",
                "requirement_index": index,
                "status": entry.status.value,
                "reasons": list(entry.reasons),
            }
            for index, entry in enumerate(packet.python_review.entries)
        ] + [
            {
                "material_role": "toml",
                "requirement_index": entry.requirement_index,
                "status": entry.status.value,
            }
            for entry in packet.toml_review.entries
        ]
    return result


def read_packet_inputs(
    python_source: Path,
    python_contract: Path,
    toml_config: Path,
    toml_contract: Path,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Read four caller-selected local files using existing bounded checks."""
    return (
        _read_selected(python_source, ArtifactKind.SOURCE, MAX_SOURCE_BYTES),
        _read_selected(
            python_contract, ArtifactKind.CONFIGURATION, source.MAX_CONTRACT_BYTES
        ),
        _read_selected(
            toml_config, ArtifactKind.CONFIGURATION, config.MAX_CONFIG_BYTES
        ),
        _read_selected(
            toml_contract, ArtifactKind.CONFIGURATION, config.MAX_CONTRACT_BYTES
        ),
    )


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Review two independent local declaration contracts.",
        allow_abbrev=False,
    )
    for name in ("python_source", "python_contract", "toml_config", "toml_contract"):
        parser.add_argument(name, type=Path)
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--details", action="store_true", help="Include local indexed observations."
    )
    output.add_argument(
        "--report", action="store_true", help="Produce a local report draft."
    )
    args = parser.parse_args(argv)
    try:
        inputs = read_packet_inputs(
            args.python_source,
            args.python_contract,
            args.toml_config,
            args.toml_contract,
        )
        if args.report:
            from .local_review_report import review_report_from_inputs

            result = review_report_from_inputs(*inputs)
        else:
            result = packet_result(build_packet(*inputs), details=args.details)
    except (ValueError, OSError):
        parser.exit(1, "Cannot read or validate the selected local inputs.\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
