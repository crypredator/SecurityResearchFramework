"""Offline review of local project dependency declarations."""

import argparse
import json
import tomllib
from dataclasses import dataclass
from enum import StrEnum
from io import FileIO
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from .artifact_integrity import ArtifactKind, ArtifactReceipt, record_artifact
from .dependency_compare_cli import load_selected_snapshot
from .dependency_snapshot import MAX_SNAPSHOT_BYTES, DependencySnapshot, SnapshotError
from .local_artifact_input import record_local_file

MAX_REQUIREMENTS = 256
MAX_REQUIREMENT_LENGTH = 512


class PolicyError(ValueError):
    """Fixed-message local declaration error."""


class ReviewStatus(StrEnum):
    SATISFIED = "declared_constraint_satisfied"
    MISMATCH = "declared_constraint_mismatch"
    NOT_LISTED = "not_listed"
    NOT_EVALUATED = "not_evaluated"


@dataclass(frozen=True, slots=True, repr=False)
class RequirementReview:
    name: str
    constraint: str
    declared_version: str | None
    status: ReviewStatus
    reason: str


@dataclass(frozen=True, slots=True, repr=False)
class PolicyReview:
    manifest_receipt: ArtifactReceipt
    inventory_receipt: ArtifactReceipt
    entries: tuple[RequirementReview, ...]


def _parse_requirements(payload: bytes) -> list[Requirement]:
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_SNAPSHOT_BYTES:
        raise PolicyError("invalid manifest payload")
    try:
        data = tomllib.loads(payload.decode("utf-8"))
        project = data.get("project")
        if type(project) is not dict:
            raise PolicyError("missing project metadata")
        dynamic = project.get("dynamic", [])
        if (
            type(dynamic) is not list
            or any(type(item) is not str for item in dynamic)
            or "dependencies" in dynamic
        ):
            raise PolicyError("unsupported dynamic dependencies")
        if "dependencies" not in project:
            raise PolicyError("explicit dependency list required")
        values = project["dependencies"]
        if type(values) is not list or len(values) > MAX_REQUIREMENTS:
            raise PolicyError("invalid dependency list")
        requirements = []
        for value in values:
            if (
                type(value) is not str
                or not 1 <= len(value) <= MAX_REQUIREMENT_LENGTH
                or not value.isascii()
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                raise PolicyError("invalid dependency declaration")
            requirements.append(Requirement(value))
        return requirements
    except PolicyError:
        raise
    except (ValueError, RecursionError):
        pass
    raise PolicyError("invalid manifest declaration") from None


def review_dependency_policy(
    payload: bytes, inventory: DependencySnapshot
) -> PolicyReview:
    """Compare explicit direct requirements to parser-produced R6 declarations."""
    if type(inventory) is not DependencySnapshot:
        raise PolicyError("invalid inventory")
    requirements = _parse_requirements(payload)
    versions = {item.name: item.version for item in inventory.packages}
    entries = []
    for req in requirements:
        name = canonicalize_name(req.name)
        version = versions.get(name)
        constraint = str(req.specifier)
        if req.url is not None:
            status, reason = ReviewStatus.NOT_EVALUATED, "direct_reference"
        elif req.marker is not None:
            status, reason = ReviewStatus.NOT_EVALUATED, "conditional_requirement"
        elif req.extras:
            status, reason = ReviewStatus.NOT_EVALUATED, "extras_requirement"
        elif version is None:
            status, reason = ReviewStatus.NOT_LISTED, "absent_from_supplied_list"
        elif req.specifier.contains(version, prereleases=True):
            status, reason = ReviewStatus.SATISFIED, "specifier_membership"
        else:
            status, reason = ReviewStatus.MISMATCH, "specifier_membership"
        entries.append(RequirementReview(name, constraint, version, status, reason))
    return PolicyReview(
        record_artifact(
            payload, kind=ArtifactKind.CONFIGURATION, max_bytes=MAX_SNAPSHOT_BYTES
        ),
        inventory.receipt,
        tuple(entries),
    )


def _read_manifest(path: Path) -> bytes:
    try:
        if not path.is_file():
            raise PolicyError("manifest unavailable")
        with FileIO(path, "rb") as handle:
            receipt = record_local_file(
                handle, kind=ArtifactKind.CONFIGURATION, max_bytes=MAX_SNAPSHOT_BYTES
            )
            handle.seek(0)
            payload = handle.read(MAX_SNAPSHOT_BYTES + 1)
            if (
                payload is None
                or len(payload) > MAX_SNAPSHOT_BYTES
                or not receipt.matches(payload)
            ):
                raise PolicyError("manifest content changed")
            return payload
    except PolicyError:
        raise
    except (ValueError, OSError):
        pass
    raise PolicyError("manifest unavailable or invalid") from None


def policy_result(review: PolicyReview, *, details: bool = False) -> dict:
    counts = dict.fromkeys((status.value for status in ReviewStatus), 0)
    for entry in review.entries:
        counts[entry.status.value] += 1
    result = {
        "schema_version": 1,
        "scope": "caller_supplied_local_direct_requirements",
        "requirement_count": len(review.entries),
        "counts": counts,
        "limitations": "Declared data only; not a resolver or security verdict.",
    }
    if details:
        result["local_details"] = [
            {
                "name": item.name,
                "constraint": item.constraint,
                "declared_version": item.declared_version,
                "status": item.status.value,
                "reason": item.reason,
            }
            for item in review.entries
        ]
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Review local project requirements against a local inventory.",
        allow_abbrev=False,
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--details", action="store_true")
    args = parser.parse_args(argv)
    try:
        inventory = load_selected_snapshot(args.inventory)
        review = review_dependency_policy(_read_manifest(args.manifest), inventory)
    except (PolicyError, SnapshotError):
        parser.exit(1, "Cannot read or validate both local declarations.\n")
    print(json.dumps(policy_result(review, details=args.details), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
