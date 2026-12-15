"""Local-only command for comparing two explicitly selected dependency lists."""

import argparse
import json
from io import FileIO
from pathlib import Path

from .artifact_integrity import ArtifactKind
from .dependency_snapshot import (
    MAX_SNAPSHOT_BYTES,
    DependencySnapshot,
    SnapshotError,
    compare_dependency_snapshots,
    parse_dependency_snapshot,
)
from .local_artifact_input import record_local_file


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def load_selected_snapshot(path: Path) -> DependencySnapshot:
    """Read an authorized local regular file; caller controls its location."""
    try:
        if not path.is_file():
            raise SnapshotError("snapshot file unavailable")
        with FileIO(path, "rb") as handle:
            receipt = record_local_file(
                handle,
                kind=ArtifactKind.DEPENDENCY_METADATA,
                max_bytes=MAX_SNAPSHOT_BYTES,
            )
            handle.seek(0)
            payload = handle.read(MAX_SNAPSHOT_BYTES + 1)
            if (
                payload is None
                or len(payload) > MAX_SNAPSHOT_BYTES
                or not receipt.matches(payload)
            ):
                raise SnapshotError("snapshot content changed")
            return parse_dependency_snapshot(payload)
    except SnapshotError:
        raise
    except (OSError, ValueError):
        pass
    raise SnapshotError("snapshot file unavailable or invalid") from None


def comparison_result(
    before: DependencySnapshot, after: DependencySnapshot, *, details: bool = False
) -> dict:
    diff = compare_dependency_snapshots(before, after)
    result = {
        "schema_version": 1,
        "scope": "caller_supplied_local_declarations",
        "matching_receipts": before.receipt == after.receipt,
        "matching_declarations": not (diff.added or diff.removed or diff.changed),
        "before_count": len(before.packages),
        "after_count": len(after.packages),
        "added_count": len(diff.added),
        "removed_count": len(diff.removed),
        "changed_version_text_count": len(diff.changed),
        "unchanged_count": len(before.packages) - len(diff.removed) - len(diff.changed),
        "limitations": "Declared inventory only; not a vulnerability assessment.",
    }
    if details:
        result["local_details"] = {
            "added": [{"name": p.name, "version": p.version} for p in diff.added],
            "removed": [{"name": p.name, "version": p.version} for p in diff.removed],
            "changed": [
                {"name": p.name, "before": p.before, "after": p.after}
                for p in diff.changed
            ],
        }
    return result


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Compare two selected local dependency JSON declarations.",
        allow_abbrev=False,
    )
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument(
        "--details",
        action="store_true",
        help="Include sensitive local package names/versions.",
    )
    args = parser.parse_args(argv)
    try:
        before = load_selected_snapshot(args.before)
        after = load_selected_snapshot(args.after)
    except SnapshotError:
        parser.exit(1, "Cannot read or validate both local snapshots.\n")
    print(
        json.dumps(
            comparison_result(before, after, details=args.details), sort_keys=True
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
