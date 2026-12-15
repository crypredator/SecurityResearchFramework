"""Compare two local dependency inventories against one fixed project manifest."""

import argparse
import json
from pathlib import Path

from .dependency_compare_cli import comparison_result, load_selected_snapshot
from .dependency_policy_review import (
    PolicyError,
    _read_manifest,
    policy_result,
    review_dependency_policy,
)
from .dependency_snapshot import DependencySnapshot, SnapshotError


def review_dependency_change(
    manifest: bytes,
    before: DependencySnapshot,
    after: DependencySnapshot,
    *,
    details: bool = False,
) -> dict:
    """Compare declarations under one fixed policy, not deployment events."""
    old = review_dependency_policy(manifest, before)
    new = review_dependency_policy(manifest, after)
    transitions = {}
    local_changes = []
    for index, (previous, current) in enumerate(
        zip(old.entries, new.entries, strict=True)
    ):
        key = f"{previous.status.value} -> {current.status.value}"
        transitions[key] = transitions.get(key, 0) + 1
        if details and previous.status != current.status:
            local_changes.append(
                {
                    "declaration_index": index,
                    "name": current.name,
                    "constraint": current.constraint,
                    "before_status": previous.status.value,
                    "after_status": current.status.value,
                }
            )
    result = {
        "schema_version": 1,
        "scope": "local_declarations_against_one_fixed_manifest",
        "inventory_comparison": comparison_result(before, after, details=details),
        "before_policy": policy_result(old, details=details),
        "after_policy": policy_result(new, details=details),
        "status_transitions": transitions,
        "limitations": (
            "Same supplied manifest, not historical policy or verified installed state."
        ),
    }
    if details:
        result["local_status_changes"] = local_changes
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        description="Review two local dependency lists under one fixed manifest.",
        allow_abbrev=False,
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument(
        "--details", action="store_true", help="Include sensitive local declarations."
    )
    args = parser.parse_args(argv)
    try:
        manifest = _read_manifest(args.manifest)
        before = load_selected_snapshot(args.before)
        after = load_selected_snapshot(args.after)
        result = review_dependency_change(manifest, before, after, details=args.details)
    except (PolicyError, SnapshotError):
        parser.exit(1, "Cannot read or validate all three local inputs.\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
