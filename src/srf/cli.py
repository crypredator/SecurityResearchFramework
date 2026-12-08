import argparse
import json
import os
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from importlib.metadata import version
from pathlib import Path

from srf.analyzers.http_inventory import analyze_http_inventory
from srf.analyzers.pipeline import analyze_pipeline
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import DEFAULT_HAR_MIB, MAX_HAR_MIB, ImportOptions


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="srf", description="Local Security Research Framework"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('srf')}"
    )
    commands = parser.add_subparsers(dest="command")
    http = commands.add_parser("http", help="Offline HTTP analysis")
    http_commands = http.add_subparsers(dest="http_command")
    inventory = http_commands.add_parser(
        "inventory", help="Import a local HAR 1.2 file and inventory observed endpoints"
    )
    analyze = http_commands.add_parser("analyze", help="Run offline baseline analysis")
    for command in (inventory, analyze):
        _har_arguments(command)
    knowledge = commands.add_parser("knowledge", help="Offline public KEV catalog")
    sub = knowledge.add_subparsers(dest="knowledge_command")
    for action in ("create", "import", "status", "lookup"):
        item = sub.add_parser(action)
        item.add_argument("database", type=Path, help="Trusted local SQLite path")
        if action == "import":
            item.add_argument("feed", type=Path, help="Local public CISA KEV JSON")
            item.add_argument("--expected-digest")
        elif action == "status":
            item.add_argument("--max-age-days", type=int, required=True)
        elif action == "lookup":
            item.add_argument("cve")
            item.add_argument("--digest")
    return parser


def _har_arguments(inventory):
    inventory.add_argument("har_path", type=Path, help="Local HAR 1.2 file")
    inventory.add_argument(
        "--case-id", default="local-import", help="Research case identifier"
    )
    inventory.add_argument(
        "--max-har-mib",
        type=int,
        choices=range(1, MAX_HAR_MIB + 1),
        metavar=f"1..{MAX_HAR_MIB}",
        default=DEFAULT_HAR_MIB,
        help=(
            f"HAR byte budget in MiB (default {DEFAULT_HAR_MIB}, "
            f"hard ceiling {MAX_HAR_MIB})"
        ),
    )


def _is_network_path(path: Path) -> bool:
    raw = str(path)
    if raw.startswith(("\\\\", "//")):
        return True
    if os.name == "nt" and path.drive:
        try:
            import ctypes

            get_drive_type = ctypes.WinDLL(
                "kernel32", use_last_error=True
            ).GetDriveTypeW
            get_drive_type.argtypes = [ctypes.c_wchar_p]
            get_drive_type.restype = ctypes.c_uint
            return get_drive_type(f"{path.drive}\\") == 4
        except (AttributeError, OSError, TypeError):
            return True
    return False


def _input_failure(code: str) -> int:
    print(
        json.dumps(
            {"status": "failed", "diagnostics": [{"code": code}]},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 2


def _knowledge(args) -> int:
    from srf.knowledge import CatalogError, PersistentAdvisoryCatalog, kev

    action = args.knowledge_command
    if _is_network_path(args.database) or (
        action == "import" and _is_network_path(args.feed)
    ):
        return _input_failure("network_path_not_allowed")
    if action == "status" and not 0 <= args.max_age_days <= 36500:
        return _input_failure("invalid_freshness_policy")
    try:
        with PersistentAdvisoryCatalog(
            args.database, create=action == "create"
        ) as catalog:
            if action == "import":
                snap = catalog.import_file(
                    args.feed, expected_digest=args.expected_digest
                )
                result = {"snapshot": snap.model_dump(mode="json")}
            elif action == "lookup":
                item = catalog.lookup(args.cve, digest=args.digest)
                result = {
                    "entry": item.model_dump(mode="json") if item else None,
                    "applicability": "not_assessed",
                }
            else:
                history = catalog.snapshots()
                result = {
                    "snapshots": [s.model_dump(mode="json") for s in history],
                    "remaining_slots": kev.MAX_SNAPSHOTS - len(history),
                }
                if action == "status":
                    result["freshness"] = catalog.freshness(
                        now=datetime.now(timezone.utc),
                        max_age=timedelta(days=args.max_age_days),
                    )
            print(json.dumps({"status": "complete", **result}, indent=2))
    except CatalogError as exc:
        return _input_failure(str(exc))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "knowledge":
        if args.knowledge_command is None:
            parser.print_help()
            return 0
        return _knowledge(args)
    if args.command == "http" and args.http_command is None:
        parser.print_help()
        return 0
    if not args.case_id.strip():
        return _input_failure("invalid_case_id")
    if _is_network_path(args.har_path):
        return _input_failure("network_path_not_allowed")
    try:
        with args.har_path.open("rb") as stream:
            imported = import_artifact(
                ResearchCase(case=args.case_id),
                stream,
                ImportOptions(source="local HAR", max_bytes=args.max_har_mib << 20),
            )
    except OSError:
        return _input_failure("input_read_failed")

    if args.http_command == "analyze":
        summary = analyze_pipeline(imported).summary
        print(summary.model_dump_json(indent=2))
        return {"complete": 0, "partial": 1, "failed": 2}[summary.status]
    inventory = analyze_http_inventory(imported)
    print(inventory.model_dump_json(indent=2))
    return {"complete": 0, "partial": 1, "failed": 2}[inventory.status]
