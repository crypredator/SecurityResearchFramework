"""Reproducible, offline synthetic benchmark for PHASE 14.2."""

from __future__ import annotations

import argparse
import io
import json
import sys
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from srf.analyzers import (  # noqa: E402
    CorrelationFieldMapping,
    WorkflowCorrelationOptions,
    WorkflowCorrelationProfile,
    analyze_workflows,
)
from srf.core.validation import ResearchCase  # noqa: E402
from srf.integrations.http.har import import_artifact  # noqa: E402
from srf.integrations.http.models import ImportOptions  # noqa: E402


def build_har(exchange_count: int) -> bytes:
    started = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entries = []
    response_body = '{"state":"completed"}'
    for index in range(exchange_count):
        timestamp = (
            (started + timedelta(milliseconds=index * 100))
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        entries.append(
            {
                "startedDateTime": timestamp,
                "time": 5,
                "request": {
                    "method": "POST",
                    "url": f"https://api.example.invalid/checkout/{index}",
                    "httpVersion": "HTTP/1.1",
                    "headers": [
                        {"name": "X-Workflow-ID", "value": "synthetic-workflow-1"}
                    ],
                    "cookies": [],
                    "headersSize": -1,
                    "bodySize": 0,
                },
                "response": {
                    "status": 200,
                    "statusText": "OK",
                    "httpVersion": "HTTP/1.1",
                    "headers": [],
                    "cookies": [],
                    "content": {
                        "size": len(response_body.encode("utf-8")),
                        "mimeType": "application/json",
                        "text": response_body,
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": len(response_body.encode("utf-8")),
                },
                "cache": {},
                "timings": {},
            }
        )
    return json.dumps(
        {"log": {"version": "1.2", "entries": entries}},
        separators=(",", ":"),
    ).encode("utf-8")


def run(exchange_count: int, measure_memory: bool = True) -> dict[str, object]:
    raw = build_har(exchange_count)
    profile = WorkflowCorrelationProfile(
        profile_id="synthetic-benchmark",
        version="1",
        tenant_policy="tenant_not_applicable",
        correlation_mappings=(
            CorrelationFieldMapping(
                mapping_id="workflow-header",
                role="workflow_id",
                namespace="synthetic",
                source="header",
                direction="request",
                name="X-Workflow-ID",
            ),
        ),
    )
    options = WorkflowCorrelationOptions(
        max_exchanges=10_000,
        max_correlation_mappings=48,
        max_tenant_mappings=16,
        max_observations=32_768,
        max_total_value_bytes=16 * 1024 * 1024,
        max_total_json_bytes=16 * 1024 * 1024,
        max_group_members=512,
        max_groups=10_000,
        max_links=32_768,
        max_workflow_events=1_024,
        max_workflows=10_000,
        max_diagnostics=1_024,
    )
    case = ResearchCase(case="phase-14-2-benchmark")
    import_options = ImportOptions(
        source="synthetic PHASE 14.2 benchmark",
        max_entries=exchange_count,
    )

    if measure_memory:
        tracemalloc.start()
    start = time.perf_counter()
    imported = import_artifact(case, io.BytesIO(raw), import_options)
    import_seconds = time.perf_counter() - start

    start = time.perf_counter()
    analysis = analyze_workflows(imported, options=options, profile=profile)
    analysis_seconds = time.perf_counter() - start

    peak_mib = None
    if measure_memory:
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_mib = round(peak_bytes / (1024 * 1024), 2)

    return {
        "exchanges_requested": exchange_count,
        "exchanges_imported": len(imported.exchanges),
        "har_bytes": len(raw),
        "import_ms": round(import_seconds * 1000, 2),
        "analysis_ms": round(analysis_seconds * 1000, 2),
        "total_ms": round((import_seconds + analysis_seconds) * 1000, 2),
        "python_peak_mib": peak_mib,
        "analysis_status": analysis.status,
        "events": analysis.summary.emitted_events,
        "observations": analysis.summary.correlation_observations,
        "groups": analysis.summary.correlation_groups,
        "group_member_count": (
            analysis.groups[0].member_count if analysis.groups else 0
        ),
        "workflows": analysis.summary.workflow_candidates,
        "workflow_member_count": (
            analysis.workflows[0].member_count if analysis.workflows else 0
        ),
        "diagnostics": analysis.summary.diagnostic_count,
        "skipped_observations": analysis.summary.skipped_observations,
        "network_access": "none",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--exchanges",
        type=int,
        nargs="+",
        default=[1_000, 5_000],
        help="HAR exchange counts to benchmark (maximum 10,000 each)",
    )
    parser.add_argument(
        "--no-tracemalloc",
        action="store_true",
        help="measure wall time without tracemalloc overhead",
    )
    args = parser.parse_args()
    if any(count < 1 or count > 10_000 for count in args.exchanges):
        parser.error("--exchanges values must be between 1 and 10000")
    print(
        json.dumps(
            [
                run(count, measure_memory=not args.no_tracemalloc)
                for count in args.exchanges
            ],
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
