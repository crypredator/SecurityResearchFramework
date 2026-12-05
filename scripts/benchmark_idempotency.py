"""Offline Stage C development benchmark using the synthetic regression fixtures."""

import argparse
import json
import sys
import time
import tracemalloc
from pathlib import Path

from srf.analyzers import FoundationOptions, IdempotencyLimits, analyze_idempotency
from srf.analyzers.source_coverage import CoverageLimits

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))


def workload(scenario, count):
    from test_idempotency_attempts import attempt_fixture, capture_fixture
    from test_sensitive_data import entry

    relevant = count if scenario in ("dense", "capacity") else min(count, 100)
    items = []
    for i in range(relevant):
        resource = "7" if scenario == "dense" else str(100 + i // 2)
        row = attempt_fixture(
            attempt=f"attempt-{i}",
            effect=f"effect-{i}",
            resource=resource,
            url=f"https://api.invalid/tenants/1/orders/{resource}",
            complete=False if scenario == "dense" else True,
            count=2,
        )
        items.append(row)
    for i in range(relevant, count):
        resource = str(10000 + i)
        resp = {"id": resource, "tenant_id": "1"}
        row = entry(
            url=f"https://api.invalid/tenants/1/orders/{resource}",
            response_body=json.dumps(resp),
        )
        row["request"]["method"] = "GET"
        items.append((row, {}, resp, []))
    for raw, _, _, _ in items:
        raw["startedDateTime"] = "2026-01-01T00:00:00.000000Z"
        raw["time"] = 1
    source, requests, p, w, policy = capture_fixture(items)
    relevant_occurrences = {r.occurrence_id for r in source.exchanges[:relevant]}
    requests = tuple(
        r for r in requests if r.locator.occurrence_id in relevant_occurrences
    )
    # This workload intentionally distinguishes observed traffic volume from
    # the number of applicable, fully covered mutation attempts.
    options = FoundationOptions(
        max_requests=16384 if scenario == "capacity" else 2048,
        max_transient_entries=16384 if scenario == "capacity" else 2048,
        max_operand_attempts=16384 if scenario == "capacity" else 8000,
        max_resolver_source_bytes=32 << 20,
        max_resolver_comparison_bytes=32 << 20,
        max_evidence=16384,
        max_comparisons=64000,
        aggregate=FoundationOptions().aggregate.model_copy(
            update={
                "max_work_bytes": 1 << 30,
                "max_json_nodes": 120_000_000,
                "max_parameter_slots": 40_000_000,
                "max_header_slots": 20_000_000,
            }
        ),
        coverage=CoverageLimits(
            max_requests=16384 if scenario == "capacity" else 2048,
            max_records=16384 if scenario == "capacity" else 2048,
            max_detector_invocations=262144,
            max_match_enumerations=262144,
            max_match_validations=262144,
            max_total_source_bytes=16 << 20,
            max_candidate_bytes=16 << 20,
            max_comparison_bytes=32 << 20,
        ),
    )
    limits = IdempotencyLimits(max_candidates=1 if scenario == "limited" else 256)

    def run():
        return analyze_idempotency(
            source,
            requests,
            profiles=(p,),
            profile=w,
            policy=policy,
            options=options,
            limits=limits,
        )

    return run, len(requests), relevant, options, limits


def measure(scenario, count, trace):
    run, requests, relevant, options, limits = workload(scenario, count)
    t = time.perf_counter()
    report = run()
    wall = time.perf_counter() - t
    if scenario == "capacity":
        assert report.status == "partial" and not report.candidates, (
            scenario,
            report.status,
            report.summary,
        )
    else:
        expected = (
            1
            if scenario == "limited"
            else count - 1
            if scenario == "dense"
            else relevant // 2
        )
        assert report.summary.candidates == expected, (
            scenario,
            report.status,
            report.summary,
        )
        assert report.summary.evaluations == (
            count - 1 if scenario == "dense" else relevant // 2 + count - relevant
        )
        if scenario == "limited":
            assert (
                report.status == "partial"
                and report.summary.suppressed_candidates == relevant // 2 - 1
            )
        else:
            assert report.summary.indeterminate == 0
    peak = traced_wall = None
    if trace:
        tracemalloc.start()
        try:
            t = time.perf_counter()
            other = run()
            traced_wall = time.perf_counter() - t
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert other == report
    return dict(
        scenario=scenario,
        exchanges=count,
        applicable_attempts=relevant,
        requests=requests,
        status=report.status,
        wall_seconds=wall,
        traced_wall_seconds=traced_wall,
        peak_python_bytes=peak,
        summary=report.summary.model_dump(mode="json"),
        foundation=report.foundation_summary.model_dump(mode="json")
        if report.foundation_summary
        else None,
        options=dict(
            max_requests=options.max_requests,
            max_evidence=options.max_evidence,
            max_comparisons=options.max_comparisons,
            coverage=options.coverage.model_dump(mode="json"),
            limits=limits.model_dump(mode="json"),
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-trace", action="store_true")
    args = parser.parse_args()
    for scenario, count in (
        ("individual", 100),
        ("mixed", 500),
        ("mixed", 1000),
        ("dense", 100),
        ("limited", 100),
        ("capacity", 500),
        ("capacity", 1000),
    ):
        print(
            json.dumps(
                measure(scenario, count, not args.no_trace), separators=(",", ":")
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
