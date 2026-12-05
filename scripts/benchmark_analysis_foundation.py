"""Reproducible, offline PHASE 14.3.1 end-to-end synthetic benchmark."""

import argparse
import io
import json
import time
import tracemalloc

from srf.analyzers.analysis_foundation import FoundationOptions, analyze_foundation
from srf.analyzers.source_coverage import (
    CoverageLimits,
    CoverageRequest,
    PrivacyPolicyV1,
    SourceLocator,
    SourceMapping,
)
from srf.analyzers.workflow_correlation import (
    TenantScopeMapping,
    WorkflowCorrelationProfile,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions


def _entry(i, *, dense=False):
    resource = "7" if dense else str(i + 1)
    body = json.dumps(
        {"id": resource, "tenant_id": "1", "revision": 17, "phase": "pending"}
    )
    return {
        "startedDateTime": "2026-01-01T00:00:00.000000Z",
        "time": 2,
        "request": {
            "method": "GET",
            "url": f"https://api.invalid/tenants/1/orders/{resource}",
            "httpVersion": "HTTP/1.1",
            "headers": [],
            "cookies": [],
            "bodySize": 0,
        },
        "response": {
            "status": 200,
            "statusText": "Observed",
            "httpVersion": "HTTP/1.1",
            "headers": [],
            "cookies": [],
            "bodySize": len(body),
            "redirectURL": "",
            "content": {
                "size": len(body),
                "mimeType": "application/json",
                "text": body,
            },
        },
        "timings": {},
    }


def _share_response_messages(result):
    # Synthetic normalized shared-message fixture, not a second capture.
    ordered = sorted(result.exchanges, key=lambda row: row.occurrence_id)
    core = (
        ordered[0]
        .messages[1]
        .core.model_copy(
            update={
                "occurrence_ids": tuple(row.occurrence_id for row in ordered),
            }
        )
    )
    exchanges = tuple(
        row.model_copy(
            update={
                "messages": (
                    row.messages[0],
                    row.messages[1].model_copy(update={"core": core}),
                )
            }
        )
        for row in result.exchanges
    )
    case = dict(result.case)
    case["messages"] = tuple(row.messages[0].core for row in exchanges) + (core,)
    return result.model_copy(
        update={"case": ResearchCase(**case), "exchanges": exchanges}
    )


def workload(name, count):
    multiple = name == "multiple_members"
    repeated = name == "repeat_locator"
    shared = name == "shared"
    n = count // 2 if multiple else count // 4 if repeated else count
    raw = json.dumps(
        {
            "log": {
                "version": "1.2",
                "entries": [_entry(i, dense=shared) for i in range(n)],
            }
        },
        separators=(",", ":"),
    ).encode()
    result = import_artifact(
        ResearchCase(case="foundation-benchmark-synthetic"),
        io.BytesIO(raw),
        ImportOptions(registration_key=f"synthetic-{name}-{count}"),
    )
    if shared:
        result = _share_response_messages(result)
    mappings = (
        (
            SourceMapping(
                name="revision",
                kind="response_json_member",
                operand="integer",
                usage="state_comparison",
                numeric_domain="quantity",
            ),
            SourceMapping(
                name="phase",
                kind="response_json_member",
                operand="string",
                usage="state_comparison",
            ),
        )
        if multiple
        else (
            SourceMapping(
                name="revision",
                kind="response_json_member",
                operand="integer",
                usage="state_comparison",
                numeric_domain="quantity",
            ),
        )
    )
    policy = PrivacyPolicyV1(mappings=mappings)
    profile = WorkflowCorrelationProfile(
        tenant_mappings=(
            TenantScopeMapping(
                mapping_id="tenant-map",
                source="json",
                direction="response",
                name="tenant_id",
            ),
        )
    )
    requests = []
    for row in result.exchanges:
        for index, mapping in enumerate(mappings):
            request = CoverageRequest(
                mapping_ref=index,
                usage=mapping.usage,
                locator=SourceLocator(
                    occurrence_id=row.occurrence_id,
                    message_id=row.messages[1].core.id,
                    direction="response",
                    slot=1,
                    kind=mapping.kind,
                    ordinal=2 + index,
                ),
            )
            requests.extend((request,) * (4 if repeated else 1))
    coverage = CoverageLimits(
        max_detector_invocations=65536, max_locators_per_message=512 if shared else 16
    )
    options = FoundationOptions(
        coverage=coverage, max_operand_attempts=2 if name == "limited" else 8000
    )
    return result, tuple(requests), policy, profile, options


def measure(name, count, trace):
    result, requests, policy, profile, options = workload(name, count)

    def run():
        return analyze_foundation(
            result, requests, policy=policy, profile=profile, options=options
        )

    start = time.perf_counter()
    analysis = run()
    wall = time.perf_counter() - start
    if name == "limited":
        assert analysis.status == "partial" and analysis.summary.resolved == 2
        assert analysis.summary.unknown == len(requests) - 2
    else:
        assert analysis.status != "failed" and analysis.summary.resolved == len(
            requests
        ), (
            name,
            analysis.status,
            analysis.summary.model_dump(),
        )
    traced_wall = peak = None
    if trace:
        tracemalloc.start()
        try:
            start = time.perf_counter()
            other = run()
            traced_wall = time.perf_counter() - start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert other == analysis
    return {
        "scenario": name,
        "requests": len(requests),
        "exchanges": len(result.exchanges),
        "status": analysis.status,
        "wall_ms": round(wall * 1000, 2),
        "tracemalloc_wall_ms": None
        if traced_wall is None
        else round(traced_wall * 1000, 2),
        "peak_python_bytes": peak,
        "summary": analysis.summary.model_dump(mode="json"),
        "coverage_summary": analysis.coverage.summary.model_dump(mode="json"),
        "reservation": analysis.manifest.reservation.model_dump(mode="json"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--no-trace", action="store_true", help="skip separate tracemalloc pass"
    )
    args = parser.parse_args()
    workloads = [
        ("individual", 100),
        ("individual", 500),
        ("individual", 1000),
        ("multiple_members", 100),
        ("shared", 100),
        ("repeat_locator", 100),
        ("limited", 100),
    ]
    print(
        json.dumps(
            {
                "workloads": [
                    measure(name, count, not args.no_trace) for name, count in workloads
                ]
            },
            indent=2,
            ensure_ascii=True,
        )
    )


if __name__ == "__main__":
    main()
