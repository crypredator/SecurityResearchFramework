"""Offline coverage benchmark. Times exclude fixture construction and import."""

import io
import json
import platform
import time
import tracemalloc

from benchmark_workflow_correlation import build_har

from srf.analyzers.source_coverage import (
    CoverageLimits,
    CoverageRequest,
    PrivacyPolicyV1,
    SourceLocator,
    SourceMapping,
    inspect_source_coverage,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions


def shared_responses(imported):
    """Share one canonical response while preserving each occurrence selector."""
    rows = sorted(imported.exchanges, key=lambda row: row.occurrence_id)
    first = rows[0].messages[1].core
    common = first.model_copy(
        update={"occurrence_ids": tuple(row.occurrence_id for row in rows)}
    )
    exchanges = []
    for row in imported.exchanges:
        request, response = row.messages
        response = response.model_copy(update={"core": common})
        exchanges.append(row.model_copy(update={"messages": (request, response)}))
    fields = dict(imported.case)
    fields["messages"] = (*[row.messages[0].core for row in exchanges], common)
    return imported.model_copy(
        update={"case": ResearchCase(**fields), "exchanges": tuple(exchanges)}
    )


def workload(scenario, count):
    width = 4 if scenario == "multiple_members" else 1
    repeats = 4 if scenario == "repeat_locator" else 1
    fields = ("state", "phase", "stage", "result")[:width]
    entries = count // (width * repeats)
    document = json.loads(build_har(entries))
    value = "completed"
    if scenario == "detector_heavy":
        # Repeated card-shaped sequences have an invalid Luhn checksum.
        value = " / ".join(["reference 1234 5678 9012 3456"] * 12)
    body = json.dumps(dict.fromkeys(fields, value), separators=(",", ":"))
    for entry in document["log"]["entries"]:
        response = entry["response"]
        response["content"].update(text=body, size=len(body))
        response["bodySize"] = len(body)
    raw = json.dumps(document, separators=(",", ":")).encode("ascii")
    imported = import_artifact(
        ResearchCase(case="coverage-benchmark"),
        io.BytesIO(raw),
        ImportOptions(source="synthetic", registration_key=scenario),
    )
    if imported.status != "complete" or len(imported.exchanges) != entries:
        raise RuntimeError("benchmark_fixture_import_failed")
    if scenario == "shared":
        imported = shared_responses(imported)
    kind = "response_json_member"
    usage = "state_comparison"
    policy = PrivacyPolicyV1(
        mappings=tuple(
            SourceMapping(name=name, kind=kind, operand="string", usage=usage)
            for name in fields
        )
    )
    requests = []
    for row in imported.exchanges:
        for index in range(width):
            locator = SourceLocator(
                occurrence_id=row.occurrence_id,
                message_id=row.messages[1].core.id,
                direction="response",
                slot=1,
                kind=kind,
                ordinal=index,
            )
            request = CoverageRequest(locator=locator, mapping_ref=index, usage=usage)
            requests.extend([request] * repeats)
    # Leave room for both name and value checks on 1,000 benign requests.
    overrides = {"max_detector_invocations": 65536}
    if scenario == "shared":
        overrides["max_locators_per_message"] = count
    if scenario == "limited":
        overrides["max_detector_invocations"] = 100
    return imported, tuple(requests), policy, CoverageLimits(**overrides)


def run(scenario, count):
    imported, requests, policy, limits = workload(scenario, count)

    def inspect():
        return inspect_source_coverage(imported, requests, policy=policy, limits=limits)

    start = time.perf_counter()
    first = inspect()
    wall = time.perf_counter() - start
    tracemalloc.start()
    try:
        start = time.perf_counter()
        second = inspect()
        traced = time.perf_counter() - start
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    if first != second:
        raise RuntimeError("benchmark_runs_disagree")
    return {
        "scenario": scenario,
        "requests": count,
        "exchanges": len(imported.exchanges),
        "wall_ms": round(wall * 1000, 2),
        "tracemalloc_wall_ms": round(traced * 1000, 2),
        "peak_python_bytes": peak,
        "records_produced": len(first.records),
        "status": first.status,
        "summary": first.summary.model_dump(mode="json"),
        "limits": limits.model_dump(mode="json"),
    }


def main():
    scenarios = [("individual", count) for count in (100, 500, 1000)]
    scenarios.extend(
        (scenario, 100)
        for scenario in (
            "multiple_members",
            "shared",
            "repeat_locator",
            "detector_heavy",
            "limited",
        )
    )
    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "workloads": [run(scenario, count) for scenario, count in scenarios],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
