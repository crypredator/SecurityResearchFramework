"""Reproduce the offline Stage B benchmark with synthetic response records."""

import argparse
import io
import json
import time
import tracemalloc

from benchmark_analysis_foundation import _entry

from srf.analyzers._invariant_profiles import (
    AllowedTransition,
    ForbiddenTransition,
    InvariantProfile,
    MonotonicConstraint,
    RequiredRelationship,
)
from srf.analyzers.analysis_foundation import FoundationOptions
from srf.analyzers.business_invariants import (
    InvariantLimits,
    analyze_business_invariants,
)
from srf.analyzers.business_logic import LifecycleProfile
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


def workload(scenario, count):
    dense = scenario == "dense"
    entries = []
    for i in range(count):
        row = _entry(i, dense=dense)
        row["request"]["method"] = "PATCH"
        body = (
            {
                "id": "7",
                "tenant_id": "1",
                "revision": count - i,
                "sequence": i,
                "epoch": 1,
                "projection": True,
            }
            if dense
            else {
                "phase": "pending",
                "status": "completed" if i % 10 == 0 else "approved",
            }
        )
        content = json.dumps(body)
        row["response"]["content"].update(text=content, size=len(content))
        row["response"]["bodySize"] = len(content)
        entries.append(row)
    raw = json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()
    result = import_artifact(
        ResearchCase(case="invariant-benchmark"),
        io.BytesIO(raw),
        ImportOptions(registration_key=f"synthetic-{scenario}-{count}"),
    )
    mappings = []
    for name in body:
        identity = name in ("id", "tenant_id")
        integer = type(body[name]) is int
        boolean = type(body[name]) is bool
        mappings.append(
            SourceMapping(
                name=name,
                kind="response_json_member",
                operand="integer" if integer else "boolean" if boolean else "string",
                numeric_domain=("sequence_number" if name == "sequence" else "quantity")
                if integer
                else "unspecified",
                usage="resource_identity_comparison"
                if identity
                else "state_comparison",
                namespace_ref=int(name == "tenant_id"),
            )
        )
    requests = tuple(
        CoverageRequest(
            mapping_ref=j,
            usage=m.usage,
            locator=SourceLocator(
                occurrence_id=row.occurrence_id,
                message_id=row.messages[1].core.id,
                kind=m.kind,
                direction="response",
                slot=1,
                ordinal=j,
            ),
        )
        for row in result.exchanges
        for j, m in enumerate(mappings)
    )
    rules = (
        (
            MonotonicConstraint(
                rule_id=4,
                collection="orders",
                operation="update_candidate",
                value_ref=2,
                order_ref=3,
                epoch_ref=4,
                resource_ref=0,
                tenant_ref=1,
                projection_ref=5,
                order_basis="authoritative_sequence",
                scale="revision",
            ),
        )
        if dense
        else (
            AllowedTransition(
                rule_id=1,
                collection="orders",
                operation="update_candidate",
                before_ref=0,
                after_ref=1,
                tenant_independent=True,
                record_basis="explicit_transition_record",
                pairs=(("pending", "approved"),),
            ),
            ForbiddenTransition(
                rule_id=2,
                collection="orders",
                operation="update_candidate",
                before_ref=0,
                after_ref=1,
                tenant_independent=True,
                record_basis="explicit_transition_record",
                pairs=(("pending", "completed"),),
            ),
            RequiredRelationship(
                rule_id=3,
                collection="orders",
                operation="update_candidate",
                record_basis="same_response_projection",
                tenant_independent=True,
                left_ref=0,
                right_ref=1,
                value_type="enum",
                relation="allowed_pairs",
                pairs=(("pending", "approved"),),
            ),
        )
    )
    return (
        result,
        requests,
        dict(
            profiles=(InvariantProfile(rules=rules),),
            policy=PrivacyPolicyV1(mappings=tuple(mappings)),
            profile=WorkflowCorrelationProfile(
                lifecycle_profile=LifecycleProfile(
                    state_fields=tuple(
                        name for name in body if name not in ("id", "tenant_id")
                    )
                ),
                tenant_mappings=(
                    TenantScopeMapping(
                        mapping_id="tenant-map",
                        source="json",
                        direction="response",
                        name="tenant_id",
                    ),
                )
                if dense
                else (),
            ),
            options=FoundationOptions(
                max_requests=2048,
                max_evidence=8192,
                coverage=CoverageLimits(
                    max_requests=2048,
                    max_records=2048,
                    max_detector_invocations=131072,
                    max_match_enumerations=131072,
                ),
            ),
            limits=InvariantLimits(max_candidates=1 if scenario == "limited" else 512),
        ),
    )


def measure(scenario, count, trace):
    result, requests, config = workload(scenario, count)
    start = time.perf_counter()
    report = analyze_business_invariants(result, requests, **config)
    elapsed = time.perf_counter() - start
    expected = (
        1
        if scenario == "limited"
        else count - 1
        if scenario == "dense"
        else 3 * ((count + 9) // 10)
    )
    assert report.summary.candidates == expected, (
        scenario,
        report.status,
        report.summary,
    )
    assert report.summary.evaluations == (
        count - 1 if scenario == "dense" else 3 * count
    )
    if scenario == "limited":
        assert report.status == "partial"
        assert report.summary.suppressed_candidates == 3 * ((count + 9) // 10) - 1
    else:
        assert report.status == "complete" and not report.summary.indeterminate
    peak = traced_wall = None
    if trace:
        tracemalloc.start()
        try:
            start = time.perf_counter()
            repeated = analyze_business_invariants(result, requests, **config)
            traced_wall = time.perf_counter() - start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert repeated == report
    return {
        "scenario": scenario,
        "exchanges": count,
        "requests": len(requests),
        "wall_seconds": round(elapsed, 4),
        "peak_python_bytes": peak,
        "tracemalloc_wall_seconds": traced_wall,
        "status": report.status,
        "summary": report.summary.model_dump(mode="json"),
        "limits": config["limits"].model_dump(mode="json"),
        "foundation_options": config["options"].model_dump(mode="json"),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-trace", action="store_true")
    args = parser.parse_args()
    for scenario, count in (
        ("individual", 100),
        ("individual", 500),
        ("individual", 1000),
        ("dense", 100),
        ("limited", 100),
    ):
        print(json.dumps(measure(scenario, count, not args.no_trace)), flush=True)
