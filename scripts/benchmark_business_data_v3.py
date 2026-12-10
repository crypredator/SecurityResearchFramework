"""Offline diagnostic of business-field coverage and marginal review workload."""

import hashlib
import io
import json
import socket
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_discovery_holdout import summarize
from scripts.benchmark_discovery_paired_v2 import make_har
from srf.analyzers import analyze_business_data, build_structural_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("business_data_holdout_v3.json")
DIGEST = "af3e57f3d5a3d4ddf416350f6224b975fd47dd773943d5cf0733510d78a58b9f"


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-business-data-v3":
        raise ValueError("unsupported_corpus")
    return doc


def evaluate(trace):
    raw = make_har(trace)
    source = import_artifact(
        ResearchCase(case="business-v3-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    if source.status != "complete" or len(source.exchanges) != len(trace["entries"]):
        raise AssertionError("import_mismatch")
    scope = ScopeManifest(
        program="Synthetic business data",
        source_reference="frozen V3",
        includes=(ScopeRule(scheme="https", host=trace["host"], methods=("GET",)),),
    )
    args = dict(
        manifest=scope,
        acceptance=accept_import_scope(scope, source, analyst_accepted=True),
    )
    before = source.case.model_dump()
    review = build_structural_review(source, **args)
    business = analyze_business_data(source, **args)
    if review.queue.discovery.acceptance != business.acceptance:
        raise AssertionError("binding_mismatch")
    reports = (review.queue.discovery, review.shapes, business)
    if (
        source.case.model_dump() != before
        or source.case.findings
        or any(
            r.finding_created or r.authorization_verified or r.dispatch_enabled
            for r in reports
        )
        or business.sensitivity_verified
        or business.evidence_provenance_verified
    ):
        raise AssertionError("unexpected_authority")
    baseline = {ref for task in review.queue.tasks for ref in task.occurrence_ids}
    structural = {o.occurrence_id for o in review.shapes.observations}
    categories = {o.occurrence_id: o.category for o in business.observations}
    refs = {e.occurrence_id for e in source.exchanges}
    if not baseline | structural | set(categories) <= refs:
        raise AssertionError("unknown_occurrence")
    rows = []
    for i, exchange in enumerate(source.exchanges):
        item = trace["entries"][i]
        request = next(m for m in exchange.messages if m.core.direction == "request")
        response = next(m for m in exchange.messages if m.core.direction == "response")
        if (
            exchange.position != i
            or request.method != item["method"]
            or request.url != "https://" + trace["host"] + item["path"]
            or response.status != item["status"]
        ):
            raise AssertionError("exchange_identity_mismatch")
        ref = exchange.occurrence_id
        prior = ref in baseline or ref in structural
        b1 = ref in categories
        rows.append(
            dict(
                trace=trace["id"],
                id=item["id"],
                label=item["label"],
                semantic=item["semantic"],
                category=categories.get(ref),
                baseline=ref in baseline,
                structural=ref in structural,
                prior=prior,
                business=b1,
                combined=prior or b1,
            )
        )
    return rows, dict(
        trace=trace["id"],
        har_sha256=hashlib.sha256(raw).hexdigest(),
        assessed=business.assessed_rows,
        no_match=business.no_match_rows,
        ambiguous=business.ambiguous_rows,
        matched=business.matched_rows,
        omitted=business.omitted_observations,
        unassessed=business.unassessed_exchanges,
        unsupported=business.unsupported_exchanges,
        incomplete=business.incomplete,
        prior_incomplete=review.incomplete,
    )


def metrics(rows):
    results = {
        key: summarize([r | {"queued": r[key]} for r in rows])
        for key in ("baseline", "structural", "prior", "business", "combined")
    }
    additional = [r for r in rows if r["business"] and not r["prior"]]
    results["overlap"] = dict(
        both=sum(r["prior"] and r["business"] for r in rows),
        prior_only=sum(r["prior"] and not r["business"] for r in rows),
        business_only=len(additional),
        neither=sum(not r["combined"] for r in rows),
        added_by_label={
            label: sum(r["label"] == label for r in additional)
            for label in ("violation", "benign", "unknown")
        },
    )
    results["category_accounting"] = {
        category: dict(
            oracle=sum(r["semantic"] == category for r in rows),
            exact=sum(
                r["semantic"] == category and r["category"] == category for r in rows
            ),
            emitted=sum(r["category"] == category for r in rows),
        )
        for category in ("monetary", "quantity", "lifecycle", "temporal")
    }
    return results


def run():
    doc = load_corpus()

    def offline(*args, **kwargs):
        raise AssertionError("network forbidden")

    rows, traces = [], []
    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        for trace in doc["traces"]:
            group, stats = evaluate(trace)
            rows.extend(group)
            traces.append(stats)
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        metrics=metrics(rows),
        accounting={
            k: sum(t[k] for t in traces)
            for k in (
                "assessed",
                "no_match",
                "ambiguous",
                "matched",
                "omitted",
                "unassessed",
                "unsupported",
            )
        },
        traces=traces,
        rows=rows,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
