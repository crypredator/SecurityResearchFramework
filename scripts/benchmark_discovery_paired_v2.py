"""Offline paired-policy diagnostic; separate workload from oracle worlds."""

import hashlib
import io
import json
import socket
from pathlib import Path
from unittest.mock import patch

from srf.analyzers import build_structural_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("discovery_holdout_v2.json")
DIGEST = "8e37c8a434fd9c59c20db23581ad1bafd1a5a01109762ce00ceea525398d866c"


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-discovery-paired-v2":
        raise ValueError("unsupported_corpus")
    return doc


def make_har(trace):
    entries = []
    for i, row in enumerate(trace["entries"]):
        body = json.dumps(row["body"], separators=(",", ":"))
        content = {"mimeType": "application/json", "size": len(body)}
        if row["body"] is not None:
            content["text"] = body
        entries.append(
            {
                "startedDateTime": f"2026-02-01T10:00:{i:02d}Z",
                "time": 12,
                "request": {
                    "method": row["method"],
                    "url": "https://" + trace["host"] + row["path"],
                    "httpVersion": "HTTP/1.1",
                    "headers": [
                        {
                            "name": "Authorization",
                            "value": "Bearer SYNTHETIC_OFFLINE_SESSION",
                        }
                    ],
                    "bodySize": 0,
                },
                "response": {
                    "status": row["status"],
                    "statusText": "Synthetic",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": content,
                    "bodySize": len(body),
                    "redirectURL": "",
                },
                "timings": {},
            }
        )
    return json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()


def evaluate(trace):
    raw = make_har(trace)
    source = import_artifact(
        ResearchCase(case="paired-v2-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="synthetic paired policy HAR"),
    )
    if source.status != "complete" or len(source.exchanges) != len(trace["entries"]):
        raise AssertionError("import_mismatch")
    scope = ScopeManifest(
        program="Synthetic paired policy",
        source_reference="frozen local corpus",
        includes=(
            ScopeRule(scheme="https", host=trace["host"], methods=("GET", "PATCH")),
        ),
    )
    before = source.case.model_dump()
    report = build_structural_review(
        source,
        manifest=scope,
        acceptance=accept_import_scope(scope, source, analyst_accepted=True),
    )
    baseline = {ref for task in report.queue.tasks for ref in task.occurrence_ids}
    shapes = {row.occurrence_id for row in report.shapes.observations}
    if (
        source.case.model_dump() != before
        or source.case.findings
        or report.shapes.finding_created
        or report.queue.discovery.finding_created
        or report.shapes.authorization_verified
        or report.queue.discovery.authorization_verified
        or report.shapes.dispatch_enabled
        or report.queue.discovery.dispatch_enabled
    ):
        raise AssertionError("unexpected_authority")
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
        rows.append(
            dict(
                position=i,
                label=item["label"],
                baseline=ref in baseline,
                structural=ref in shapes,
                combined=ref in baseline or ref in shapes,
            )
        )
    target = rows[trace["oracle"]["target_position"]]
    return dict(
        trace=trace["id"],
        har_sha256=hashlib.sha256(raw).hexdigest(),
        worlds=[w["label"] for w in trace["oracle"]["worlds"]],
        target=target,
        rows=rows,
        baseline_incomplete=report.queue.discovery.incomplete,
        structural_incomplete=report.shapes.incomplete,
        assessed=report.shapes.assessed_rows,
        ambiguous=report.shapes.ambiguous_rows,
        unassessed=report.shapes.unassessed_exchanges,
        non_read=report.shapes.non_read_exchanges,
        no_match=report.shapes.no_match_rows,
        omitted=report.shapes.omitted_observations,
    )


def summarize(traces, key):
    rows = [r for t in traces for r in t["rows"]]
    pairs = [t for t in traces if t["worlds"] == ["violation", "benign"]]
    unknown = [t for t in traces if t["worlds"] == ["unknown"]]
    if len(pairs) + len(unknown) != len(traces):
        raise ValueError("invalid_worlds")
    flagged = sum(t["target"][key] for t in pairs)
    background = [r for r in rows if r["label"] == "benign"]
    marked = sum(r[key] for r in rows)

    def ratio(a, b):
        return a / b if b else None

    return dict(
        physical_exchanges=len(rows),
        marked_exchanges=marked,
        workload_fraction=ratio(marked, len(rows)),
        pairs=len(pairs),
        paired_targets_marked=flagged,
        violation_worlds_marked=flagged,
        violation_worlds_missed=len(pairs) - flagged,
        benign_worlds_marked=flagged,
        benign_worlds_unmarked=len(pairs) - flagged,
        paired_violation_review_recall=ratio(flagged, len(pairs)),
        paired_benign_review_rate=ratio(flagged, len(pairs)),
        paired_target_yield=ratio(flagged, 2 * flagged),
        background_exchanges=len(background),
        background_marked=sum(r[key] for r in background),
        unknown_targets=len(unknown),
        unknown_targets_marked=sum(t["target"][key] for t in unknown),
    )


def run():
    doc = load_corpus()

    def offline(*args, **kwargs):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        traces = [evaluate(t) for t in doc["traces"]]
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        paired_worlds_share_one_physical_capture=True,
        baseline=summarize(traces, "baseline"),
        structural=summarize(traces, "structural"),
        combined=summarize(traces, "combined"),
        structural_accounting={
            k: sum(t[k] for t in traces)
            for k in (
                "assessed",
                "ambiguous",
                "unassessed",
                "non_read",
                "no_match",
                "omitted",
            )
        },
        traces=traces,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
