"""Offline frozen synthetic discovery benchmark; measures review coverage, not proof."""

import hashlib
import io
import json
import socket
import time
from pathlib import Path
from unittest.mock import patch

from srf.analyzers import build_review_queue
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("discovery_holdout_v1.json")
DIGEST = "549b6920eeaa9cda5c44c37fbe86f1bb42aabb9e596e140f779bb311fc0189f1"


def load_corpus():
    raw = CORPUS.read_bytes()
    # Canonicalize checkout line endings only; the JSON content is frozen.
    normalized = raw.replace(b"\r\n", b"\n")
    candidates = (raw, normalized, normalized.replace(b"\n", b"\r\n"))
    if not any(hashlib.sha256(v).hexdigest() == DIGEST for v in candidates):
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-discovery-holdout.v1":
        raise ValueError("unsupported_corpus")
    return doc


def make_har(app):
    entries = []
    for i, row in enumerate(app["cases"]):
        body = json.dumps(row["body"], separators=(",", ":"))
        content = {"mimeType": "application/json", "size": len(body)}
        if row["body"] is not None:
            content["text"] = body
        entries.append(
            {
                "startedDateTime": f"2026-01-02T10:00:{i:02d}Z",
                "time": 12,
                "request": {
                    "method": row["method"],
                    "url": "https://" + app["host"] + row["path"],
                    "httpVersion": "HTTP/1.1",
                    "headers": [],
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


def summarize(rows):
    positives = [r for r in rows if r["label"] == "violation"]
    negatives = [r for r in rows if r["label"] == "benign"]
    unknown = [r for r in rows if r["label"] == "unknown"]
    if len(positives) + len(negatives) + len(unknown) != len(rows):
        raise ValueError("invalid_label")
    tp = sum(r["queued"] for r in positives)
    fp = sum(r["queued"] for r in negatives)
    un = sum(r["queued"] for r in unknown)

    def ratio(a, b):
        return a / b if b else None

    return dict(
        n=len(rows),
        violations=len(positives),
        benign=len(negatives),
        unknown=len(unknown),
        queued_violations=tp,
        missed_violations=len(positives) - tp,
        queued_benign=fp,
        unqueued_benign=len(negatives) - fp,
        queued_unknown=un,
        unqueued_unknown=len(unknown) - un,
        violation_review_recall=ratio(tp, len(positives)),
        labelled_queue_yield=ratio(tp, tp + fp),
        benign_review_rate=ratio(fp, len(negatives)),
        review_fraction=ratio(tp + fp + un, len(rows)),
    )


def evaluate_app(app):
    raw = make_har(app)
    source = import_artifact(
        ResearchCase(case="holdout-" + app["app"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    if len(source.exchanges) != len(app["cases"]):
        raise AssertionError("import_count_mismatch")
    manifest = ScopeManifest(
        program="Synthetic holdout",
        source_reference="frozen scenario corpus",
        includes=(
            ScopeRule(
                scheme="https", host=app["host"], methods=("GET", "POST", "PATCH")
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    start = time.perf_counter()
    queue = build_review_queue(source, manifest=manifest, acceptance=acceptance)
    elapsed = time.perf_counter() - start
    by_id = {}
    for i, exchange in enumerate(source.exchanges):
        request = next(m for m in exchange.messages if m.core.direction == "request")
        # Require original order and exact request identity before label matching.
        row = app["cases"][i]
        response = next(m for m in exchange.messages if m.core.direction == "response")
        if (
            exchange.position != i
            or request.method != row["method"]
            or request.url != "https://" + app["host"] + row["path"]
            or response.status != row["status"]
        ):
            raise AssertionError("exchange_identity_mismatch")
        by_id[exchange.occurrence_id] = i
    if len(by_id) != len(app["cases"]):
        raise AssertionError("occurrence_identity_collision")
    positions = {}
    for lead in queue.discovery.leads:
        for ref in lead.occurrence_ids:
            positions.setdefault(by_id[ref], set()).add(lead.kind)
        if lead.assessment != "UNASSESSED" or lead.rule_applicability != "UNKNOWN":
            raise AssertionError("unexpected_lead_authority")
    if (
        queue.discovery.finding_created
        or queue.discovery.dispatch_enabled
        or queue.discovery.authorization_verified
        or source.case.findings
    ):
        raise AssertionError("unexpected_authority")
    rows = [
        dict(
            app=app["app"],
            id=row["id"],
            label=row["label"],
            queued=i in positions,
            lead_kinds=sorted(positions.get(i, ())),
        )
        for i, row in enumerate(app["cases"])
    ]
    return rows, dict(
        app=app["app"],
        import_status=source.status,
        incomplete=queue.discovery.incomplete,
        leads=len(queue.discovery.leads),
        tasks=len(queue.tasks),
        seconds=round(elapsed, 6),
        **summarize(rows),
    )


def run():
    doc = load_corpus()

    def offline(*args, **kwargs):
        raise AssertionError("network forbidden")

    rows, apps = [], []
    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        for app in doc["apps"]:
            group, stats = evaluate_app(app)
            rows.extend(group)
            apps.append(stats)
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        metric_unit="exchange_with_any_review_lead",
        summary=summarize(rows),
        apps=apps,
        rows=rows,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
