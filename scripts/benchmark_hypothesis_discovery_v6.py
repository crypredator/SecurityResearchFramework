"""V6 local identity-aware inventory coverage, not vulnerability detection."""

import hashlib
import io
import json
import socket
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_discovery_holdout import summarize
from srf.analyzers import build_identity_premise_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("hypothesis_discovery_holdout_v6.json")
DIGEST = "9b6291163eb7b960315e94dec7be3c56e21398d58fe47b9bebce62aebbcc8b1e"


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-hypothesis-discovery-v6":
        raise ValueError("unsupported_corpus")
    return doc


def make_har(trace):
    entries = []
    for i, row in enumerate(trace["entries"]):
        body = json.dumps(row["body"], separators=(",", ":"))
        entries.append(
            {
                "startedDateTime": f"2026-02-01T10:00:{i:02d}.000Z",
                "time": 12,
                "request": {
                    "method": "GET",
                    "url": "https://" + trace["host"] + row["path"],
                    "httpVersion": "HTTP/1.1",
                    "headers": [
                        {"name": k, "value": v} for k, v in row["headers"].items()
                    ],
                    "bodySize": 0,
                },
                "response": {
                    "status": row["status"],
                    "statusText": "Synthetic",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {
                        "mimeType": "application/json",
                        "size": len(body),
                        "text": body,
                    },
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
        ResearchCase(case="hypothesis-v6-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    if source.status != "complete" or len(source.exchanges) != len(trace["entries"]):
        raise AssertionError("import_mismatch")
    scope = ScopeManifest(
        program="Synthetic identity inventory",
        source_reference="frozen V6",
        includes=(ScopeRule(scheme="https", host=trace["host"], methods=("GET",)),),
    )
    before = source.case.model_dump()
    report = build_identity_premise_review(
        source,
        manifest=scope,
        acceptance=accept_import_scope(scope, source, analyst_accepted=True),
    )
    app = report.review.application
    graph = app.graph.context
    prior = {
        ref
        for obs in graph.observations
        if obs.kind in ("native_task", "structural", "business_data")
        for ref in obs.occurrence_ids
    }
    references = {r.occurrence_id for r in app.references.observations}
    relevant = {
        sid
        for c in report.candidates
        for sid in (*c.left_signal_ids, *c.right_signal_ids)
    }
    identity = {
        m.occurrence_id
        for c in report.review.identity.candidates
        for m in c.members
        if m.native_signal_id in relevant
    }
    refs = {e.occurrence_id for e in source.exchanges}
    if set(graph.occurrence_ids) != refs or not prior | references | identity <= refs:
        raise AssertionError("scope_or_membership_mismatch")
    if (
        source.case.model_dump() != before
        or source.case.findings
        or report.finding_created
        or report.authorization_verified
        or report.dispatch_enabled
        or report.policy_verified
        or report.semantic_identity_verified
    ):
        raise AssertionError("unexpected_authority")
    rows = []
    for i, exchange in enumerate(source.exchanges):
        item = trace["entries"][i]
        request = next(m for m in exchange.messages if m.core.direction == "request")
        response = next(m for m in exchange.messages if m.core.direction == "response")
        if (
            exchange.position != i
            or request.method != "GET"
            or request.url != "https://" + trace["host"] + item["path"]
            or response.status != item["status"]
        ):
            raise AssertionError("source_membership_mismatch")
        ref = exchange.occurrence_id
        rows.append(
            dict(
                trace=trace["id"],
                id=item["id"],
                label=item["label"],
                prior=ref in prior,
                reference=ref in references,
                identity=ref in identity,
                combined=ref in prior | references | identity,
            )
        )
    return rows, dict(
        trace=trace["id"],
        incomplete=report.incomplete,
        physical=len(refs),
        har_sha256=hashlib.sha256(raw).hexdigest(),
    )


def run():
    doc = load_corpus()
    rows, traces = [], []

    def offline(*a, **kw):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        for trace in doc["traces"]:
            items, meta = evaluate(trace)
            rows.extend(items)
            traces.append(meta)
    metrics = {
        key: summarize([r | {"queued": r[key]} for r in rows])
        for key in ("prior", "reference", "identity", "combined")
    }
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        metrics=metrics,
        traces=traces,
        rows=rows,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
