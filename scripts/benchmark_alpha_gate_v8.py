"""Offline product-goal diagnostic; no automatic vulnerability verdict."""

import hashlib
import io
import json
import socket
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_discovery_holdout import summarize
from scripts.benchmark_hypothesis_discovery_v6 import make_har
from srf.analyzers import build_research_review
from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("alpha_gate_corpus_v8.json")
DIGEST = "855ca45cbc5e62c8b0debcafc42c47b8798df9371fd1fc732374aa02e3c0ef24"
MODES = ("native", "prior", "questions", "union", "groups")


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    return json.loads(raw)


def capture_bytes(trace):
    visible = {
        "host": trace["host"],
        "entries": [
            {key: row[key] for key in ("path", "status", "body", "headers")}
            for row in trace["entries"]
        ],
    }
    har = json.loads(make_har(visible))
    for entry, row in zip(har["log"]["entries"], trace["entries"], strict=True):
        entry["request"]["method"] = row["method"]
    return json.dumps(har, separators=(",", ":")).encode()


def evaluate(trace):
    raw = capture_bytes(trace)
    source = import_artifact(
        ResearchCase(case="alpha-v8-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    assert source.status == "complete" and len(source.exchanges) == len(
        trace["entries"]
    )
    manifest = ScopeManifest(
        program="Synthetic alpha gate",
        source_reference="frozen V8",
        includes=(
            ScopeRule(
                scheme="https",
                host=trace["host"],
                methods=("GET", "HEAD", "POST", "PATCH"),
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    before = source.case.model_dump()
    review = build_research_review(source, manifest=manifest, acceptance=acceptance)
    groups = project_cross_evidence(review)
    assert source.case.model_dump() == before and not source.case.findings
    assert not review.policy.finding_created and not review.policy.dispatch_enabled
    assert review.policy.base.context.acceptance == acceptance
    by_id = {r.transport.occurrence_id: r for r in review.policy.base.context.rows}
    question_map = {
        r.occurrence_id: {q.kind for q in r.questions}
        for r in review.policy.base.evaluations
    }
    for q in review.policy.questions:
        question_map[q.occurrence_id].add(q.kind)
    grouped = {ref for g in groups for ref in g.occurrence_ids}
    assert set(by_id) == {e.occurrence_id for e in source.exchanges}
    rows = []
    for exchange, oracle in zip(source.exchanges, trace["entries"], strict=True):
        ref = exchange.occurrence_id
        request = next(m for m in exchange.messages if m.core.direction == "request")
        response = next(m for m in exchange.messages if m.core.direction == "response")
        assert request.url == "https://" + trace["host"] + oracle["path"]
        assert (
            request.method == oracle["method"] and response.status == oracle["status"]
        )
        features = by_id[ref]
        assert features.transport.request_message_id == request.core.id
        assert features.transport.response_message_id == response.core.id
        native = any(g.kind == "native_task" for g in features.graph)
        prior = any(
            g.kind in ("native_task", "structural", "business_data")
            for g in features.graph
        )
        kinds = sorted(question_map[ref])
        rows.append(
            dict(
                trace=trace["id"],
                id=oracle["id"],
                label=oracle["label"],
                kind=oracle["kind"],
                native=native,
                prior=prior,
                questions=bool(kinds),
                union=bool(prior or kinds),
                groups=ref in grouped,
                exact=oracle["kind"] in kinds,
                kinds=kinds,
            )
        )
    return rows, dict(
        trace=trace["id"],
        incomplete=review.incomplete,
        physical=len(rows),
        review_groups=len(groups),
        references=len(review.inventory.references.links),
        findings=len(source.case.findings),
    )


def run():
    rows, traces = [], []

    def offline(*a, **kw):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        for trace in load_corpus()["traces"]:
            items, meta = evaluate(trace)
            rows.extend(items)
            traces.append(meta)
    worlds = {}
    for world in ("A", "B"):
        worlds[world] = {
            key: summarize(
                [
                    {
                        "label": "benign"
                        if world == "B" and r["label"] == "violation"
                        else r["label"],
                        "queued": r[key],
                    }
                    for r in rows
                ]
            )
            for key in MODES
        }
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        worlds=worlds,
        traces=traces,
        rows=rows,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
