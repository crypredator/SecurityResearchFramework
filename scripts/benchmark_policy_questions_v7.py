"""V7 paired synthetic review-question coverage; no vulnerability verdicts."""

import hashlib
import io
import json
import socket
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_discovery_holdout import summarize
from scripts.benchmark_hypothesis_discovery_v6 import make_har
from srf.analyzers import build_policy_question_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("policy_question_holdout_v7.json")
DIGEST = "2f2d40dcdc79fe0eb72ba87b8bbecb4d1f658885fb71d5d4d987738066d53ed5"
INVENTORIES = ("prior", "broad", "questions", "union")
SUPPORTED = {"object_policy", "tenant_policy"}


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-policy-question-v7":
        raise ValueError("unsupported_corpus")
    return doc


def evaluate(trace):
    # Explicit visible-field projection; no oracle or case label in HAR.
    visible = {
        "host": trace["host"],
        "entries": [
            {k: row[k] for k in ("path", "status", "body", "headers")}
            for row in trace["entries"]
        ],
    }
    raw = make_har(visible)
    source = import_artifact(
        ResearchCase(case="policy-question-v7-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    if source.status != "complete" or len(source.exchanges) != len(trace["entries"]):
        raise AssertionError("import_mismatch")
    scope = ScopeManifest(
        program="Synthetic policy review",
        source_reference="frozen V7",
        includes=(ScopeRule(scheme="https", host=trace["host"], methods=("GET",)),),
    )
    acceptance = accept_import_scope(scope, source, analyst_accepted=True)
    before = source.case.model_dump()
    report = build_policy_question_review(source, manifest=scope, acceptance=acceptance)
    features = {r.transport.occurrence_id: r for r in report.context.rows}
    evaluations = {e.occurrence_id: e for e in report.evaluations}
    ids = {e.occurrence_id for e in source.exchanges}
    if (
        set(features) != ids
        or set(evaluations) != ids
        or report.context.acceptance != acceptance
    ):
        raise AssertionError("scope_or_membership_mismatch")
    if (
        source.case.model_dump() != before
        or source.case.findings
        or any(
            getattr(report, flag) is not False
            for flag in (
                "applicability_verified",
                "authorization_verified",
                "independent_corroboration_verified",
                "evidence_provenance_verified",
                "finding_created",
                "dispatch_enabled",
            )
        )
    ):
        raise AssertionError("unexpected_authority")
    rows = []
    for i, exchange in enumerate(source.exchanges):
        item = trace["entries"][i]
        ref = exchange.occurrence_id
        row, evaluation = features[ref], evaluations[ref]
        request = next(m for m in exchange.messages if m.core.direction == "request")
        response = next(m for m in exchange.messages if m.core.direction == "response")
        if (
            exchange.position != i
            or request.method != "GET"
            or request.url != "https://" + trace["host"] + item["path"]
            or response.status != item["status"]
            or row.transport.request_message_id != request.core.id
            or row.transport.response_message_id != response.core.id
        ):
            raise AssertionError("source_membership_mismatch")
        prior = any(
            g.kind in ("native_task", "structural", "business_data") for g in row.graph
        )
        kinds = [q.kind for q in evaluation.questions]
        if any(
            q.state != "REVIEW_ONLY" or q.rule_applicability != "UNKNOWN"
            for q in evaluation.questions
        ):
            raise AssertionError("unexpected_question_authority")
        rows.append(
            dict(
                trace=trace["id"],
                id=item["id"],
                prior=prior,
                broad=bool(
                    prior or row.references or row.transport.identity_candidate_ids
                ),
                questions=bool(kinds),
                union=bool(prior or kinds),
                kinds=kinds,
                disposition=evaluation.disposition,
                oracle=item["oracle"],
            )
        )
    return rows, dict(
        trace=trace["id"],
        physical=len(ids),
        incomplete=report.incomplete,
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
    worlds = {}
    for world in ("world_a", "world_b"):
        positives = [r for r in rows if r["oracle"][world] == "violation"]
        supported = [r for r in positives if r["oracle"]["kind"] in SUPPORTED]
        worlds[world] = dict(
            inventories={
                key: summarize(
                    [{"label": r["oracle"][world], "queued": r[key]} for r in rows]
                )
                for key in INVENTORIES
            },
            exact_kind_hits=sum(r["oracle"]["kind"] in r["kinds"] for r in positives),
            exact_kind_total=len(positives),
            supported_kind_hits=sum(
                r["oracle"]["kind"] in r["kinds"] for r in supported
            ),
            supported_kind_total=len(supported),
        )
    flips = [
        r
        for r in rows
        if r["oracle"]["world_a"] == "violation" and r["oracle"]["world_b"] == "benign"
    ]
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        worlds=worlds,
        paired_flips=len(flips),
        paired_marked={key: sum(r[key] for r in flips) for key in INVENTORIES},
        question_count=sum(len(r["kinds"]) for r in rows),
        question_kinds=dict(
            sorted(Counter(k for r in rows for k in r["kinds"]).items())
        ),
        dispositions=dict(sorted(Counter(r["disposition"] for r in rows).items())),
        traces=traces,
        rows=rows,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
