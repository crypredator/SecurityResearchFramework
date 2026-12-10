"""Offline C2 diagnostic: observed equality/difference is not backend truth."""

import hashlib
import io
import json
import socket
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from srf.analyzers import analyze_business_effects
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("business_effect_holdout_v5.json")
DIGEST = "5cea857a255ce13fd2191f71c4e7f6eef1fea73390002de928770931bb707f2d"
OUTCOMES = ("different_snapshot_values", "equal_snapshot_values", "abstained")
POLICIES = ("violation", "benign", "unknown")


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-effect-v5":
        raise ValueError("unsupported_corpus")
    return doc


def make_har(trace):
    entries = []
    for row in trace["entries"]:
        body = json.dumps(row["body"], separators=(",", ":"))
        content = {"mimeType": "application/json", "size": len(body)}
        if row["body"] is not None:
            content["text"] = body
        host = "outside.invalid" if row.get("outside") else trace["host"]
        fraction = "" if row.get("untimed") else ".000"
        entry = {
            "startedDateTime": f"2026-02-01T10:00:{row['second']:02d}{fraction}Z",
            "time": 12,
            "request": {
                "method": row["method"],
                "url": "https://" + host + row["path"],
                "httpVersion": "HTTP/1.1",
                "headers": [],
                "bodySize": 0,
            },
            "timings": {},
        }
        if not row.get("missing_response"):
            entry["response"] = {
                "status": row["status"],
                "statusText": "Synthetic",
                "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": content,
                "bodySize": len(body),
                "redirectURL": "",
            }
        entries.append(entry)
    return json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()


def evaluate(trace):
    raw = make_har(trace)
    source = import_artifact(
        ResearchCase(case="effect-v5-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic effect HAR"),
    )
    if len(source.exchanges) != len(trace["entries"]):
        raise AssertionError("import_count_mismatch")
    manifest = ScopeManifest(
        program="Synthetic effect observation",
        source_reference="frozen V5",
        includes=(
            ScopeRule(
                scheme="https", host=trace["host"], methods=("GET", "PATCH", "HEAD")
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    before = source.case.model_dump()
    report = analyze_business_effects(source, manifest=manifest, acceptance=acceptance)
    refs = {}
    for i, exchange in enumerate(source.exchanges):
        item = trace["entries"][i]
        request = next(m for m in exchange.messages if m.core.direction == "request")
        response = next(
            (m for m in exchange.messages if m.core.direction == "response"), None
        )
        host = "outside.invalid" if item.get("outside") else trace["host"]
        if (
            exchange.position != i
            or request.method != item["method"]
            or request.url != "https://" + host + item["path"]
            or (response is None) != bool(item.get("missing_response"))
            or (response is not None and response.status != item["status"])
        ):
            raise AssertionError("source_membership_mismatch")
        refs[exchange.occurrence_id] = item["id"]
    if report.context.acceptance != acceptance:
        raise AssertionError("acceptance_mismatch")
    if (
        any(
            getattr(report, flag)
            for flag in (
                "backend_effect_verified",
                "resource_identity_verified",
                "causality_verified",
                "authorization_verified",
                "evidence_provenance_verified",
                "invariant_violation_verified",
                "finding_created",
                "dispatch_enabled",
            )
        )
        or source.case.model_dump() != before
        or source.case.findings
    ):
        raise AssertionError("unexpected_authority")
    actual = sorted(
        (
            dict(
                operation=refs[e.operation_id],
                outcome=e.outcome,
                reason=e.reason,
                before=refs[e.before_id] if e.before_id else None,
                after=refs[e.after_id] if e.after_id else None,
            )
            for e in report.evaluations
        ),
        key=lambda e: e["operation"],
    )
    expected = sorted(trace["expected"], key=lambda e: e["operation"])
    return dict(
        trace=trace["id"],
        physical=len(refs),
        policy=trace["policy"],
        har_sha256=hashlib.sha256(raw).hexdigest(),
        actual=actual,
        expected=expected,
        exact_match=actual == expected,
        import_complete=report.context.import_complete,
        incomplete=report.incomplete,
        scoped=report.context.scoped_exchanges,
        excluded=report.context.excluded_exchanges,
    )


def summarize(rows):
    observed = Counter(e["outcome"] for t in rows for e in t["actual"])
    expected = Counter(e["outcome"] for t in rows for e in t["expected"])
    reasons = Counter(
        e["reason"] for t in rows for e in t["actual"] if e["outcome"] == "abstained"
    )
    count = sum(observed.values())
    resolved = observed[OUTCOMES[0]] + observed[OUTCOMES[1]]
    return dict(
        traces=len(rows),
        physical=sum(t["physical"] for t in rows),
        exact_traces=sum(t["exact_match"] for t in rows),
        expected_evaluations=sum(expected.values()),
        actual_evaluations=count,
        expected_outcomes={k: expected[k] for k in OUTCOMES},
        observed_outcomes={k: observed[k] for k in OUTCOMES},
        reason_counts=dict(sorted(reasons.items())),
        resolution_fraction=resolved / count if count else None,
        incomplete_traces=sum(t["incomplete"] for t in rows),
        policy_traces={
            k: dict(
                traces=sum(t["policy"] == k for t in rows),
                different=sum(
                    t["policy"] == k
                    and any(e["outcome"] == OUTCOMES[0] for e in t["actual"])
                    for t in rows
                ),
            )
            for k in POLICIES
        },
    )


def run():
    doc = load_corpus()

    def offline(*args, **kwargs):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        rows = [evaluate(t) for t in doc["traces"]]
    return dict(
        corpus_sha256=DIGEST,
        representative=False,
        external_labels=False,
        metrics=summarize(rows),
        traces=rows,
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if all(t["exact_match"] for t in result["traces"]) else 1)
