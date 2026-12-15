"""V9 executable model benchmark: freeze before SRF evaluation."""

import hashlib
import io
import json
import socket
import sys
from pathlib import Path
from unittest.mock import patch

from scripts import discovery_lab_v9 as lab
from scripts.benchmark_hypothesis_discovery_v6 import make_har
from scripts.discovery_lab_oracle_v9 import KINDS, violates

HOST = "workspace-model.invalid"
FREEZE = Path(__file__).with_name("discovery_lab_v9_freeze.json")
MODES = ("native", "questions", "union", "groups")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def capture(interactions):
    raw = make_har(
        {
            "host": HOST,
            "entries": [
                {"path": r.path, "status": s.status, "body": s.body, "headers": {}}
                for r, s in interactions
            ],
        }
    )
    har = json.loads(raw)
    for entry, (request, _) in zip(har["log"]["entries"], interactions, strict=True):
        target = entry["request"]
        target["method"] = request.method
        if request.data is not None:
            text = json.dumps(request.data, separators=(",", ":"))
            target["headers"].append(
                {"name": "Content-Type", "value": "application/json"}
            )
            target["postData"] = {"mimeType": "application/json", "text": text}
            target["bodySize"] = len(text.encode())
    return json.dumps(har, separators=(",", ":")).encode()


def cases():
    for family in lab.FAMILIES:
        for faulty in (False, True):
            interactions, target, state = lab.execute(family, faulty)
            actual = violates(
                family, interactions, target, state, summary_restricted=faulty
            )
            if actual is not faulty:
                raise AssertionError("fixture_policy_mismatch")
            yield (
                {
                    "family": family,
                    "variant": "faulty" if faulty else "fixed",
                    "target": target,
                    "violation": actual,
                    "kind": KINDS[family],
                    "visible_contrast": family != "hidden_function",
                },
                capture(interactions),
            )


def manifest():
    base = Path(__file__).parent
    filenames = (
        "discovery_lab_v9.py",
        "discovery_lab_oracle_v9.py",
        "benchmark_discovery_lab_v9.py",
        "benchmark_hypothesis_discovery_v6.py",
    )
    return {
        "schema": "srf-executable-model-v9",
        "source_sha256_lf": {
            f: sha((base / f).read_bytes().replace(b"\r\n", b"\n")) for f in filenames
        },
        "cases": [meta | {"har_sha256": sha(raw)} for meta, raw in cases()],
    }


def freeze():
    with FREEZE.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(manifest(), f, indent=2)
        f.write("\n")


def evaluate(meta, raw):
    from srf.analyzers import build_research_review
    from srf.analyzers.cross_evidence_review import project_cross_evidence
    from srf.core.validation import ResearchCase
    from srf.integrations.http.har import import_artifact
    from srf.integrations.http.models import ImportOptions
    from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

    # Same case identity for identical byte captures. No labels enter input.
    source = import_artifact(
        ResearchCase(case="v9-" + sha(raw)),
        io.BytesIO(raw),
        ImportOptions(source="offline executable model"),
    )
    assert source.status == "complete"
    scope = ScopeManifest(
        program="Offline fixture",
        source_reference="V9 model",
        includes=(
            ScopeRule(scheme="https", host=HOST, methods=("GET", "POST", "PATCH")),
        ),
    )
    acceptance = accept_import_scope(scope, source, analyst_accepted=True)
    before = source.case.model_dump()
    review = build_research_review(source, manifest=scope, acceptance=acceptance)
    groups = project_cross_evidence(review)
    assert source.case.model_dump() == before and not source.case.findings
    assert not review.policy.finding_created and not review.policy.dispatch_enabled
    assert review.policy.base.context.acceptance == acceptance
    by_id = {r.transport.occurrence_id: r for r in review.policy.base.context.rows}
    questions = {
        e.occurrence_id: {q.kind for q in e.questions}
        for e in review.policy.base.evaluations
    }
    for q in review.policy.questions:
        questions[q.occurrence_id].add(q.kind)
    grouped = {ref for g in groups for ref in g.occurrence_ids}
    assert set(by_id) == {e.occurrence_id for e in source.exchanges}
    target_ref = source.exchanges[meta["target"]].occurrence_id
    rows = []
    for e in source.exchanges:
        row = by_id[e.occurrence_id]
        req = next(m for m in e.messages if m.core.direction == "request")
        resp = next(m for m in e.messages if m.core.direction == "response")
        assert (req.core.id, resp.core.id) == (
            row.transport.request_message_id,
            row.transport.response_message_id,
        )
        native = any(g.kind == "native_task" for g in row.graph)
        prior = any(
            g.kind in ("native_task", "structural", "business_data") for g in row.graph
        )
        kinds = sorted(questions[e.occurrence_id])
        rows.append(
            dict(
                position=e.position,
                target=e.occurrence_id == target_ref,
                kinds=kinds,
                native=native,
                questions=bool(kinds),
                union=bool(prior or kinds),
                groups=e.occurrence_id in grouped,
            )
        )
    target = rows[meta["target"]]
    assert target["target"]
    return meta | {
        "rows": rows,
        "target_result": target,
        "exact": meta["kind"] in target["kinds"],
        "incomplete": review.incomplete,
        "findings": len(source.case.findings),
    }


def run():
    if json.loads(FREEZE.read_text(encoding="utf-8")) != manifest():
        raise ValueError("frozen_lab_mismatch")

    def offline(*a, **kw):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        results = [evaluate(meta, raw) for meta, raw in cases()]
    positives = [r for r in results if r["visible_contrast"] and r["violation"]]
    negatives = [r for r in results if r["visible_contrast"] and not r["violation"]]
    hidden = [r for r in results if not r["visible_contrast"]]
    assert hidden[0]["rows"] == hidden[1]["rows"]
    metrics = {}
    for mode in MODES:
        metrics[mode] = {
            "visible_positive_targets": sum(
                r["target_result"][mode] for r in positives
            ),
            "visible_negative_targets": sum(
                r["target_result"][mode] for r in negatives
            ),
            "background_marked": sum(
                row[mode] for r in results for row in r["rows"] if not row["target"]
            ),
            "all_marked": sum(row[mode] for r in results for row in r["rows"]),
        }
    return {
        "representative": False,
        "external_oracle": False,
        "model_executed": True,
        "cases": len(results),
        "unique_captures": len({x["har_sha256"] for x in manifest()["cases"]}),
        "exchanges": sum(len(r["rows"]) for r in results),
        "visible_positive_targets": len(positives),
        "visible_negative_targets": len(negatives),
        "exact_positive_questions": sum(r["exact"] for r in positives),
        "hidden_pair_identical_output": True,
        "metrics": metrics,
        "results": results,
    }


if __name__ == "__main__":
    if sys.argv[1:] == ["--freeze"]:
        freeze()
        print("frozen without SRF evaluation")
    elif not sys.argv[1:]:
        print(json.dumps(run(), indent=2))
    else:
        raise SystemExit("use --freeze or no arguments")
