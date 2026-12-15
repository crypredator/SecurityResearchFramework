"""Fresh authored diversity diagnostic; not independent vulnerability truth."""

import hashlib
import io
import json
import socket
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_hypothesis_discovery_v6 import make_har
from srf.analyzers import build_research_review
from srf.analyzers.hypothesis_review_order import schedule_hypothesis_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("discovery_diversity_v10.json")
DIGEST = "65e98924ff6cd41c97f472a4b43e285bfc804738ebf96e667128d9eac2f807a0"
MODES = ("base", "identity", "capability", "invariant")
BUDGETS = (1, 2, 4)


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-diversity-v10":
        raise ValueError("invalid_corpus")
    return doc["cases"]


def capture(case):
    visible = {
        "host": case["host"],
        "entries": [
            {k: row[k] for k in ("path", "status", "body", "headers")}
            for row in case["entries"]
        ],
    }
    har = json.loads(make_har(visible))
    for entry, row in zip(har["log"]["entries"], case["entries"], strict=True):
        request = entry["request"]
        request["method"] = row["method"]
        if "data" in row:
            raw = json.dumps(row["data"], separators=(",", ":"))
            request["headers"].append(
                {"name": "Content-Type", "value": "application/json"}
            )
            request["postData"] = {"mimeType": "application/json", "text": raw}
            request["bodySize"] = len(raw.encode())
    return json.dumps(har, separators=(",", ":")).encode()


def evaluate(case):
    raw = capture(case)
    digest = hashlib.sha256(raw).hexdigest()
    source = import_artifact(
        ResearchCase(case="v10-" + digest),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    manifest = ScopeManifest(
        program="Offline diversity fixtures",
        source_reference="V10",
        includes=(
            ScopeRule(
                scheme="https", host=case["host"], methods=("GET", "POST", "PATCH")
            ),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    before = source.case.model_dump()
    review = build_research_review(source, manifest=manifest, acceptance=acceptance)
    assert source.status == "complete" and len(source.exchanges) == len(case["entries"])
    assert source.case.model_dump() == before and not source.case.findings
    assert not review.policy.finding_created and not review.policy.dispatch_enabled
    inv = review.inventory
    for report in (inv.response_identity, inv.capabilities, inv.invariants):
        assert not report.finding_created and not report.dispatch_enabled
    positions = {e.occurrence_id: e.position for e in source.exchanges}
    context = {
        r.transport.occurrence_id: r.transport for r in review.policy.base.context.rows
    }
    assert set(positions) == set(context)
    for e, item in zip(source.exchanges, case["entries"], strict=True):
        req = next(m for m in e.messages if m.core.direction == "request")
        resp = next(m for m in e.messages if m.core.direction == "response")
        assert req.url == "https://" + case["host"] + item["path"]
        assert req.method == item["method"] and resp.status == item["status"]
        row = context[e.occurrence_id]
        assert (req.core.id, resp.core.id) == (
            row.request_message_id,
            row.response_message_id,
        )
    topics = {
        r.occurrence_id: {q.kind for q in r.questions}
        for r in review.policy.base.evaluations
    }
    for q in review.policy.questions:
        topics[q.occurrence_id].add(q.kind)
    target = source.exchanges[case["target"]].occurrence_id
    target_topic = (target, case["kind"])
    stages = {}
    for mode, questions in (
        ("base", ()),
        ("identity", inv.response_identity.questions),
        ("capability", inv.capabilities.questions),
        ("invariant", inv.invariants.questions),
    ):
        for q in questions:
            topics[q.target_occurrence_id].add(q.kind)
        stages[mode] = {
            "target_kinds": sorted(topics[target]),
            "exact": case["kind"] in topics[target],
            "marked": bool(topics[target]),
            "all_marked": sum(bool(kinds) for kinds in topics.values()),
            "background_marked": sum(
                bool(kinds) for ref, kinds in topics.items() if ref != target
            ),
        }
    scheduled = schedule_hypothesis_review(review)
    all_topics = {(ref, kind) for ref, kinds in topics.items() for kind in kinds}
    assert all_topics == {t for item in scheduled for t in item.new_topics}
    prefixes = {}
    for mode, items in (
        ("canonical", sorted(scheduled, key=lambda x: x.group.occurrence_ids)),
        ("scheduled", scheduled),
    ):
        for budget in BUDGETS:
            prefix = items[:budget]
            selected = {
                t for item in prefix for t in (*item.new_topics, *item.repeated_topics)
            }
            prefixes[f"{mode}_{budget}"] = {
                "exact": target_topic in selected,
                "marked": any(ref == target for ref, _ in selected),
                "groups": len(prefix),
                "source_exchanges": len(
                    {r for item in prefix for r in item.group.occurrence_ids}
                ),
            }
    return {
        **{
            k: case[k]
            for k in ("family", "variant", "kind", "violation", "hidden", "target")
        },
        "capture_sha256": digest,
        "exchanges": len(source.exchanges),
        "stages": stages,
        "prefixes": prefixes,
        "incomplete": review.incomplete,
        "findings": len(source.case.findings),
        "topics": [sorted(topics[e.occurrence_id]) for e in source.exchanges],
    }


def summarize(rows, key, *, prefix=False):
    pos = [r for r in rows if r["violation"]]
    neg = [r for r in rows if not r["violation"]]
    section = "prefixes" if prefix else "stages"
    result = {
        "positives": len(pos),
        "negatives": len(neg),
        "exact_positive": sum(r[section][key]["exact"] for r in pos),
        "positive_marked": sum(r[section][key]["marked"] for r in pos),
        "negative_marked": sum(r[section][key]["marked"] for r in neg),
        "negative_exact": sum(r[section][key]["exact"] for r in neg),
    }
    for field in (
        ("groups", "source_exchanges")
        if prefix
        else ("all_marked", "background_marked")
    ):
        result[field] = sum(r[section][key][field] for r in rows)
    return result


def run():
    cases = load_corpus()

    def offline(*a, **kw):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        results = [evaluate(case) for case in cases]
    visible = [r for r in results if not r["hidden"]]
    hidden = [r for r in results if r["hidden"]]
    families = {r["family"] for r in results}
    for family in families:
        a, b = [r for r in results if r["family"] == family]
        assert a["violation"] is True and b["violation"] is False
        assert (a["capture_sha256"] == b["capture_sha256"]) is a["hidden"]
        if a["hidden"]:
            assert a["topics"] == b["topics"]
            assert a["stages"] == b["stages"] and a["prefixes"] == b["prefixes"]
    return {
        "corpus_sha256": DIGEST,
        "external_oracle": False,
        "representative": False,
        "runs": len(results),
        "unique_captures": len({r["capture_sha256"] for r in results}),
        "exchanges": sum(r["exchanges"] for r in results),
        "visible": {m: summarize(visible, m) for m in MODES},
        "hidden": {m: summarize(hidden, m) for m in MODES},
        "prefixes_visible": {
            f"{m}_{b}": summarize(visible, f"{m}_{b}", prefix=True)
            for m in ("canonical", "scheduled")
            for b in BUDGETS
        },
        "prefixes_hidden": {
            f"{m}_{b}": summarize(hidden, f"{m}_{b}", prefix=True)
            for m in ("canonical", "scheduled")
            for b in BUDGETS
        },
        "results": results,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
