"""V9 review-order diagnostic; a group budget is not measured analyst time."""

import io
import json
import socket
from unittest.mock import patch

from scripts import benchmark_discovery_lab_v9 as v9
from srf.analyzers import build_research_review
from srf.analyzers.hypothesis_review_order import schedule_hypothesis_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

BUDGETS = (1, 2, 4, 8)


def evaluate(meta, raw):
    source = import_artifact(
        ResearchCase(case="v9-" + v9.sha(raw)),
        io.BytesIO(raw),
        ImportOptions(source="offline executable model"),
    )
    manifest = ScopeManifest(
        program="Offline fixture",
        source_reference="V9 model",
        includes=(
            ScopeRule(scheme="https", host=v9.HOST, methods=("GET", "POST", "PATCH")),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    before = source.case.model_dump()
    review = build_research_review(source, manifest=manifest, acceptance=acceptance)
    ordered = schedule_hypothesis_review(review)
    assert source.case.model_dump() == before and not source.case.findings
    canonical = sorted(ordered, key=lambda x: x.group.occurrence_ids)
    target = source.exchanges[meta["target"]].occurrence_id
    target_topic = (target, meta["kind"])
    result = {}
    for mode, items in (("canonical", canonical), ("scheduled", ordered)):
        for budget in BUDGETS:
            prefix = items[:budget]
            topics = {
                t for item in prefix for t in (*item.new_topics, *item.repeated_topics)
            }
            result[mode, budget] = {
                "exact": target_topic in topics,
                "target_question": any(ref == target for ref, _ in topics),
                "groups": len(prefix),
                "source_exchanges": len(
                    {ref for item in prefix for ref in item.group.occurrence_ids}
                ),
                "distinct_topics": len(topics),
            }
    return (
        meta,
        result,
        tuple((item.group.occurrence_ids, item.tier) for item in ordered),
    )


def run():
    if json.loads(v9.FREEZE.read_text(encoding="utf-8")) != v9.manifest():
        raise ValueError("frozen_lab_mismatch")

    def offline(*a, **kw):
        raise AssertionError("network forbidden")

    with (
        patch.object(socket, "socket", offline),
        patch.object(socket, "getaddrinfo", offline),
    ):
        results = [evaluate(meta, raw) for meta, raw in v9.cases()]
    hidden = [r for r in results if not r[0]["visible_contrast"]]
    assert hidden[0][1:] == hidden[1][1:]
    metrics = {}
    for mode in ("canonical", "scheduled"):
        metrics[mode] = {}
        for budget in BUDGETS:
            rows = [(meta, data[mode, budget]) for meta, data, _ in results]
            metrics[mode][budget] = {
                "exact_positive": sum(
                    d["exact"]
                    for m, d in rows
                    if m["visible_contrast"] and m["violation"]
                ),
                "negative_target_question": sum(
                    d["target_question"]
                    for m, d in rows
                    if m["visible_contrast"] and not m["violation"]
                ),
                "groups": sum(d["groups"] for _, d in rows),
                "source_exchanges": sum(d["source_exchanges"] for _, d in rows),
                "distinct_topics": sum(d["distinct_topics"] for _, d in rows),
            }
    return {"metrics": metrics, "representative": False, "external_oracle": False}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
