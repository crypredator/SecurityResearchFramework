"""H7 versus H7+H8 on frozen V9; no detection-recall claim."""

import io
import json
import socket
from unittest.mock import patch

from scripts import benchmark_discovery_lab_v9 as v9
from srf.analyzers import build_research_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope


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
    base = {
        e.occurrence_id: {q.kind for q in e.questions}
        for e in review.policy.base.evaluations
    }
    for q in review.policy.questions:
        base[q.occurrence_id].add(q.kind)
    for q in review.inventory.response_identity.questions:
        base[q.target_occurrence_id].add(q.kind)
    new = {ref: set(kinds) for ref, kinds in base.items()}
    contrast = review.inventory.capabilities
    positions = {e.occurrence_id: e.position for e in source.exchanges}
    pairs = set()
    for q in contrast.questions:
        new[q.target_occurrence_id].add(q.kind)
        pairs.add(
            (positions[q.anchor_occurrence_id], positions[q.target_occurrence_id])
        )
    assert source.status == "complete" and set(base) == set(positions)
    assert source.case.model_dump() == before and not source.case.findings
    assert not contrast.finding_created and not contrast.dispatch_enabled
    rows = [
        {
            "position": e.position,
            "before": sorted(base[e.occurrence_id]),
            "after": sorted(new[e.occurrence_id]),
        }
        for e in source.exchanges
    ]
    return meta | {
        "rows": rows,
        "pairs": sorted(pairs),
        "contrast_count": len(contrast.questions),
    }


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
    metrics = {}
    for mode in ("before", "after"):
        p = [r for r in results if r["visible_contrast"] and r["violation"]]
        n = [r for r in results if r["visible_contrast"] and not r["violation"]]
        metrics[mode] = {
            "exact_positive_questions": sum(
                r["kind"] in r["rows"][r["target"]][mode] for r in p
            ),
            "positive_targets_marked": sum(
                bool(r["rows"][r["target"]][mode]) for r in p
            ),
            "negative_targets_marked": sum(
                bool(r["rows"][r["target"]][mode]) for r in n
            ),
            "all_marked": sum(bool(row[mode]) for r in results for row in r["rows"]),
            "background_marked": sum(
                bool(row[mode])
                for r in results
                for row in r["rows"]
                if row["position"] != r["target"]
            ),
        }
    hidden = [r for r in results if not r["visible_contrast"]]
    assert (
        hidden[0]["rows"] == hidden[1]["rows"]
        and hidden[0]["pairs"] == hidden[1]["pairs"]
    )
    return {
        "metrics": metrics,
        "results": results,
        "contrast_count": sum(r["contrast_count"] for r in results),
        "pair_count": sum(len(r["pairs"]) for r in results),
        "representative": False,
        "external_oracle": False,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
