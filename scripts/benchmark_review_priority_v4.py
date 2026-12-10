"""Equal-budget diagnostic comparing B2a ID order and B2b context diversity."""

import hashlib
import io
import json
import socket
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_discovery_paired_v2 import make_har
from srf.analyzers import build_contextual_review, build_prioritized_review
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("priority_holdout_v4.json")
DIGEST = "367e4c032aba3e47b8443e8a0f299dd39bf27868d9db8cf725c4e49febf0463e"
BUDGETS = (0, 1, 2, 4, 8, 512)
LABELS = ("violation", "benign", "unknown")


def load_corpus():
    raw = CORPUS.read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    if DIGEST not in {
        hashlib.sha256(x).hexdigest() for x in (raw, lf, lf.replace(b"\n", b"\r\n"))
    }:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if doc["schema"] != "srf-priority-v4" or tuple(doc["budgets"]) != BUDGETS:
        raise ValueError("unsupported_corpus")
    return doc


def measure(rows, existing, candidates, selected):
    if not selected <= candidates or existing & candidates:
        raise AssertionError("invalid_selection")
    marked = existing | selected
    covered = [r for r in rows if r["ref"] in marked]
    cohort_rows = [r for r in covered if r["category"] is not None]
    pairs = {(r["target"], r["category"]) for r in cohort_rows}
    targets = {r["target"] for r in cohort_rows}
    categories = {r["category"] for r in cohort_rows}
    return dict(
        workload=len(marked),
        optional=len(selected),
        deferred=len(candidates - selected),
        pairs=len(pairs),
        targets=len(targets),
        categories=len(categories),
        marked={label: sum(r["label"] == label for r in covered) for label in LABELS},
        deferred_labels={
            label: sum(
                r["label"] == label and r["ref"] in candidates - selected for r in rows
            )
            for label in LABELS
        },
    )


def evaluate(trace):
    raw = make_har(trace)
    source = import_artifact(
        ResearchCase(case="priority-v4-" + trace["id"]),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR"),
    )
    if source.status != "complete" or len(source.exchanges) != len(trace["entries"]):
        raise AssertionError("import_mismatch")
    manifest = ScopeManifest(
        program="Synthetic review diversity",
        source_reference="frozen V4",
        includes=(ScopeRule(scheme="https", host=trace["host"], methods=("GET",)),),
    )
    args = dict(
        manifest=manifest,
        acceptance=accept_import_scope(manifest, source, analyst_accepted=True),
    )
    before = source.case.model_dump()
    full = build_prioritized_review(source, **args, extra_budget=512)
    ctx = full.plan.context
    prior = {
        r.occurrence_id
        for r in full.inventory.rows
        if r.disposition == "EXISTING_REVIEW"
    }
    candidates = {r.occurrence_id for r in ctx.rows if not r.existing_review}
    features = {r.occurrence_id: r for r in ctx.rows}
    refs = {e.occurrence_id for e in source.exchanges}
    if not (prior | candidates) <= refs or prior & candidates:
        raise AssertionError("invalid_membership")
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
        feature = features.get(ref)
        rows.append(
            dict(
                ref=ref,
                id=item["id"],
                label=item["label"],
                target=request.url,
                category=feature.category if feature else None,
            )
        )
    # Independent check: groups correspond exactly to captured URL strings.
    for row in rows:
        if row["ref"] in features:
            expected = min(
                r["ref"]
                for r in rows
                if r["category"] is not None and r["target"] == row["target"]
            )
            if features[row["ref"]].target_group_id != expected:
                raise AssertionError("target_group_mismatch")
    results = {}
    for budget in BUDGETS:
        a = build_contextual_review(source, **args, extra_budget=budget)
        b = build_prioritized_review(source, **args, extra_budget=budget)
        if b.inventory != full.inventory or b.plan.context != ctx:
            raise AssertionError("inventory_changed")
        if a.prior != b.inventory.prior or a.business != b.inventory.business:
            raise AssertionError("different_analysis")
        if b.plan.selected != full.plan.selected[:budget]:
            raise AssertionError("prefix_mismatch")
        if any(
            (
                b.plan.risk_ranked,
                b.plan.sensitivity_verified,
                b.plan.authorization_verified,
                b.plan.evidence_provenance_verified,
                b.plan.finding_created,
                b.plan.dispatch_enabled,
            )
        ):
            raise AssertionError("unexpected_authority")
        a_existing = {
            r.occurrence_id for r in a.rows if r.disposition == "EXISTING_REVIEW"
        }
        a_selected = {
            r.occurrence_id for r in a.rows if r.disposition == "OPTIONAL_REVIEW"
        }
        a_deferred = {
            r.occurrence_id for r in a.rows if r.disposition == "INVENTORY_ONLY"
        }
        b_selected = {r.occurrence_id for r in b.plan.selected}
        if (
            a_existing != prior
            or a_selected != set(sorted(candidates)[:budget])
            or a_deferred != candidates - a_selected
            or set(b.plan.deferred) != candidates - b_selected
            or len(a_selected) != min(budget, len(candidates))
            or len(b_selected) != min(budget, len(candidates))
        ):
            raise AssertionError("unequal_budget")
        results[str(budget)] = dict(
            b2a=measure(rows, prior, candidates, a_selected),
            b2b=measure(rows, prior, candidates, b_selected),
            a_only=sorted(r["id"] for r in rows if r["ref"] in a_selected - b_selected),
            b_only=sorted(r["id"] for r in rows if r["ref"] in b_selected - a_selected),
        )
    if source.case.model_dump() != before or source.case.findings:
        raise AssertionError("case_mutated")
    return dict(
        trace=trace["id"],
        har_sha256=hashlib.sha256(raw).hexdigest(),
        physical=len(rows),
        existing=len(prior),
        candidates=len(candidates),
        labels={label: sum(r["label"] == label for r in rows) for label in LABELS},
        incomplete=full.plan.incomplete,
        budgets=results,
    )


def aggregate(traces):
    total = sum(t["physical"] for t in traces)
    labels = {label: sum(t["labels"][label] for t in traces) for label in LABELS}
    budgets = {}
    for budget in BUDGETS:
        result = {}
        for method in ("b2a", "b2b"):
            rows = [t["budgets"][str(budget)][method] for t in traces]
            out = {
                k: sum(r[k] for r in rows)
                for k in (
                    "workload",
                    "optional",
                    "deferred",
                    "pairs",
                    "targets",
                    "categories",
                )
            }
            for k in ("marked", "deferred_labels"):
                out[k] = {label: sum(r[k][label] for r in rows) for label in LABELS}
            out["recall"] = (
                out["marked"]["violation"] / labels["violation"]
                if labels["violation"]
                else None
            )
            out["workload_fraction"] = out["workload"] / total if total else None
            result[method] = out
        budgets[str(budget)] = result
    return dict(
        physical=total,
        labels=labels,
        existing=sum(t["existing"] for t in traces),
        candidates=sum(t["candidates"] for t in traces),
        budgets=budgets,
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
        aggregate=aggregate(traces),
        traces=traces,
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
