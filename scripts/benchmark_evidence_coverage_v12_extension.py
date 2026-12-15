"""Frozen capture-relative coverage requirements, not additional discoveries."""

import hashlib
import json
import socket
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from scripts import benchmark_controlled_application_v12 as v12
from srf.analyzers import plan_target_evidence

CORPUS = Path(__file__).with_name("evidence_coverage_v12_extension.json")
DIGEST = "ebfd2b7cbc62befbf4cdeac1fe06bf28137fc4fd8ab19c36bd6575218b68ed6c"


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if (
        doc["schema"] != "srf-evidence-coverage-v12-extension"
        or doc["base_corpus_digest"] != v12.DIGEST
        or len(doc["cases"]) != 14
        or len({c["world"] for c in doc["cases"]}) != 14
    ):
        raise ValueError("invalid_extension")
    return doc


def run():
    doc = load_corpus()
    base = v12.load_corpus()
    worlds = {c["id"]: c for c in base["cases"]}
    rows = []
    with (
        patch.object(socket, "socket", v12._offline),
        patch.object(socket, "getaddrinfo", v12._offline),
    ):
        for case in doc["cases"]:
            world = worlds[case["world"]]
            execution = v12.execute_case(world)
            raw = v12.capture_execution(base["host"], execution)
            source, args, baseline, projection = v12.discover(raw, base["host"])
            before = source.case.model_dump()
            target = source.exchanges[execution.visible_target].occurrence_id
            plan = plan_target_evidence(
                source, **args, target_occurrence_id=target, goal=case["goal"]
            )
            requirement = next(
                r for r in plan.requirements if r.code == case["requirement"]
            )
            assert plan.target.occurrence_id == target
            assert not plan.finding_created and not plan.dispatch_enabled
            assert (
                not plan.proof_sufficiency_verified and not plan.authorization_verified
            )
            assert not plan.effect_verified and not plan.suppression_allowed
            assert (
                next(
                    r for r in plan.requirements if r.code == "independent_policy"
                ).status
                == "INDEPENDENT_REQUIRED"
            )
            assert source.case.model_dump() == before and not source.case.findings
            baseline_exact = any(
                p == execution.visible_target and k == v12.app.KINDS[execution.family]
                for p, k, _, _ in projection
            )
            if world["stratum"] == "limited":
                assert not baseline_exact and not plan.question_ids
            assert set(plan.question_ids) <= {
                q.question_id for q in baseline.obligations.rows
            }
            rows.append(
                dict(
                    world=case["world"],
                    goal=case["goal"],
                    requirement=case["requirement"],
                    expected=case["expected"],
                    actual=requirement.status,
                    correct=case["expected"] == requirement.status,
                    baseline_exact=baseline_exact,
                    matching_count=requirement.matching_count,
                    capture_sha256=hashlib.sha256(raw).hexdigest(),
                    stratum=world["stratum"],
                )
            )
    return dict(
        schema="srf-evidence-coverage-v12-extension-result",
        corpus_sha256=DIGEST,
        base_corpus_digest=v12.DIGEST,
        independent_validation=False,
        selected_target_planning=True,
        cases=rows,
        metrics=dict(
            cases=len(rows),
            correct=sum(r["correct"] for r in rows),
            statuses=dict(Counter(r["actual"] for r in rows)),
            limited_gaps=sum(
                r["stratum"] == "limited" and r["actual"] == "NOT_OBSERVED"
                for r in rows
            ),
            baseline_exact=sum(r["baseline_exact"] for r in rows),
            unique_captures=len({r["capture_sha256"] for r in rows}),
        ),
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if not all(r["correct"] for r in result["cases"]):
        raise SystemExit(1)
