"""Offline diagnostic of the existing controller and metadata export."""

import json
import socket
import sys
import time
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from pytest import MonkeyPatch

from srf.gui.verification_controller import VerificationController

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

VARIANTS = (
    ("positive", "HOLD_CONDITIONAL_SUPPORT"),
    ("benign", "CONDITIONAL_REFUTATION_ONLY"),
    ("missing", "HOLD_UNRESOLVED"),
    ("unaccepted", "HOLD_UNRESOLVED"),
    ("excluded", "BLOCKED"),
    ("tampered", "source_replay_failed"),
)


def _offline(*args, **kwargs):
    raise AssertionError("network forbidden")


def _await(controller):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        event = controller.poll()
        if event is not None:
            return event
        time.sleep(0.005)
    raise AssertionError("controller_timeout")


def _inspect(data, raw, path, variant, expected):
    source, args, selection, manifest, acceptance = data
    before = source.case.model_dump()
    path.write_bytes(raw + b" " if variant == "tampered" else raw)
    c = VerificationController(
        source, source_path=str(path), manifest=manifest, acceptance=acceptance
    )
    actions = []

    def step(name, fn, *values):
        assert fn(*values), name
        actions.append(name)

    try:
        step("catalog", c.catalog)
        catalog = _await(c)
        assert catalog.ok and catalog.value.status == "ready"
        matching = tuple(r for r in catalog.value.rules if r.matching_shape)
        step(
            "select", c.select, args["rule"], args["positions"], args["member_ordinals"]
        )
        step("prepare", c.plan)
        plan = _await(c)
        assert plan.ok and plan.value.status == "context_required"
        assert c.raw is None and c.accepted is None
        if variant != "missing":
            step("supply_context", c.set_context, args["context_bytes"])
        if variant not in ("missing", "unaccepted"):
            step("accept_context", c.accept_context)
        step("evaluate", c.evaluate)
        evaluated = _await(c)
        result = c.result
        actual = result.disposition if evaluated.ok else evaluated.diagnostic
        assert actual == expected
        evidence_count = har_count = context_count = portable_count = 0
        if result is None:
            assert variant == "tampered" and not c.can_note
            assert c.review_json() is None
        else:
            assert evaluated.value is result
            reason = result.reasoning
            assert reason.selection == selection
            assert reason.acceptance == acceptance
            assert reason.replay.blob_integrity_verified
            assert reason.replay.normalized_projection_matched
            assert not any(
                (
                    result.confirmation_allowed,
                    result.global_suppression_allowed,
                    reason.confirmed_finding_created,
                    reason.active_requests_enabled,
                    reason.authorization_verified,
                    reason.policy_truth_verified,
                )
            )
            row = reason.outcomes[0]
            text = c.review_json()
            assert text is not None
            actions.append("copy_metadata")
            doc = json.loads(text)
            export = doc["reasoning"]["outcomes"][0]
            evidence_count = len(row.local_evidence)
            har_count = len(row.har_evidence_ids)
            context_count = len(row.context_evidence_ids)
            portable_count = len(export["native_evidence_ids"])
            assert tuple(export["native_evidence_ids"]) == row.native_evidence_ids
            assert tuple(export["har_evidence_ids"]) == row.har_evidence_ids
            assert tuple(export["context_evidence_ids"]) == row.context_evidence_ids
            assert "local_evidence" not in export
            assert "context_bytes" not in text and "accepted_context" not in text
            for marker in (
                "api.invalid",
                "other.invalid",
                "fixture-account",
                "fixture-admin",
            ):
                assert marker not in text
            if variant == "positive":
                assert row.native_claim_id and evidence_count > 0
                assert (
                    tuple(e.id for e in row.local_evidence) == row.native_evidence_ids
                )
                assert evidence_count == portable_count == har_count + context_count
                assert har_count > 0 and context_count > 0
                for e in row.local_evidence:
                    assert (e.occurrence_id in reason.occurrence_ids) == (
                        e.id in row.har_evidence_ids
                    )
                assert c.can_note
                step(
                    "review_note",
                    c.assess,
                    "synthetic-reviewer",
                    "Fixture review only.",
                    True,
                )
                assert c.note.result is result and c.review_json() == text
                assert not c.can_note and not result.confirmation_allowed
            else:
                assert row.native_claim_id is None and not row.native_evidence_ids
                assert not c.can_note
                assert not c.assess("synthetic-reviewer", "Not confirmed.", True)
        assert source.case.model_dump() == before and not source.case.findings
        return dict(
            rule=selection.rule_id,
            variant=variant,
            expected=expected,
            actual=actual,
            shape_matches=len(matching),
            missing_fields=len(plan.value.missing_fields),
            required_locators=plan.value.required_member_locators,
            actions=actions,
            local_evidence_count=evidence_count,
            har_evidence_count=har_count,
            context_evidence_count=context_count,
            portable_evidence_count=portable_count,
            confirmed_findings=0,
        )
    finally:
        c.close()


def run():
    from test_false_positive_review import benign_capture
    from test_guided_verification import RULE_IDS
    from test_replayed_reasoning import capture

    rows = []
    with (
        MonkeyPatch.context() as network,
        TemporaryDirectory(prefix="srf-r1-") as directory,
    ):
        network.setattr(socket, "socket", _offline)
        network.setattr(socket, "getaddrinfo", _offline)
        for rule in RULE_IDS:
            for variant, expected in VARIANTS:
                with MonkeyPatch.context() as mp:
                    if variant == "benign":
                        data, raw = benign_capture(mp, rule)
                    else:
                        data, raw = capture(
                            mp,
                            rule,
                            host="other.invalid"
                            if variant == "excluded"
                            else "api.invalid",
                        )
                    rows.append(
                        _inspect(
                            data,
                            raw,
                            Path(directory) / "fixture.har",
                            variant,
                            expected,
                        )
                    )
    positives = [r for r in rows if r["variant"] == "positive"]
    return dict(
        schema="result-first-e2e-r1",
        independent_holdout=False,
        fixture_selected=True,
        network_disabled=True,
        import_scope_prebound=True,
        rows=rows,
        metrics=dict(
            cases=len(rows),
            correct=sum(r["actual"] == r["expected"] for r in rows),
            outcomes=dict(Counter(r["actual"] for r in rows)),
            positive_controller_operations=[len(r["actions"]) for r in positives],
            positive_missing_fields=[r["missing_fields"] for r in positives],
            positive_required_locators=[r["required_locators"] for r in positives],
            positive_shape_matches=[r["shape_matches"] for r in positives],
            local_evidence=sum(r["local_evidence_count"] for r in rows),
            portable_evidence=sum(r["portable_evidence_count"] for r in rows),
            har_evidence=sum(r["har_evidence_count"] for r in rows),
            context_evidence=sum(r["context_evidence_count"] for r in rows),
            confirmed_findings=sum(r["confirmed_findings"] for r in rows),
        ),
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
