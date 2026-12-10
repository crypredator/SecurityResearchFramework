"""Offline labelled development benchmark (not a representative accuracy study)."""

import json
import socket
import sys
import time
from pathlib import Path

from srf.engines import list_verification_options, review_false_positives
from srf.engines.context_reasoning import ReasoningScenario
from srf.knowledge import SourceReplayError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

SUPPORT = "HOLD_CONDITIONAL_SUPPORT"
REFUTE = "CONDITIONAL_REFUTATION_ONLY"
HOLD = "HOLD_UNRESOLVED"
BLOCK = "BLOCKED"
REJECT = "SOURCE_REJECTED"


def metrics(rows):
    """Count conditional classifications; unresolved cases never count as TN."""
    labelled = [r for r in rows if r["label"] in ("positive", "negative")]
    tp = sum(r["label"] == "positive" and r["actual"] == SUPPORT for r in labelled)
    fp = sum(r["label"] == "negative" and r["actual"] == SUPPORT for r in labelled)
    tn = sum(r["label"] == "negative" and r["actual"] == REFUTE for r in labelled)
    fn = sum(r["label"] == "positive" and r["actual"] == REFUTE for r in labelled)
    ap = sum(
        r["label"] == "positive" and r["actual"] not in (SUPPORT, REFUTE)
        for r in labelled
    )
    an = sum(
        r["label"] == "negative" and r["actual"] not in (SUPPORT, REFUTE)
        for r in labelled
    )

    def ratio(a, b):
        return a / b if b else None

    return dict(
        n=len(labelled),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        abstained_positive=ap,
        abstained_negative=an,
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn + ap),
        specificity=ratio(tn, tn + fp + an),
        decision_coverage=ratio(tp + fp + tn + fn, len(labelled)),
        abstention_rate=ratio(ap + an, len(labelled)),
    )


def run():
    import test_guided_verification as guided
    from pytest import MonkeyPatch
    from test_false_positive_review import benign_capture
    from test_replayed_reasoning import capture

    def offline(*args, **kwargs):
        raise AssertionError("network forbidden in offline benchmark")

    rows = []
    with MonkeyPatch.context() as network:
        network.setattr(socket, "socket", offline)
        network.setattr(socket, "getaddrinfo", offline)
        for rule in guided.RULE_IDS:
            for variant, label, expected in (
                ("positive", "positive", SUPPORT),
                ("benign", "negative", REFUTE),
                ("positive_missing", "positive", HOLD),
                ("benign_missing", "negative", HOLD),
                ("stale", "control", HOLD),
                ("misbound", "control", HOLD),
                ("excluded", "control", BLOCK),
                ("tampered_bytes", "control", REJECT),
            ):
                with MonkeyPatch.context() as mp:
                    if variant in ("benign", "benign_missing"):
                        data, raw = benign_capture(mp, rule)
                    else:
                        data, raw = capture(
                            mp,
                            rule,
                            host="other.invalid"
                            if variant == "excluded"
                            else "api.invalid",
                        )
                    source, args, selection, manifest, acceptance = data
                    ctx = ReasoningScenario(
                        context_bytes=args["context_bytes"],
                        accepted_context=args["accepted_context"],
                    )
                    if variant.endswith("_missing"):
                        ctx = ReasoningScenario()
                    elif variant == "stale":
                        ctx = ReasoningScenario(
                            context_bytes=ctx.context_bytes + b" ",
                            accepted_context=ctx.accepted_context,
                        )
                    elif variant == "misbound":
                        doc = json.loads(ctx.context_bytes)
                        member = doc["first"] if "first" in doc else doc
                        member["request_id"] = "0" * 64
                        updated = guided.reencode(source, args, doc)
                        ctx = ReasoningScenario(
                            context_bytes=updated["context_bytes"],
                            accepted_context=updated["accepted_context"],
                        )
                    elif variant == "tampered_bytes":
                        raw += b" "
                    shape = next(
                        o.matching_shape
                        for o in list_verification_options(source).rules
                        if o.rule == rule
                    )
                    start = time.perf_counter()
                    try:
                        result = review_false_positives(
                            source,
                            raw=raw,
                            manifest=manifest,
                            acceptance=acceptance,
                            selection=selection,
                            scenarios=(ctx,),
                        )
                        actual = result.disposition
                        if (
                            result.confirmation_allowed
                            or result.global_suppression_allowed
                            or result.reasoning.confirmed_finding_created
                            or source.case.findings
                        ):
                            raise AssertionError("unexpected authority")
                    except SourceReplayError as exc:
                        if str(exc) != "source_mismatch":
                            raise
                        actual = REJECT
                    rows.append(
                        dict(
                            rule=rule,
                            variant=variant,
                            label=label,
                            expected=expected,
                            actual=actual,
                            shape=shape,
                            seconds=round(time.perf_counter() - start, 6),
                        )
                    )
    return rows


def main():
    rows = run()
    complete = [r for r in rows if r["variant"] in ("positive", "benign")]
    shape_only = [r | {"actual": SUPPORT if r["shape"] else REFUTE} for r in complete]
    report = dict(
        dataset="existing_synthetic_fixture_controls.v1",
        representative=False,
        independent_holdout=False,
        complete_context=metrics(complete),
        including_missing_context=metrics(rows),
        shape_only_complete_context=metrics(shape_only),
        by_rule={
            rule: metrics([r for r in complete if r["rule"] == rule])
            for rule in sorted({r["rule"] for r in complete})
        },
        passed=sum(r["actual"] == r["expected"] for r in rows),
        total=len(rows),
        rows=rows,
    )
    print(json.dumps(report, indent=2))
    return int(report["passed"] != report["total"])


if __name__ == "__main__":
    sys.exit(main())
