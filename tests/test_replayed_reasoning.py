"""Exercise the raw replay gate with every existing synthetic native fixture."""

import io
import socket

import pytest
from pydantic import ValidationError
from test_guided_verification import OWNER, RULE_IDS
from test_scope_import import change_message
from test_scoped_reasoning import setup

from srf.engines import replayed_reasoning as rr
from srf.integrations.http.har import import_artifact
from srf.knowledge import ScopeError, SourceReplayError


def capture(monkeypatch, rule=OWNER, host="api.invalid"):
    import test_coverage_sources
    import test_sensitive_data

    captured = []

    def spy(case, stream, options):
        raw = stream.read()
        captured.append(raw)
        return import_artifact(case, io.BytesIO(raw), options)

    monkeypatch.setattr(test_coverage_sources, "import_artifact", spy)
    monkeypatch.setattr(test_sensitive_data, "import_artifact", spy)
    data = setup(rule, host=host)
    assert len(captured) == 1
    return data, captured[0]


def evaluate(data, raw, **updates):
    source, args, selection, manifest, acceptance = data
    kwargs = dict(
        raw=raw,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        context_bytes=args["context_bytes"],
        accepted_context=args["accepted_context"],
    )
    return rr.evaluate_replayed_scoped(source, **(kwargs | updates))


@pytest.mark.parametrize("rule", RULE_IDS)
def test_all_seven_native_gates_run_on_reproduced_import(monkeypatch, rule):
    data, raw = capture(monkeypatch, rule)
    original = rr.evaluate_scoped
    seen = []

    def spy(source, **kwargs):
        seen.append(source)
        return original(source, **kwargs)

    monkeypatch.setattr(rr, "evaluate_scoped", spy)
    result = evaluate(data, raw)
    assert len(seen) == 1 and seen[0] is not data[0]
    assert seen[0].exchanges == data[0].exchanges
    assert seen[0].case == data[0].case
    assert result.replay.normalized_projection_matched
    assert result.replay.blob_integrity_verified
    assert not result.replay.assertion_truth_verified
    assert result.evaluation.native_result.status == "evidence_satisfied"
    assert result.evaluation.native_result.confirmed_count == 0
    assert (
        result.evaluation.native_result.case.findings[0].status == "Potential Finding"
    )
    assert not data[0].case.findings
    assert "api.invalid" not in result.model_dump_json()


def test_altered_body_and_raw_bytes_stop_native_dispatch(monkeypatch):
    data, raw = capture(monkeypatch)
    body = data[0].exchanges[0].messages[1].body
    altered = change_message(
        data[0], 1, body=body.model_copy(update={"text": "synthetic"})
    )

    def forbidden(*args, **kwargs):
        pytest.fail("unverified import reached native evaluation")

    monkeypatch.setattr(rr, "evaluate_scoped", forbidden)
    with pytest.raises(SourceReplayError, match="^normalized_mismatch$"):
        evaluate((altered, *data[1:]), raw)
    with pytest.raises(SourceReplayError, match="^source_mismatch$"):
        evaluate(data, raw + b" ")


def test_scope_and_context_gates_preserved(monkeypatch):
    data, raw = capture(monkeypatch, host="other.invalid")
    result = evaluate(data, raw)
    assert result.replay.blob_integrity_verified
    assert result.evaluation.gate == "SCOPE_NOT_FULLY_MATCHED"
    assert result.evaluation.native_result is None
    data, raw = capture(monkeypatch)
    missing = evaluate(data, raw, context_bytes=None, accepted_context=None)
    assert missing.evaluation.native_result.status == "context_required"
    with pytest.raises(ScopeError, match="scope_not_accepted"):
        evaluate(
            data, raw, acceptance=data[4].model_copy(update={"scope_digest": "0" * 64})
        )


def test_model_rejects_mismatched_receipt(monkeypatch):
    data, raw = capture(monkeypatch)
    result = evaluate(data, raw)
    with pytest.raises(ValidationError):
        rr.ReplayedScopedEvaluation(
            replay=result.replay.model_copy(update={"receipt_id": "a" * 64}),
            evaluation=result.evaluation,
        )


def test_offline_and_public_api(monkeypatch):
    from srf.engines import ReplayedScopedEvaluation, evaluate_replayed_scoped

    data, raw = capture(monkeypatch)

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert isinstance(evaluate(data, raw), ReplayedScopedEvaluation)
    assert evaluate_replayed_scoped is rr.evaluate_replayed_scoped
