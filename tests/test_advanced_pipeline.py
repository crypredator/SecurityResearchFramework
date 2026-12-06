import pytest
from test_business_invariants import fixture, relationship
from test_idempotency import duplicate
from test_sensitive_data import imported

from srf.analyzers import advanced_pipeline as ap
from srf.analyzers.concurrency import ConflictProfile
from srf.analyzers.source_coverage import PrivacyPolicyV1
from srf.analyzers.workflow_correlation import WorkflowCorrelationProfile


def options(source, **overrides):
    defaults = dict(
        source_blob_id=source.receipt.blob_id,
        source_receipt_id=source.receipt.id,
        workflow_profile=WorkflowCorrelationProfile(),
        privacy_policy=PrivacyPolicyV1(),
        run_foundation=True,
    )
    return ap.AdvancedPipelineOptions(**(defaults | overrides))


def test_opt_in_and_safe_research():
    source = imported([])
    baseline = ap.analyze_research(source)
    assert baseline.advanced is None and baseline.status == "complete"
    result = ap.analyze_research(source, advanced=options(source))
    assert result.status == "complete"
    assert result.advanced.stages[0].native is not None
    assert [s.code for s in result.advanced.stages[1:]] == ["not_configured"] * 3
    assert "native" not in result.model_dump_json()
    assert "sensitive-test" not in result.model_dump_json()


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"run_foundation": False}, "invalid_options"),
        ({"source_receipt_id": "0" * 64}, "source_binding_mismatch"),
        ({"source_blob_id": "0" * 64}, "source_binding_mismatch"),
    ],
)
def test_preconditions(changes, code, monkeypatch):
    source = imported([])

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected analyzer dispatch")

    monkeypatch.setattr(ap, "analyze_foundation", unexpected)
    result = ap.analyze_advanced_pipeline(source, options=options(source, **changes))
    assert result.summary.status == "failed"
    assert all(s.status == "skipped" and s.code == code for s in result.stages)


def test_failed_import_without_dispatch(monkeypatch):
    source = imported([])
    cfg = options(source)

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected analyzer dispatch")

    monkeypatch.setattr(ap, "analyze_foundation", unexpected)
    result = ap.analyze_advanced_pipeline(
        source.model_copy(update={"status": "failed"}), options=cfg
    )
    assert result.summary.status == "failed"
    assert all(s.code == "import_failed" for s in result.stages)


def test_partial_import_never_completes():
    source = imported([None])
    assert source.status == "partial"
    result = ap.analyze_advanced_pipeline(source, options=options(source))
    assert result.summary.status != "complete"


def test_native_request_cap_refuses_before_dispatch(monkeypatch):
    source, requests, policy, workflow, _ = fixture([{"id": "7", "status": "approved"}])
    cfg = options(
        source,
        requests=requests,
        privacy_policy=policy,
        workflow_profile=workflow,
        foundation_options=ap.FoundationOptions(max_requests=0),
    )

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected analyzer dispatch")

    monkeypatch.setattr(ap, "analyze_foundation", unexpected)
    result = ap.analyze_advanced_pipeline(source, options=cfg)
    assert result.summary.status == "failed"
    assert all(s.code == "request_limit" for s in result.stages)


@pytest.mark.parametrize("mode", ["mismatch", "exception", "partial"])
def test_failed_or_partial_stage_keeps_baseline(monkeypatch, mode):
    source = imported([])
    native = ap.analyze_foundation(source)

    def analyzer(actual, *args, **kwargs):
        assert actual is source
        if mode == "exception":
            raise ValueError("private-message")
        if mode == "partial":
            return native.model_copy(update={"status": "partial"})
        manifest = native.manifest.model_copy(update={"source_receipt_id": "0" * 64})
        return native.model_copy(update={"manifest": manifest})

    monkeypatch.setattr(ap, "analyze_foundation", analyzer)
    out = ap.analyze_research(source, advanced=options(source))
    stage = out.advanced.stages[0]
    assert out.status == "partial" and out.baseline.summary.status == "complete"
    if mode != "partial":
        assert stage.native is None and not stage.metrics
    assert "private-message" not in out.model_dump_json()


def test_business_and_foundation_preserve_policy_and_run_once(monkeypatch):
    case = fixture([{"id": "7", "phase": "approved", "status": "completed"}])
    source, requests, policy, workflow, _ = case
    cfg = options(
        source,
        requests=requests,
        privacy_policy=policy,
        workflow_profile=workflow,
        invariant_profiles=(ap.InvariantProfile(rules=(relationship(case),)),),
    )
    calls = []
    for name in ("analyze_foundation", "analyze_business_invariants"):
        native = getattr(ap, name)

        def wrapper(value, *a, call=native, label=name, **kw):
            assert value is source and kw["policy"].mappings == policy.mappings
            calls.append(label)
            return call(value, *a, **kw)

        monkeypatch.setattr(ap, name, wrapper)
    result = ap.analyze_advanced_pipeline(source, options=cfg)
    assert calls == ["analyze_foundation", "analyze_business_invariants"]
    assert isinstance(result.stages[1].native, ap.StatefulSecurityAnalysis)
    assert "approved" not in result.model_dump_json()
    assert "phase" not in cfg.model_dump_json()


def test_idempotency_real_stage():
    source, requests, rule, workflow, policy = duplicate()
    cfg = options(
        source,
        requests=requests,
        privacy_policy=policy,
        workflow_profile=workflow,
        run_foundation=False,
        idempotency_profiles=(rule,),
    )
    result = ap.analyze_advanced_pipeline(source, options=cfg)
    assert result.stages[2].native.summary.candidates == 1
    assert result.stages[0].code == "not_configured"


def test_concurrency_evidence_membership(monkeypatch):
    first = dict(
        id="7", tenant_id="1", epoch=1, version=2, status="approved", projection=True
    )
    source, requests, policy, workflow, n = fixture(
        [first, first | {"status": "completed"}]
    )
    rule = ConflictProfile(
        resource_ref=n["id"],
        tenant_ref=n["tenant_id"],
        epoch_ref=n["epoch"],
        base_version_ref=n["version"],
        outcome_ref=n["status"],
        authoritative_ref=n["projection"],
        exclusive=("approved", "completed"),
    )
    cfg = options(
        source,
        requests=requests,
        privacy_policy=policy,
        workflow_profile=workflow,
        run_foundation=False,
        conflict_profile=rule,
    )
    out = ap.analyze_advanced_pipeline(source, options=cfg)
    native = out.stages[3].native
    (candidate,) = native.candidates
    assert candidate.temporal_relation == "unknown"
    bad = candidate.supporting[0].model_copy(update={"request_message_id": "0" * 64})
    altered = candidate.model_copy(
        update={"supporting": (bad, *candidate.supporting[1:])}
    )
    monkeypatch.setattr(
        ap,
        "analyze_concurrency",
        lambda *a, **kw: native.model_copy(update={"candidates": (altered,)}),
    )
    stage = ap.analyze_advanced_pipeline(source, options=cfg).stages[3]
    assert (
        stage.code == "provenance_mismatch"
        and stage.native is None
        and not stage.metrics
    )


@pytest.mark.parametrize(
    "limits, status, code",
    [
        (ap.PipelineOptions(max_exchanges=0), "partial", "exchange_limit"),
        (ap.PipelineOptions(max_normalized_bytes=0), "partial", "input_limit"),
        ({"max_exchanges": 1}, "failed", "invalid_options"),
    ],
)
def test_research_preflight_is_global(limits, status, code, monkeypatch):
    from test_sensitive_data import entry

    source = imported([entry()])

    def forbidden(*args, **kwargs):
        pytest.fail("advanced dispatched despite global preflight refusal")

    monkeypatch.setattr(ap, "analyze_advanced_pipeline", forbidden)
    result = ap.analyze_research(source, options=limits, advanced=options(source))
    assert (
        result.status
        == result.baseline.summary.status
        == result.advanced.summary.status
        == status
    )
    assert all(s.status == "skipped" and s.code == code for s in result.advanced.stages)


@pytest.mark.parametrize("mode", ["run", "shape", "summary"])
def test_invalid_import_status_and_no_dispatch(mode, monkeypatch):
    source = imported([])
    cfg = options(source)
    if mode == "run":
        source = source.model_copy(
            update={"run": source.run.model_copy(update={"status": "failed"})}
        )
    elif mode == "shape":
        source = source.model_copy(update={"exchanges": None})
    else:
        source = source.model_copy(
            update={"summary": source.summary.model_copy(update={"skipped_records": 1})}
        )

    def forbidden(*args, **kwargs):
        pytest.fail("invalid source dispatched")

    monkeypatch.setattr(ap, "analyze_foundation", forbidden)
    out = ap.analyze_advanced_pipeline(source, options=cfg)
    assert out.summary.import_status == out.summary.status == "failed"
    assert all(s.code == "invalid_import" for s in out.stages)
    combined = ap.analyze_research(source, advanced=cfg)
    assert combined.status == "failed"
    assert combined.advanced.summary.import_status == "failed"


@pytest.mark.parametrize(
    "field", ["foundation_options", "import_limits", "tenant_policy"]
)
def test_manifest_configuration_mismatch(field, monkeypatch):
    source = imported([])
    cfg = options(source)
    native = ap.analyze_foundation(source)
    updates = {
        "foundation_options": ap.FoundationOptions(max_diagnostics=0),
        "import_limits": source.run.options.model_copy(update={"max_bytes": 1}),
        "tenant_policy": "single_tenant_capture",
    }
    manifest = native.manifest.model_copy(update={field: updates[field]})
    monkeypatch.setattr(
        ap,
        "analyze_foundation",
        lambda *a, **k: native.model_copy(update={"manifest": manifest}),
    )
    stage = ap.analyze_advanced_pipeline(source, options=cfg).stages[0]
    assert stage.status == "failed" and stage.code == "provenance_mismatch"
    assert stage.native is None and not stage.metrics


@pytest.mark.parametrize("mode", ["truncated", "duplicate", "role", "temporal"])
def test_conflict_requires_complete_role_bound_evidence(mode, monkeypatch):
    a = dict(
        id="7", tenant_id="1", epoch=1, version=2, status="approved", projection=True
    )
    source, requests, policy, workflow, n = fixture([a, a | {"status": "completed"}])
    rule = ConflictProfile(
        resource_ref=n["id"],
        tenant_ref=n["tenant_id"],
        epoch_ref=n["epoch"],
        base_version_ref=n["version"],
        outcome_ref=n["status"],
        authoritative_ref=n["projection"],
        exclusive=("approved", "completed"),
    )
    cfg = options(
        source,
        requests=requests,
        privacy_policy=policy,
        workflow_profile=workflow,
        run_foundation=False,
        conflict_profile=rule,
    )
    original = ap.analyze_advanced_pipeline(source, options=cfg).stages[3].native
    (candidate,) = original.candidates
    support = candidate.supporting
    if mode == "truncated":
        altered = candidate.model_copy(update={"supporting": support[:-1]})
    elif mode == "duplicate":
        altered = candidate.model_copy(
            update={"supporting": (*support[:-1], support[0])}
        )
    elif mode == "role":
        changed = support[0].model_copy(update={"role": "tenant"})
        altered = candidate.model_copy(update={"supporting": (changed, *support[1:])})
    else:
        altered = candidate.model_copy(update={"temporal_relation": "overlap"})
    monkeypatch.setattr(
        ap,
        "analyze_concurrency",
        lambda *a, **k: original.model_copy(update={"candidates": (altered,)}),
    )
    stage = ap.analyze_advanced_pipeline(source, options=cfg).stages[3]
    assert stage.code == "provenance_mismatch"
    assert stage.native is None and not stage.metrics


def test_native_budget_abstention(monkeypatch):
    source = imported([])
    cfg = options(source, foundation_options=ap.FoundationOptions(max_input_bytes=0))
    result = ap.analyze_advanced_pipeline(source, options=cfg)
    assert result.summary.status == "partial"
    assert result.stages[0].code == "budget_exhausted"
    assert not result.stages[0].metrics


def test_offline_profile_driven_real_candidate(monkeypatch):
    import socket

    source, requests, rule, workflow, policy = duplicate()
    cfg = options(
        source,
        requests=requests,
        workflow_profile=workflow,
        privacy_policy=policy,
        run_foundation=False,
        idempotency_profiles=(rule,),
    )

    def forbidden(*args, **kwargs):
        pytest.fail("network access attempted")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    result = ap.analyze_research(source, advanced=cfg)
    assert result.advanced.stages[2].native.summary.candidates == 1
    assert "native" not in result.model_dump_json()
    assert "sensitive-test" not in result.model_dump_json()
