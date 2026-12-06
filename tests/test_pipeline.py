import pytest
from test_sensitive_data import entry, imported

from srf.analyzers import pipeline as p

NAMES = (
    "analyze_http_inventory",
    "analyze_semantic_responses",
    "analyze_identity_authorization",
    "analyze_sensitive_data",
    "analyze_business_logic",
    "analyze_workflows",
)


@pytest.mark.parametrize(
    "entries", [[], [entry(url="https://synthetic.invalid/private-marker")]]
)
def test_real_stages_once(monkeypatch, entries):
    for item in entries:
        item["startedDateTime"] = "2026-01-01T00:00:00.000000Z"
    source = imported(entries)
    calls = []
    for name in NAMES:
        fn = getattr(p, name)

        def wrapper(arg, f=fn, n=name):
            assert arg is source
            calls.append(n)
            return f(arg)

        monkeypatch.setattr(p, name, wrapper)
    result = p.analyze_pipeline(source)
    assert calls == list(NAMES)
    assert all(s.native is not None for s in result.stages)
    assert "private-marker" not in result.summary.model_dump_json()
    assert result.summary.status == "complete"


@pytest.mark.parametrize(
    "mode,expected,code",
    [
        ("failed", "failed", "import_failed"),
        ("budget", "partial", "exchange_limit"),
        ("invalid", "failed", "invalid_import"),
    ],
)
def test_skip(mode, expected, code, monkeypatch):
    s = imported([entry()])
    if mode == "failed":
        s = s.model_copy(update={"status": "failed"})
    if mode == "invalid":
        s = s.model_copy(update={"receipt": None})
    for n in NAMES:
        monkeypatch.setattr(p, n, lambda *_: pytest.fail("unexpected dispatch"))
    r = p.analyze_pipeline(s, options=p.PipelineOptions(max_exchanges=0))
    assert r.summary.status == expected
    assert all(x.status == "skipped" and x.code == code for x in r.stages)


@pytest.mark.parametrize(
    "mode,code",
    [
        ("exception", "stage_exception"),
        ("mismatch", "provenance_mismatch"),
        ("partial", "stage_partial"),
        ("failed", "stage_failed"),
    ],
)
def test_native_failure(mode, code, monkeypatch):
    s = imported([])
    native = p.analyze_http_inventory(s)

    def replacement(_):
        if mode == "exception":
            raise ValueError("private-marker")
        return native.model_copy(
            update={"case": "private-marker"}
            if mode == "mismatch"
            else {"status": mode}
        )

    monkeypatch.setattr(p, NAMES[0], replacement)
    r = p.analyze_pipeline(s)
    assert r.summary.status == "partial" and r.stages[0].code == code
    assert "private-marker" not in r.summary.model_dump_json()


def test_partial_import():
    s = imported([entry(), None])
    assert p.analyze_pipeline(s).summary.status == "partial"


@pytest.mark.parametrize("mode", ["run_status", "exchanges", "summary"])
def test_invalid_source_metadata(mode, monkeypatch):
    s = imported([])
    if mode == "run_status":
        s = s.model_copy(update={"run": s.run.model_copy(update={"status": "failed"})})
    elif mode == "exchanges":
        s = s.model_copy(update={"exchanges": None})
    else:
        s = s.model_copy(
            update={"summary": s.summary.model_copy(update={"skipped_records": 1})}
        )
    for n in NAMES:
        monkeypatch.setattr(p, n, lambda *_: pytest.fail("invalid import dispatched"))
    r = p.analyze_pipeline(s)
    assert r.summary.status == "failed"
    assert all(x.code == "invalid_import" for x in r.stages)


@pytest.mark.parametrize(
    "options",
    [{"max_exchanges": 1}, p.PipelineOptions.model_construct(max_exchanges=-1)],
)
def test_invalid_options_safe(options, monkeypatch):
    for n in NAMES:
        monkeypatch.setattr(p, n, lambda *_: pytest.fail("invalid options dispatched"))
    r = p.analyze_pipeline(imported([]), options=options)
    assert r.summary.status == "failed"
    assert all(x.code == "invalid_options" for x in r.stages)


def test_business_event_provenance(monkeypatch):
    item = entry()
    item["startedDateTime"] = "2026-01-01T00:00:00.000000Z"
    s = imported([item])
    native = p.analyze_business_logic(s)
    event = native.events[0].model_copy(update={"receipt_id": "0" * 64})
    monkeypatch.setattr(
        p,
        "analyze_business_logic",
        lambda _: native.model_copy(update={"events": (event,)}),
    )
    r = p.analyze_pipeline(s)
    assert r.summary.status == "partial"
    assert r.stages[4].code == "provenance_mismatch"
    assert r.stages[4].native is None


def test_all_stages_fail_safe(monkeypatch):
    def failure(_):
        raise ValueError("private-marker")

    for n in NAMES:
        monkeypatch.setattr(p, n, failure)
    r = p.analyze_pipeline(imported([]))
    assert r.summary.status == "failed"
    assert all(
        x.code == "stage_exception" and x.native is None and not x.metrics
        for x in r.stages
    )
    assert "private-marker" not in r.model_dump_json()


def test_metric_projection_and_local_native():
    item = entry(
        url="https://synthetic.invalid/private-marker?private-param=private-value"
    )
    item["startedDateTime"] = "2026-01-01T00:00:00.000000Z"
    r = p.analyze_pipeline(imported([item]))
    assert r.summary.status == "complete"
    assert (
        dict((m.name, m.count) for m in r.summary.stages[0].metrics)["endpoints"] == 1
    )
    assert dict((m.name, m.count) for m in r.summary.stages[4].metrics)["events"] == 1
    assert all(s.metrics for s in r.summary.stages)
    assert r.stages[0].native is not None
    for secret in (
        "synthetic.invalid",
        "private-marker",
        "private-param",
        "private-value",
    ):
        assert secret not in r.model_dump_json()
    assert "native" not in r.model_dump_json()


def test_normalized_input_limit(monkeypatch):
    s = imported([entry()])
    for n in NAMES:
        monkeypatch.setattr(
            p, n, lambda *_: pytest.fail("over-budget import dispatched")
        )
    r = p.analyze_pipeline(s, options=p.PipelineOptions(max_normalized_bytes=0))
    assert r.summary.status == "partial"
    assert all(x.code == "input_limit" and not x.metrics for x in r.stages)
    assert p.PipelineOptions().max_normalized_bytes == 64 << 20
    with pytest.raises(ValueError):
        p.PipelineOptions(max_normalized_bytes=(64 << 20) + 1)


def test_native_dependency_calls_and_offline(monkeypatch):
    import socket

    from srf.analyzers import workflow_correlation as workflow

    item = entry(url="https://synthetic.invalid/redirect")
    item["startedDateTime"] = "2026-01-01T00:00:00.000000Z"
    s = imported([item])
    calls = []
    for name in ("analyze_business_logic", "analyze_sensitive_data"):
        for module in (p, workflow):
            fn = getattr(module, name)

            def wrapper(arg, *args, f=fn, n=name, mod=module, **kwargs):
                assert arg is s
                calls.append((mod.__name__, n))
                return f(arg, *args, **kwargs)

            monkeypatch.setattr(module, name, wrapper)

    def forbidden(*args, **kwargs):
        pytest.fail("network access attempted")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    a = p.analyze_pipeline(s)
    assert a.summary.status == "complete"
    assert len(calls) == 4
    assert len(set(calls)) == 4
