"""Independent acceptance of provenance, representation and trust boundaries."""

import base64
import io
import json

import pytest
from test_sensitive_data import entry, raw_har
from test_source_coverage import MARKER, RESOURCE, STATE, inspect, proof, setup_case

from srf.analyzers import source_coverage as sc
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportDiagnostic, ImportOptions


def imported(entries, options=None):
    return import_artifact(
        ResearchCase(case="coverage-source-synthetic"),
        io.BytesIO(raw_har(entries)),
        options or ImportOptions(registration_key="synthetic-source-test"),
    )


def request_for(
    result,
    *,
    position=0,
    kind="response_json_member",
    ordinal=0,
    name="phase",
    operand="string",
    usage=STATE,
    domain="unspecified",
):
    row = result.exchanges[position]
    slot = int(kind.startswith("response"))
    message = next(m for m in row.messages if m.core.position == slot)
    policy = sc.PrivacyPolicyV1(
        mappings=(
            sc.SourceMapping(
                name=name,
                kind=kind,
                operand=operand,
                usage=usage,
                numeric_domain=domain,
            ),
        )
    )
    request = sc.CoverageRequest(
        mapping_ref=0,
        usage=usage,
        locator=sc.SourceLocator(
            occurrence_id=row.occurrence_id,
            message_id=message.core.id,
            direction=message.core.direction,
            slot=slot,
            kind=kind,
            ordinal=ordinal,
        ),
    )
    return result, request, policy


def change_message(result, position, slot, **changes):
    rows = list(result.exchanges)
    row = rows[position]
    messages = tuple(
        m.model_copy(update=changes) if m.core.position == slot else m
        for m in row.messages
    )
    rows[position] = row.model_copy(update={"messages": messages})
    return result.model_copy(update={"exchanges": tuple(rows)})


def shared():
    result = imported([entry(response_body='{"phase":"ready"}')] * 2)
    rows = sorted(result.exchanges, key=lambda row: row.occurrence_id)
    core = (
        rows[0]
        .messages[1]
        .core.model_copy(
            update={"occurrence_ids": tuple(row.occurrence_id for row in rows)}
        )
    )
    exchanges = tuple(
        row.model_copy(
            update={
                "messages": (
                    row.messages[0],
                    row.messages[1].model_copy(update={"core": core}),
                )
            }
        )
        for row in result.exchanges
    )
    case = dict(result.case)
    case["messages"] = (*[row.messages[0].core for row in exchanges], core)
    return result.model_copy(
        update={"case": ResearchCase(**case), "exchanges": exchanges}
    )


def test_shared_payload_identical_has_distinct_occurrence_bindings():
    result = shared()
    _, a, policy = request_for(result, position=0)
    _, b, _ = request_for(result, position=1)
    report = sc.inspect_source_coverage(
        result, (a, b), policy=policy, limits=sc.CoverageLimits()
    )
    assert report.summary.allowed == 2
    for request in (a, b):
        record = next(r for r in report.records if r.binding.locator == request.locator)
        proof(record, request)
    assert a.locator.occurrence_id != b.locator.occurrence_id
    assert a.locator.message_id == b.locator.message_id


@pytest.mark.parametrize("kind", ["body", "headers"])
def test_conflicting_shared_payload_outside_requested_page(kind):
    result = shared()
    message = result.exchanges[1].messages[1]
    if kind == "body":
        body = message.body.model_copy(update={"text": '{"phase":"other"}'})
        result = change_message(result, 1, 1, body=body)
    else:
        from srf.integrations.http.models import Header

        result = change_message(
            result, 1, 1, headers=(Header(ordinal=0, name="X-Phase", value="other"),)
        )
    report = inspect(request_for(result, position=0))
    assert report.summary.allowed == 0
    assert report.records[0].reason == "payload_conflict"


def test_shared_comparison_budget_exhausted_before_last_appearance():
    c = request_for(shared())
    reference = inspect(c)
    assert reference.summary.allowed == 1
    assert reference.summary.comparison_bytes > 0
    report = inspect(c, max_comparison_bytes=reference.summary.comparison_bytes - 1)
    assert report.summary.allowed == 0
    assert "comparison_bytes" in report.summary.exhausted


def test_canonical_occurrence_missing_normalized_appearance():
    result = shared()
    row = result.exchanges[1]
    result = result.model_copy(
        update={
            "exchanges": (
                result.exchanges[0],
                row.model_copy(update={"messages": (row.messages[0],)}),
            )
        }
    )
    assert inspect(request_for(result)).summary.allowed == 0


def test_missing_receipt_link_and_wrong_message():
    result, request, policy = setup_case()
    case = result.case.model_copy(update={"receipt_occurrence_links": ()})
    bad = result.model_copy(update={"case": case})
    assert inspect((bad, request, policy)).summary.allowed == 0
    loc = request.locator.model_copy(update={"message_id": "0" * 64})
    assert (
        inspect(
            (result, request.model_copy(update={"locator": loc}), policy)
        ).summary.allowed
        == 0
    )


def test_source_direction_and_selector_mismatch():
    result, request, policy = setup_case()
    loc = request.locator.model_copy(update={"direction": "request"})
    assert (
        inspect(
            (result, request.model_copy(update={"locator": loc}), policy)
        ).summary.allowed
        == 0
    )
    bad = change_message(result, 0, 1, selector="/wrong/position")
    assert inspect((bad, request, policy)).summary.allowed == 0


def test_isolated_import_diagnostic_at_other_position():
    result = imported(
        [
            entry(response_body='{"phase":"ready"}'),
            entry(
                response_body='{"phase":"ready"}',
                request_headers=[{"name": "broken", "value": 42}],
            ),
        ]
    )
    assert result.status == "partial"
    report = inspect(request_for(result, position=0))
    assert report.summary.allowed == 1
    assert report.records[0].loss_scope == "isolated_elsewhere"
    same_message = request_for(
        result, position=1, kind="request_header", usage=RESOURCE
    )
    assert inspect(same_message).summary.allowed == 0
    # A missing/global scope cannot be treated as isolated.
    unknown = result.model_copy(
        update={
            "diagnostics": (
                ImportDiagnostic(code="diagnostic_limit", stage="analysis"),
            )
        }
    )
    assert inspect(request_for(unknown)).summary.allowed == 0


@pytest.mark.parametrize(
    "headers",
    [
        [{"name": "Phase", "value": "ready"}, {"name": "pHASE", "value": "other"}],
        [{"name": "Phase", "value": "ready"}, {"name": None, "value": "other"}],
        [{"name": None, "value": "other"}, {"name": "Phase", "value": "ready"}],
    ],
)
def test_header_duplicate_and_malformed_tail_or_gap(headers):
    result = imported([entry(request_headers=headers)])
    report = inspect(request_for(result, kind="request_header", usage=RESOURCE))
    assert report.summary.allowed == 0


def test_header_case_fold_and_exact_original_ordinal():
    result = imported(
        [
            entry(
                request_headers=[
                    {"name": "X-Other", "value": "ready"},
                    {"name": "pHaSe", "value": "ready"},
                ]
            )
        ]
    )
    c = request_for(result, kind="request_header", usage=RESOURCE, ordinal=1)
    proof(inspect(c).records[0], c[1])
    assert (
        inspect(
            request_for(result, kind="request_header", usage=RESOURCE, ordinal=0)
        ).summary.allowed
        == 0
    )


@pytest.mark.parametrize("ordinals", [(-1, 1), (0, 0), (1, 0), (0, 2)])
def test_bad_header_ordinals(ordinals):
    result = imported(
        [
            entry(
                request_headers=[
                    {"name": "phase", "value": "ready"},
                    {"name": "other", "value": "ready"},
                ]
            )
        ]
    )
    headers = tuple(
        h.model_copy(update={"ordinal": o})
        for h, o in zip(result.exchanges[0].messages[0].headers, ordinals, strict=True)
    )
    bad = change_message(result, 0, 0, headers=headers)
    assert (
        inspect(request_for(bad, kind="request_header", usage=RESOURCE)).summary.allowed
        == 0
    )


@pytest.mark.parametrize(
    "params",
    [
        [{"name": "phase"}],
        [{"name": "phase", "value": "ready", "fileName": "synthetic.txt"}],
        [
            {
                "name": "phase",
                "value": "ready",
                "contentType": "application/octet-stream",
            }
        ],
        [{"name": "phase", "value": "ready"}, {"name": "phase", "value": "other"}],
        [{"name": "phase", "value": "ready"}, {"name": None, "value": "other"}],
    ],
)
def test_form_missing_duplicate_file_and_invalid_tail(params):
    result = imported([entry(params=params)])
    assert (
        inspect(
            request_for(result, kind="request_form_param", usage=RESOURCE)
        ).summary.allowed
        == 0
    )


def test_json_member_ordinal_is_not_scalar_traversal_ordinal():
    result = imported([entry(response_body='{"nested":{"a":1,"b":2},"phase":"ready"}')])
    c = request_for(result, ordinal=1)
    proof(inspect(c).records[0], c[1])
    assert inspect(request_for(result, ordinal=2)).summary.allowed == 0


@pytest.mark.parametrize(
    "mime,headers",
    [
        ("text/plain", []),
        ("application/json; charset=utf-16", []),
        ("application/json", [{"name": "Content-Type", "value": "text/plain"}]),
        (
            "application/json",
            [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Content-Type", "value": "application/json"},
            ],
        ),
    ],
)
def test_mime_charset_conflict(mime, headers):
    result = imported(
        [
            entry(
                response_body='{"phase":"ready"}',
                response_mime=mime,
                response_headers=headers,
            )
        ]
    )
    assert inspect(request_for(result)).summary.allowed == 0


def test_truncated_body_and_inconsistent_size():
    result = imported(
        [entry(response_body='{"phase":"ready"}')],
        ImportOptions(max_body=4, registration_key="truncated"),
    )
    assert inspect(request_for(result)).summary.allowed == 0
    result = imported([entry(response_body='{"phase":"ready"}')])
    body = result.exchanges[0].messages[1].body
    for changes in (
        {"declared_size": 999},
        {"exported_text_bytes": 1},
        {"decoded": b'{"phase":"other"}'},
    ):
        bad = change_message(result, 0, 1, body=body.model_copy(update=changes))
        assert inspect(request_for(bad)).summary.allowed == 0


def test_base64_body_binding_and_conflicting_representations():
    obj = entry(response_body='{"phase":"ready"}')
    content = obj["response"]["content"]
    content["text"] = base64.b64encode(content["text"].encode()).decode()
    content["encoding"] = "base64"
    result = imported([obj])
    c = request_for(result)
    proof(inspect(c).records[0], c[1])
    body = result.exchanges[0].messages[1].body
    bad = change_message(
        result,
        0,
        1,
        body=body.model_copy(
            update={
                "decoded": b'{"phase":"other"}',
                "decoded_size": len(b'{"phase":"other"}'),
            }
        ),
    )
    assert inspect(request_for(bad)).summary.allowed == 0


@pytest.mark.parametrize(
    "body",
    [
        '{"phase":"ready","tail":[1,2,3]}',
        '{"phase":"ready","tail":{"x":{"y":1}}}',
    ],
)
def test_json_preflight_limits_whole_representation(body):
    c = setup_case(body=body)
    assert inspect(c, max_json_nodes=2).summary.allowed == 0
    assert inspect(c, max_json_depth=1).summary.allowed == 0


@pytest.mark.parametrize("value", [100_000_000, 1234567890, 2**63 - 1])
def test_integer_domain_cannot_expand_by_mapping_label(value):
    report = inspect(setup_case(value, operand="integer", domain="quantity"))
    assert report.summary.allowed == 0


def test_model_copy_cannot_inject_raw_output_or_bypass_validation():
    result, req, policy = setup_case()
    bad = req.model_copy(update={"usage": MARKER})
    report = inspect((result, bad, policy))
    assert report.summary.allowed == 0 and MARKER not in report.model_dump_json()
    bad = req.model_copy(update={"locator": req.locator.model_copy(update={"slot": 4})})
    assert inspect((result, bad, policy)).summary.allowed == 0
    mapping = policy.mappings[0].model_copy(update={"operand": MARKER})
    bad_policy = policy.model_copy(update={"mappings": (mapping,)})
    report = inspect((result, req, bad_policy))
    assert report.summary.allowed == 0 and MARKER not in report.model_dump_json()
    with pytest.raises(ValueError, match="invalid_coverage_input"):
        inspect((result, req, policy), max_source_bytes=2**31)


def test_closed_context_cannot_reuse_clearance():
    result, req, policy = setup_case()
    limits = sc.CoverageLimits()
    ctx = sc.CoverageContext(result, (req,), policy=policy, limits=limits)
    assert ctx.permits(result, req, policy=policy, limits=limits)
    ctx.close()
    assert not ctx.permits(result, req, policy=policy, limits=limits)


def test_request_json_member_supported():
    result = imported(
        [
            entry(
                request_body=json.dumps({"phase": "ready"}),
                request_mime="application/json",
            )
        ]
    )
    c = request_for(result, kind="request_json_member")
    proof(inspect(c).records[0], c[1])


@pytest.mark.parametrize(
    "mime",
    [
        "application/json; charset=",
        "application/json; malformed",
        "application/json; charset=utf-8; charset=utf-8",
        'application/json; x="charset=latin-1"',
    ],
)
def test_malformed_mime_parameters_are_not_clearance(mime):
    result = imported([entry(response_body='{"phase":"ready"}', response_mime=mime)])
    assert inspect(request_for(result)).summary.allowed == 0


def test_suppressed_diagnostic_does_not_invalidate_independent_clearance():
    result = imported(
        [
            entry(response_body='{"phase":"ready"}'),
            entry(response_body='{"phase":null}'),
        ]
    )
    _, a, policy = request_for(result)
    _, b, _ = request_for(result, position=1)
    report = sc.inspect_source_coverage(
        result, (a, b), policy=policy, limits=sc.CoverageLimits(max_diagnostics=0)
    )
    assert report.summary.allowed == 1
    assert report.summary.suppressed_diagnostics == 1
    assert report.status == "partial"
    allowed = next(r for r in report.records if r.decision == "allow")
    assert allowed.loss_scope == "isolated_elsewhere"


def test_original_header_ordinal_after_import_skipped_malformed_element():
    result = imported(
        [
            entry(
                request_headers=[
                    {"name": None, "value": "malformed"},
                    {"name": "phase", "value": "ready"},
                ]
            )
        ]
    )
    assert result.exchanges[0].messages[0].headers[0].ordinal == 1
    for ordinal in (0, 1):
        c = request_for(result, kind="request_header", usage=RESOURCE, ordinal=ordinal)
        assert inspect(c).summary.allowed == 0


def test_context_cannot_transfer_to_another_valid_shared_occurrence():
    result = shared()
    _, a, policy = request_for(result)
    _, b, _ = request_for(result, position=1)
    limits = sc.CoverageLimits()
    ctx = sc.CoverageContext(result, (a,), policy=policy, limits=limits)
    assert ctx.permits(result, a, policy=policy, limits=limits)
    assert not ctx.permits(result, b, policy=policy, limits=limits)
    assert inspect((result, b, policy)).summary.allowed == 1


def test_suppressed_legacy_body_match_cannot_enable_coverage():
    from srf.analyzers.sensitive_data import SensitiveOptions, analyze_sensitive_data

    result = imported(
        [
            entry(
                request_headers=[{"name": "Authorization", "value": "synthetic"}],
                response_body=json.dumps({"phase": MARKER}),
            )
        ]
    )
    legacy = analyze_sensitive_data(result, SensitiveOptions(max_total_evidence=1))
    assert legacy.status == "partial"
    assert len(legacy.evidence) == 1
    assert not any(e.source_field == "body" for e in legacy.evidence)
    assert inspect(request_for(result)).records[0].decision == "block"


@pytest.mark.parametrize("value", [None, ""])
def test_empty_sensitive_field_legacy_early_return_remains_unchanged(value):
    from srf.analyzers.sensitive_data import analyze_sensitive_data

    c = setup_case(value, name="password", include_params=False)
    assert not any(
        e.source_field == "body" for e in analyze_sensitive_data(c[0]).evidence
    )
    assert inspect(c).records[0].reason == "sensitive_name"
