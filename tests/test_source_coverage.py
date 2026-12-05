"""Synthetic, offline acceptance cases for the receipt-specific coverage boundary."""

import io
import json
import socket

import pytest
from test_sensitive_data import entry, raw_har

from srf.analyzers import source_coverage as sc
from srf.analyzers.sensitive_data import SensitiveOptions, analyze_sensitive_data
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportDiagnostic, ImportOptions

MARKER = "ghp_" + "X" * 36
STATE = "state_comparison"
RESOURCE = "resource_identity_comparison"


def setup_case(
    value="ready",
    *,
    name="phase",
    operand="string",
    domain="unspecified",
    kind="response_json_member",
    usage=STATE,
    body=None,
    label=None,
    tenant="synthetic",
    registry_key="run-1",
    include_params=True,
):
    raw = raw_har(
        [
            entry(
                request_headers=[{"name": name, "value": "benign"}],
                params=[{"name": name, "value": "benign"}] if include_params else None,
                response_body=json.dumps({name: value}) if body is None else body,
            )
        ]
    )
    result = import_artifact(
        ResearchCase(case=tenant),
        io.BytesIO(raw),
        ImportOptions(registration_key=registry_key),
    )
    exch = result.exchanges[0]
    direction = kind.split("_")[0]
    slot = int(direction == "response")
    req = sc.CoverageRequest(
        mapping_ref=0,
        usage=usage,
        locator=sc.SourceLocator(
            occurrence_id=exch.occurrence_id,
            message_id=exch.messages[slot].core.id,
            kind=kind,
            direction=direction,
            slot=slot,
            ordinal=0,
        ),
    )
    policy = sc.PrivacyPolicyV1(
        mappings=(
            sc.SourceMapping(
                kind=kind,
                name=name,
                operand=operand,
                usage=usage,
                numeric_domain=domain,
                label=label,
            ),
        )
    )
    return result, req, policy


def inspect(case, **caps):
    result, req, policy = case
    return sc.inspect_source_coverage(
        result, (req,), policy=policy, limits=sc.CoverageLimits(**caps)
    )


def proof(record, request):
    assert record.complete and record.binding.locator == request.locator
    assert (
        record.usage == request.usage
        and record.binding.mapping_ref == request.mapping_ref
    )
    assert record.binding.case_ref == 0
    assert record.name_outcome == record.value_outcome == "checked_clear"
    assert record.loss_scope in {"none", "isolated_elsewhere"}
    assert record.proof is not None
    assert all(
        getattr(record.proof, field)
        for field in (
            "binding_valid",
            "representation_complete",
            "locator_unique",
            "name_done",
            "value_plan_done",
            "required_checks_done",
            "local_interruptions_resolved",
            "global_dependencies_resolved",
        )
    )
    assert "name_semantics" in record.proof.name_checks
    assert "payment_card_luhn" in record.proof.name_checks
    if record.plan == "string":
        assert "string_encoding" in record.proof.value_checks
        assert "payment_card_luhn" in record.proof.value_checks
    elif record.plan == "integer":
        assert record.proof.value_checks == (
            "int64_type",
            "payment_card_luhn",
            "numeric_domain",
        )
    else:
        assert record.plan == "boolean"
        assert record.proof.value_checks == ("boolean_type_domain",)


@pytest.mark.parametrize(
    "value,params,decision,reason",
    [
        ("ready", {}, "allow", "checked_for_usage"),
        ("synthetic", {"name": "password"}, "block", "sensitive_name"),
        (MARKER, {}, "block", "sensitive_value"),
        (None, {}, "unknown", "unsupported_operand"),
        ("", {}, "unknown", "empty_value"),
        (None, {"name": "password"}, "block", "sensitive_name"),
        ("", {"name": "password"}, "block", "sensitive_name"),
        (0, {"operand": "integer", "domain": "quantity"}, "allow", "checked_for_usage"),
        (
            17,
            {"operand": "integer", "domain": "quantity"},
            "allow",
            "checked_for_usage",
        ),
        (
            -17,
            {"operand": "integer", "domain": "signed_delta"},
            "allow",
            "checked_for_usage",
        ),
        (-1, {"operand": "integer", "domain": "quantity"}, "unknown", "numeric_domain"),
        (
            4111111111111111,
            {"operand": "integer", "domain": "quantity"},
            "block",
            "sensitive_value",
        ),
        (
            2**63,
            {"operand": "integer", "domain": "quantity"},
            "unknown",
            "integer_range",
        ),
        (False, {"operand": "boolean"}, "allow", "checked_for_usage"),
        (
            False,
            {"operand": "integer", "domain": "quantity"},
            "unknown",
            "type_mismatch",
        ),
        (77, {"operand": "integer"}, "unknown", "applicability_unknown"),
        (
            0.25,
            {"operand": "integer", "domain": "quantity"},
            "unknown",
            "unsupported_operand",
        ),
    ],
)
def test_type_plans(value, params, decision, reason):
    c = setup_case(value, **params)
    r = inspect(c).records[0]
    assert (r.decision, r.reason) == (decision, reason)
    if decision == "allow":
        proof(r, c[1])
    else:
        assert not r.complete


@pytest.mark.parametrize(
    "body",
    [
        "{}",
        '{"phase":"a","phase":"b"}',
        '{"phase":"ready","later":{"x":0,"x":1}}',
        '{"phase":',
        '{"phase":1e999}',
        '{"phase":Infinity}',
        '{"phase":NaN}',
    ],
)
def test_unusable_json(body):
    b = inspect(setup_case(body=body))
    assert b.summary.unknown == 1 and not b.records[0].complete


def test_output_privacy_and_custom_mapping():
    for case, want in [
        (setup_case(name="user_defined_state", tenant=MARKER), "allow"),
        (setup_case(name="field-" + MARKER + "-end"), "block"),
        (setup_case(label=MARKER), "unknown"),
    ]:
        result, req, policy = case
        b = inspect(case)
        assert (
            getattr(
                b.summary,
                {"allow": "allowed", "block": "blocked", "unknown": "unknown"}[want],
            )
            == 1
        )
        if want == "allow":
            proof(b.records[0], req)
        for obj in (b, policy, policy.mappings[0]):
            assert all(
                MARKER not in out and "user_defined_state" not in out
                for out in (
                    str(obj),
                    repr(obj),
                    repr(obj.model_dump()),
                    obj.model_dump_json(),
                )
            )
    with pytest.raises(ValueError) as err:
        sc.SourceMapping(**{MARKER: "irrelevant"})
    assert MARKER not in str(err.value)


def test_closed_usage_static_block_and_sensitive_metadata():
    result, req, policy = setup_case(
        name="Authorization", kind="request_header", usage=RESOURCE
    )
    for probe in (req, req.model_copy(update={"usage": "workflow_correlation"})):
        b = inspect((result, probe, policy))
        assert b.records[0].decision == "block" and b.records[0].binding is None
    b = inspect(setup_case(label=MARKER))
    assert (
        b.status == "failed"
        and not b.records
        and b.diagnostics[0].code == "invalid_config"
    )


@pytest.mark.parametrize(
    "kind,usage,operand,expected",
    [
        ("request_header", RESOURCE, "string", "allow"),
        ("request_form_param", RESOURCE, "string", "allow"),
        ("request_header", STATE, "string", "block"),
        ("request_header", RESOURCE, "integer", "block"),
        ("response_json_member", "idempotency_comparison", "string", "block"),
        ("request_form_param", "effect_identity_comparison", "string", "block"),
        ("response_json_member", RESOURCE, "boolean", "block"),
        ("response_json_member", "effect_identity_comparison", "string", "allow"),
    ],
)
def test_source_usage_table(kind, usage, operand, expected):
    c = setup_case(kind=kind, usage=usage, operand=operand)
    r = inspect(c).records[0]
    assert r.decision == expected
    if expected == "allow":
        proof(r, c[1])


@pytest.mark.parametrize(
    "cap",
    [
        "max_requests",
        "max_records",
        "max_core_refs",
        "max_messages",
        "max_exchanges",
        "max_locators_per_message",
        "max_source_bytes",
        "max_total_source_bytes",
        "max_detector_invocations",
        "max_match_enumerations",
        "max_candidate_bytes",
        "max_value_bytes",
        "max_json_depth",
        "max_json_nodes",
    ],
)
def test_hard_stops(cap):
    b = inspect(setup_case(), **{cap: 0})
    assert b.summary.allowed == 0 and b.summary.unknown == 1


def test_match_validation_before_evidence_and_diagnostic_suppression():
    c = setup_case("4111111111111111")
    b = inspect(c, max_match_validations=0)
    assert b.summary.allowed == 0 and b.summary.unknown == 1
    clear = inspect(c, max_diagnostics=0)
    assert (
        clear.records[0].decision == "block"
        and clear.summary.suppressed_diagnostics == 1
    )
    legacy = analyze_sensitive_data(c[0], SensitiveOptions(max_total_evidence=1))
    assert len(legacy.evidence) <= 1


def test_cache_limits_do_not_grant_authority():
    result, req, policy = setup_case()
    for caps, hits in [
        ({}, 1),
        ({"max_cache_entries": 0}, 0),
        ({"max_cache_bytes": 0}, 0),
    ]:
        b = sc.inspect_source_coverage(
            result, (req, req), policy=policy, limits=sc.CoverageLimits(**caps)
        )
        assert b.summary.cache_hits == hits
        for r in b.records:
            proof(r, req)


def test_context_reuse_is_bound_to_run_config_and_complete_locator():
    result, req, policy = setup_case()
    limits = sc.CoverageLimits()
    ctx = sc.CoverageContext(result, (req,), policy=policy, limits=limits)

    def lookup(source=result, request=req, config=policy, caps=limits):
        return ctx.permits(source, request, policy=config, limits=caps)

    assert lookup()
    assert not lookup(source=setup_case(registry_key="another")[0])
    assert not lookup(source=setup_case(value="changed")[0])
    assert not lookup(
        request=ctx.batch.records[0].model_copy(update={"decision": "allow"})
    )
    assert not lookup(config=policy.model_copy(update={"version": "next"}))
    assert not lookup(
        config=policy.model_copy(
            update={
                "mappings": (policy.mappings[0].model_copy(update={"name": "other"}),)
            }
        )
    )
    assert not lookup(caps=sc.CoverageLimits(max_diagnostics=1))
    for changes in (
        {"ordinal": 1},
        {"occurrence_id": "0" * 64},
        {"direction": "request"},
    ):
        assert not lookup(
            request=req.model_copy(
                update={"locator": req.locator.model_copy(update=changes)}
            )
        )
    assert not lookup(request=req.model_copy(update={"usage": RESOURCE}))
    assert not lookup(request=req.model_copy(update={"mapping_ref": 1}))


def test_legacy_evidence_never_grants_clearance():
    c = setup_case(None, name="password")
    legacy = analyze_sensitive_data(c[0])
    # Other parts of this fixture may produce evidence. No selected null body match.
    assert not any(e.source_field == "body" for e in legacy.evidence)
    assert inspect(c).records[0].reason == "sensitive_name"
    # An omitted request body (rather than a form with unavailable text)
    # gives a genuinely complete legacy analysis with no selected JSON member.
    c = setup_case(body="{}", include_params=False)
    assert analyze_sensitive_data(c[0]).status == "complete"
    assert inspect(c).summary.unknown == 1


def test_unknown_diagnostic_loss_and_offline_determinism(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setattr(socket, "socket", offline)
    c = setup_case()
    a, b = inspect(c), inspect(c)
    assert a == b
    proof(a.records[0], c[1])
    malformed = c[0].model_copy(
        update={
            "diagnostics": (
                ImportDiagnostic(code="diagnostic_limit", stage="unknown"),
            ),
            "status": "partial",
        }
    )
    assert inspect((malformed, *c[1:])).summary.allowed == 0
