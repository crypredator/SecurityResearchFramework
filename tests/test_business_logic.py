import io
import json
import socket
from copy import deepcopy

import pytest
from pydantic import ValidationError

from srf.analyzers.business_logic import (
    BusinessLogicOptions,
    LifecycleProfile,
    analyze_business_logic,
)
from srf.analyzers.sensitive_data import (
    _FINANCIAL_FIELDS,
    _PII_FIELDS,
    _SECRET_FIELDS,
    analyze_sensitive_data,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions


def entry(second=0, state="pending", url="https://a.invalid/tenants/1/orders/7"):
    return {
        "startedDateTime": f"2026-01-02T03:04:{second:02d}.000Z",
        "time": 10,
        "request": {
            "method": "POST",
            "url": url,
            "headers": [],
            "httpVersion": "HTTP/1.1",
            "postData": {
                "text": '{"state":"submitted"}',
                "mimeType": "application/json",
            },
        },
        "response": {
            "status": 200,
            "httpVersion": "HTTP/1.1",
            "headers": [],
            "content": {
                "text": json.dumps({"state": state}),
                "mimeType": "application/json",
            },
        },
    }


def load(entries, case=None, **options):
    raw = json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()
    return import_artifact(
        case or ResearchCase(case="demo"), io.BytesIO(raw), ImportOptions(**options)
    )


def test_lifecycle_reimport_offline(monkeypatch):
    def offline(*args):
        pytest.fail("unexpected network")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    entries = [entry(3, "approved"), entry()]
    entries[0]["request"]["method"] = "GET"
    entries[1]["request"]["method"] = "PATCH"
    imported = load(entries)
    a = analyze_business_logic(imported)
    assert a.status == "complete" and len(a.transitions) == 1
    assert a.intents[1].intent == "update_candidate"
    assert a.requested[1].label == "submitted"
    assert a.snapshots[1].fields[0].label == "pending"
    assert a.transitions[0].earlier_field == a.observed[1].id
    assert a.transitions[0].later_field == a.observed[0].id
    assert a.events[0].business_result == "unknown"
    assert a.model_dump_json() == analyze_business_logic(imported).model_dump_json()
    b = analyze_business_logic(load(entries, imported.case))
    assert a.transitions == b.transitions and a.resources == b.resources
    assert (
        a.events[0].id == b.events[0].id
        and a.events[0].receipt_id != b.events[0].receipt_id
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://b.invalid/tenants/1/orders/7",
        "https://a.invalid/tenants/2/orders/7",
        "https://a.invalid/tenants/1/files/7",
        "https://a.invalid/orders/7",
        "https://a.invalid/unrelated/7",
    ],
)
def test_namespace_boundaries(url):
    assert not analyze_business_logic(
        load([entry(), entry(3, "approved", url)])
    ).transitions


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-01-02T03:04:00.001Z",
        "bad",
        None,
        "2026-01-02T03:04:03.000",
        "2026-01-02T03:04:03Z",
    ],
)
def test_no_strict_order(stamp):
    second = entry(3, "paid")
    second["startedDateTime"] = stamp
    a = analyze_business_logic(load([entry(), second]))
    assert len(a.snapshots) == 2 and not a.transitions


@pytest.mark.parametrize(
    "text,mime,reason",
    [
        ("{", "application/json", "malformed_json"),
        ('{"state":1,"state":2}', "application/json", "duplicate_json_key"),
        ("login challenge", "text/html", "unsupported_media_type"),
        ('{"state":"paid"}', "application/json;charset=latin1", "unsupported_charset"),
    ],
)
def test_bad_body(text, mime, reason):
    e = entry()
    e["response"]["content"].update(text=text, mimeType=mime)
    a = analyze_business_logic(load([e]))
    assert not a.snapshots and a.events[0].business_result == "unknown"
    assert reason in {d.code for d in a.diagnostics}


def test_missing_sides_and_bodies():
    req = entry()
    del req["response"]
    resp = entry()
    del resp["request"]
    unavailable = entry()
    del unavailable["response"]["content"]["text"]
    a = analyze_business_logic(load([req, resp, unavailable]))
    assert len(a.events) == 3 and len(a.observed) == 1 and not a.snapshots
    assert a.intents[0].intent == "create_or_action_candidate"
    assert a.status == "partial"
    assert not analyze_business_logic(load([entry()], max_body=2)).snapshots


def test_privacy_profiles_and_phase13():
    marker = "person@example.invalid"
    e = entry(state=marker)
    e["request"]["headers"] = [
        {"name": "Authorization", "value": "Bearer sensitive-synthetic"}
    ]
    result = load([e])
    previous = analyze_sensitive_data(result)
    a = analyze_business_logic(result)
    assert previous == analyze_sensitive_data(result)
    assert a.observed[0].label is None
    for secret in (marker, "sensitive-synthetic", "https://a.invalid"):
        assert secret not in a.model_dump_json()
    with pytest.raises(ValidationError):
        LifecycleProfile(safe_labels=(marker,))


def test_limits():
    a = analyze_business_logic(
        load([entry(), entry(2)]),
        BusinessLogicOptions(max_exchanges=1, max_fields=1, max_diagnostics=1),
    )
    assert a.summary.skipped_exchanges == 1 and a.summary.skipped_fields == 1
    assert a.status == "partial" and len(a.diagnostics) == 1
    assert not analyze_business_logic(
        load([entry()]), BusinessLogicOptions(max_json_depth=1)
    ).snapshots


def test_provenance_and_shared_message():
    imported = load([entry(), entry(2)])
    a, b = imported.exchanges
    original = a.messages[1]
    core = original.core.model_copy(
        update={"occurrence_ids": (a.occurrence_id, b.occurrence_id)}
    )
    case = ResearchCase(
        **(
            dict(imported.case)
            | {
                "messages": tuple(
                    core if m.id == core.id else m for m in imported.case.messages
                )
            }
        )
    )
    shared = b.messages[1].model_copy(update={"core": core})
    second = b.model_copy(update={"messages": (b.messages[0], shared)})
    first = a.model_copy(
        update={"messages": (a.messages[0], original.model_copy(update={"core": core}))}
    )
    source = imported.model_copy(update={"case": case, "exchanges": (first, second)})
    fields = analyze_business_logic(source).observed
    assert fields[0].message_id == fields[1].message_id
    assert (
        fields[0].occurrence_id != fields[1].occurrence_id
        and fields[0].id != fields[1].id
    )
    bad = shared.model_copy(update={"selector": "sensitive-synthetic"})
    result = analyze_business_logic(
        source.model_copy(
            update={"exchanges": (second.model_copy(update={"messages": (bad,)}),)}
        )
    )
    assert not result.events and "sensitive-synthetic" not in result.model_dump_json()
    assert (
        analyze_business_logic(source.model_copy(update={"receipt": None})).status
        == "failed"
    )


def test_exact_typed_id_and_generic_id_context():
    e = entry(url="https://a.invalid/tenants/1/orders")
    other = deepcopy(e)
    for record, rid in ((e, 7), (other, "7")):
        record["response"]["content"]["text"] = json.dumps(
            {"id": rid, "state": "pending"}
        )
    a = analyze_business_logic(load([e, other]))
    assert a.resources[0].group_id != a.resources[1].group_id
    e["request"]["url"] = "https://a.invalid/misc"
    assert not analyze_business_logic(load([e])).resources


def test_resource_without_state():
    record = entry()
    record["response"]["content"]["text"] = '{"id":"7","name":"Order"}'
    result = analyze_business_logic(load([record]))
    (resource,) = result.resources
    assert not result.snapshots
    assert [r.selector for r in resource.inputs] == [
        "/log/entries/0/request/url",
        "/log/entries/0/response/content/text#/id",
    ]


def test_public_api_and_custom_profile():
    from srf.analyzers import BusinessLogicAnalysis
    from srf.analyzers import analyze_business_logic as analyze

    profile = LifecycleProfile(
        profile_id="shipping",
        version="2.1",
        collections=("shipments",),
        resource_fields=("shipment_id",),
        tenant_fields=("warehouse_id",),
        state_fields=("shipping_state",),
        safe_labels=("dispatched",),
    )
    record = entry(url="https://a.invalid/shipments")
    record["response"]["content"]["text"] = json.dumps(
        {"shipment_id": 7, "warehouse_id": 3, "shipping_state": "dispatched"}
    )
    result = analyze(load([record]), profile=profile)
    assert isinstance(result, BusinessLogicAnalysis)
    (resource,) = result.resources
    request, response = result.events[0].message_ids
    assert [
        (r.message_id, r.selector.split("/content/text#/")[-1]) for r in resource.inputs
    ] == [
        (request, "/log/entries/0/request/url"),
        (response, "shipment_id"),
        (response, "warehouse_id"),
    ]
    assert result.observed[0].label == "dispatched"
    assert result.resources == analyze(load([record]), profile=profile).resources


@pytest.mark.parametrize(
    "kwargs",
    [
        {"state_fields": ("api_key",)},
        {"tenant_fields": ("email",)},
        {"collections": ("x" * 41,)},
        {"safe_labels": tuple("x" for _ in range(49))},
        {"state_fields": ("tenant_id",)},
    ],
)
def test_profile_bounds(kwargs):
    with pytest.raises(ValidationError):
        LifecycleProfile(**kwargs)


SENSITIVE_PROFILE_FIELDS = tuple(
    sorted(
        _SECRET_FIELDS
        | _PII_FIELDS
        | _FINANCIAL_FIELDS
        | {
            "account_number",
            "account_no",
            "card_no",
            "cc_number",
            "credit_card_number",
            "ip_address",
            "jwt",
            "payment_card_number",
            "signature",
            "user_name",
            "username",
            "bearer",
        }
    )
)
SENSITIVE_PROFILE_VARIANTS = (
    "card-number",
    "CARD_NUMBER",
    "cardNumber",
    "IP-Address",
    "connectionString",
    "DATABASE_URL",
    "x-api-key",
    "Credit-Card",
    "BankAccountNumber",
    "NationalID",
    "TaxId",
    "SNILS",
    "Cvv",
    "CVC",
    "apiKey",
    "AccessToken",
)


@pytest.mark.parametrize("role", ("resource_fields", "state_fields", "tenant_fields"))
@pytest.mark.parametrize(
    "field", (*SENSITIVE_PROFILE_FIELDS, *SENSITIVE_PROFILE_VARIANTS)
)
def test_profile_rejects_sensitive_fields_in_every_mapping_role(role, field):
    with pytest.raises(ValidationError):
        LifecycleProfile(**{role: (field,)})


@pytest.mark.parametrize("role", ("resource_fields", "state_fields", "tenant_fields"))
@pytest.mark.parametrize(
    "field", ("shipment_id", "warehouse_id", "shipping_state", "order_reference")
)
def test_profile_allows_ordinary_business_fields(role, field):
    profile = LifecycleProfile(**{role: (field,)})
    assert field in getattr(profile, role)


def test_phase13_sensitive_detection_remains_independent_and_values_do_not_leak():
    marker = "4111111111111111"
    record = entry(state="paid")
    record["response"]["content"]["text"] = json.dumps(
        {"card_number": marker, "state": "paid"}
    )
    imported = load([record])

    sensitive = analyze_sensitive_data(imported)
    assert any(item.data_class == "financial_data" for item in sensitive.evidence)

    analysis = analyze_business_logic(imported)
    serialized = analysis.model_dump_json()
    assert marker not in serialized
    assert "card_number" not in serialized
    assert analysis.observed[0].label == "paid"


def test_unreviewed_names_and_labels_only_emit_ordinals():
    record = entry()
    record["response"]["content"]["text"] = '{"customfield":"customlabel"}'
    profile = LifecycleProfile(
        state_fields=("customfield",), safe_labels=("customlabel",)
    )
    result = analyze_business_logic(load([record]), profile=profile)
    assert result.observed[0].member_ordinal == 0 and result.observed[0].pointer is None
    assert result.observed[0].label == "label@0"
    assert "customfield" not in result.model_dump_json()
    assert "customlabel" not in result.model_dump_json()


@pytest.mark.parametrize(("fraction", "expected"), [("014", 0), ("015", 1), ("01", 0)])
def test_rounding_boundaries(fraction, expected):
    record = entry(state="approved")
    record["startedDateTime"] = f"2026-01-02T03:04:00.{fraction}Z"
    result = analyze_business_logic(load([entry(), record]))
    assert len(result.transitions) == expected
    assert len(result.snapshots) == 2 and all(
        s.consistency == "unknown" for s in result.snapshots
    )


def test_limits_and_source_link():
    imported = load(
        [entry(i, state=s) for i, s in enumerate(("open", "paid", "closed"))]
    )
    for opts, code in [
        (BusinessLogicOptions(max_url_bytes=1), "invalid_or_large_url"),
        (BusinessLogicOptions(max_total_bytes=1), "total_body_limit"),
        (BusinessLogicOptions(max_comparisons=1), "comparison_limit"),
    ]:
        result = analyze_business_logic(imported, opts)
        assert result.status == "partial" and code in {
            d.code for d in result.diagnostics
        }
    bad = imported.case.model_copy(update={"receipt_occurrence_links": ()})
    assert not analyze_business_logic(imported.model_copy(update={"case": bad})).events


def test_numeric_path_and_json_do_not_coerce():
    record = entry()
    record["response"]["content"]["text"] = '{"id":7,"state":"paid"}'
    result = analyze_business_logic(load([record]))
    assert not result.resources and not result.snapshots
    assert "unknown_resource" in {d.code for d in result.diagnostics}
