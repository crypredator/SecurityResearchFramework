import io
import json
import socket
from pathlib import Path

import pytest

from srf.analyzers.http_inventory import (
    InventoryOptions,
    analyze_http_inventory,
)
from srf.cli import main
from srf.core.models import ProtocolMessage
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions

FIXTURE = Path(__file__).parent / "fixtures/http/synthetic_har_1_2.json"
RAW = FIXTURE.read_bytes()


def entry(method="GET", url="https://example.invalid/", status=200, params=None):
    request = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": [],
        "bodySize": 0,
    }
    if params is not None:
        request["postData"] = {
            "mimeType": "application/x-www-form-urlencoded",
            "params": params,
        }
    response = {
        "status": status,
        "statusText": "Observed",
        "httpVersion": "HTTP/1.1",
        "headers": [],
        "content": {"size": 0, "mimeType": "text/plain", "text": ""},
        "bodySize": 0,
    }
    return {
        "startedDateTime": "2026-01-01T00:00:00Z",
        "time": 1,
        "request": request,
        "response": response,
        "timings": {},
    }


def raw_har(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()


def imported(entries, case="inventory-test"):
    return import_artifact(
        ResearchCase(case=case),
        io.BytesIO(raw_har(entries)),
        ImportOptions(source="synthetic HAR"),
    )


def test_endpoint_grouping_and_operation_identity_are_conservative():
    result = imported(
        [
            entry("POST", "HTTPS://EXAMPLE.INVALID:443/api/items?tag=a&tag=b", 201),
            entry("GET", "https://example.invalid/api/items?tag=c", 200),
            entry("get", "https://example.invalid/api/items", 200),
            entry("GET", "https://example.invalid:8443/api/items", 200),
            entry("GET", "https://example.invalid/api/items/123", 200),
            entry("GET", "https://example.invalid/api/items/456", 200),
        ]
    )
    inventory = analyze_http_inventory(result)

    assert inventory.status == "complete"
    assert inventory.summary.endpoint_count == 4
    assert inventory.summary.operation_count == 6
    root = next(item for item in inventory.endpoints if item.path == "/api/items")
    assert root.origin == "https://example.invalid"
    assert root.request_count == 3
    assert {operation.method for operation in root.operations} == {
        "POST",
        "GET",
        "get",
    }
    assert len({operation.id for operation in root.operations}) == 3
    assert any(item.origin.endswith(":8443") for item in inventory.endpoints)
    assert {item.path for item in inventory.endpoints} >= {
        "/api/items/123",
        "/api/items/456",
    }
    assert all(
        item.id == analyze_http_inventory(result).endpoints[index].id
        for index, item in enumerate(inventory.endpoints)
    )


def test_query_and_form_parameter_inventory_never_contains_values():
    result = imported(
        [
            entry(
                "POST",
                "https://example.invalid/search?q=first&q=second&empty=",
                201,
                [
                    {"name": "id", "value": "FORM_VALUE_ONE"},
                    {"name": "id", "value": "FORM_VALUE_TWO"},
                ],
            ),
            entry("POST", "https://example.invalid/search?q=third", 202),
        ]
    )
    inventory = analyze_http_inventory(result)
    operation = inventory.endpoints[0].operations[0]
    parameters = {(item.location, item.name): item for item in operation.parameters}

    assert parameters[("query", "q")].occurrence_count == 3
    assert parameters[("query", "q")].request_count == 2
    assert parameters[("query", "empty")].occurrence_count == 1
    assert parameters[("form", "id")].occurrence_count == 2
    assert parameters[("form", "id")].request_count == 1
    form_evidence = parameters[("form", "id")].evidence
    assert [item.ordinal for item in form_evidence] == [0, 1]
    assert all(item.source_field == "postData.params" for item in form_evidence)

    serialized = inventory.model_dump_json()
    for secret in ("first", "second", "third", "FORM_VALUE_ONE", "FORM_VALUE_TWO"):
        assert secret not in serialized
    assert "success" not in serialized.lower()


def test_parameter_evidence_links_to_source_message_and_occurrence():
    result = imported([entry("GET", "https://example.invalid/items?id=42&id=43")])
    inventory = analyze_http_inventory(result)
    parameter = inventory.endpoints[0].operations[0].parameters[0]
    request = result.exchanges[0].messages[0]

    assert parameter.name == "id"
    assert parameter.occurrence_count == 2
    assert {item.message_id for item in parameter.evidence} == {request.core.id}
    assert {item.occurrence_id for item in parameter.evidence} == {
        request.core.occurrence_ids[0]
    }
    assert {item.selector for item in parameter.evidence} == {request.selector}
    assert [item.ordinal for item in parameter.evidence] == [0, 1]


def test_response_statuses_are_observations_not_success_labels():
    result = imported(
        [
            entry("POST", "https://example.invalid/transfer", 200),
            entry("POST", "https://example.invalid/transfer", 403),
            entry("POST", "https://example.invalid/transfer", 500),
        ]
    )
    inventory = analyze_http_inventory(result)
    operation = inventory.endpoints[0].operations[0]

    assert operation.response_count == 3
    assert [(item.status, item.count) for item in operation.response_status_counts] == [
        (200, 1),
        (403, 1),
        (500, 1),
    ]
    assert all(
        response.status in {200, 403, 500}
        for item in operation.evidence
        for response in item.responses
    )
    assert "success" not in inventory.model_dump_json().lower()


def test_origin_canonicalization_and_path_exactness():
    result = imported(
        [
            entry("GET", "http://EXAMPLE.invalid:80"),
            entry("GET", "http://example.invalid/"),
            entry("GET", "https://example.invalid/api"),
            entry("GET", "https://example.invalid/api/"),
            entry("GET", "https://example.invalid/API"),
            entry("GET", "https://bücher.example/"),
            entry("GET", "https://example.invalid./"),
            entry("GET", "https://example.invalid/"),
            entry("GET", "https://[2001:db8::1]:443/api"),
        ]
    )
    inventory = analyze_http_inventory(result)

    assert inventory.status == "complete"
    assert len(inventory.endpoints) == 7
    root = next(
        item for item in inventory.endpoints if item.origin == "http://example.invalid"
    )
    assert root.path == "/" and root.request_count == 2
    assert {item.path for item in inventory.endpoints} >= {"/api", "/api/", "/API"}
    assert any(
        item.origin == "https://xn--bcher-kva.example" for item in inventory.endpoints
    )
    https_root = next(
        item
        for item in inventory.endpoints
        if item.origin == "https://example.invalid" and item.path == "/"
    )
    assert https_root.request_count == 2
    assert any(item.origin == "https://[2001:db8::1]" for item in inventory.endpoints)


def test_userinfo_is_omitted_from_inventory_and_diagnostics():
    result = imported(
        [
            entry(
                "GET",
                "https://alice:USERINFO_SECRET@example.invalid/private?token=QUERY_SECRET",
            )
        ]
    )
    inventory = analyze_http_inventory(result)
    serialized = inventory.model_dump_json()

    assert inventory.status == "partial"
    assert inventory.endpoints[0].origin == "https://example.invalid"
    assert "url_userinfo_omitted" in {item.code for item in inventory.diagnostics}
    for secret in ("alice", "USERINFO_SECRET", "QUERY_SECRET"):
        assert secret not in serialized


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("ftp://example.invalid/file", "unsupported_url_scheme"),
        ("https://example.invalid:bad/path", "invalid_url"),
        ("/relative/path", "invalid_url"),
        ("https://[::1/path", "invalid_url"),
    ],
)
def test_invalid_or_unsupported_urls_remain_unattributed(url, reason):
    inventory = analyze_http_inventory(imported([entry("GET", url)]))

    assert inventory.status == "partial"
    assert not inventory.endpoints
    assert inventory.unattributed_messages[0].reason == reason
    assert reason in {item.code for item in inventory.diagnostics}


def test_missing_method_is_not_assumed_to_be_get():
    result = imported([entry("GET", "https://example.invalid/no-method")])
    exchange = result.exchanges[0]
    request = exchange.messages[0].model_copy(update={"method": None})
    changed = exchange.model_copy(update={"messages": (request, exchange.messages[1])})
    result = result.model_copy(update={"exchanges": (changed,)})
    inventory = analyze_http_inventory(result)

    assert inventory.status == "partial"
    assert inventory.endpoints[0].operations[0].method is None
    assert "missing_or_invalid_method" in {item.code for item in inventory.diagnostics}


def test_response_only_exchange_is_preserved_as_unattributed():
    result = imported([entry()])
    exchange = result.exchanges[0]
    changed = exchange.model_copy(update={"messages": (exchange.messages[1],)})
    changed_result = result.model_copy(update={"exchanges": (changed,)})
    inventory = analyze_http_inventory(changed_result)

    assert inventory.status == "partial"
    assert not inventory.endpoints
    assert inventory.unattributed_messages[0].direction == "response"
    assert inventory.unattributed_messages[0].reason == "response_without_request"


def test_message_without_canonical_core_provenance_is_not_invented():
    result = imported([entry()])
    exchange = result.exchanges[0]
    request = exchange.messages[0]
    changed_core = request.core.model_copy(update={"position": 9})
    changed_request = request.model_copy(update={"core": changed_core})
    changed_exchange = exchange.model_copy(
        update={"messages": (changed_request, exchange.messages[1])}
    )
    changed_result = result.model_copy(update={"exchanges": (changed_exchange,)})
    inventory = analyze_http_inventory(changed_result)

    assert inventory.status == "partial"
    assert not inventory.endpoints
    assert inventory.summary.request_messages == 0
    assert "message_provenance_mismatch" in {
        item.code for item in inventory.diagnostics
    }


def test_exchange_must_be_linked_to_the_current_artifact_receipt():
    raw = raw_har([entry("GET", "https://example.invalid/receipt-link")])
    result = import_artifact(
        ResearchCase(case="receipt-link"),
        io.BytesIO(raw),
        ImportOptions(source="first receipt"),
    )
    case, second_receipt = result.case.register(
        raw, source="second receipt", key="second-registration"
    )
    inventory = analyze_http_inventory(
        result.model_copy(update={"case": case, "receipt": second_receipt})
    )

    assert inventory.status == "partial"
    assert not inventory.endpoints
    assert "exchange_provenance_mismatch" in {
        item.code for item in inventory.diagnostics
    }


def test_ambiguous_response_pairing_does_not_attach_response_arbitrarily():
    result = imported([entry("GET", "https://example.invalid/one")])
    exchange = result.exchanges[0]
    request = exchange.messages[0]
    response = exchange.messages[1]
    second_core = ProtocolMessage(
        occurrence_ids=request.core.occurrence_ids,
        protocol="HTTP",
        direction="request",
        exchange=request.core.exchange,
        position=2,
    )
    second_request = request.model_copy(
        update={"core": second_core, "selector": request.selector}
    )
    case = ResearchCase(
        **(dict(result.case) | {"messages": (*result.case.messages, second_core)})
    )
    combined = exchange.model_copy(
        update={"messages": (request, second_request, response)}
    )
    inventory = analyze_http_inventory(
        result.model_copy(update={"case": case, "exchanges": (combined,)})
    )

    operation = inventory.endpoints[0].operations[0]
    assert inventory.status == "partial"
    assert operation.request_count == 2
    assert operation.response_count == 0
    assert inventory.unattributed_messages[0].reason == "ambiguous_response_pairing"
    assert "ambiguous_response_pairing" in {item.code for item in inventory.diagnostics}


def test_resource_limits_are_explicit_and_partial():
    result = imported(
        [
            entry("GET", "https://example.invalid/a?one=1&two=2"),
            entry("GET", "https://example.invalid/b?three=3"),
        ]
    )
    limited_exchanges = analyze_http_inventory(
        result, InventoryOptions(max_exchanges=1)
    )
    limited_parameters = analyze_http_inventory(
        result, InventoryOptions(max_parameters_per_message=1)
    )
    global_limit = analyze_http_inventory(
        result, InventoryOptions(max_parameter_occurrences=1)
    )

    assert limited_exchanges.status == "partial"
    assert limited_exchanges.summary.skipped_exchanges == 1
    assert "exchange_limit" in {item.code for item in limited_exchanges.diagnostics}
    assert limited_parameters.status == "partial"
    assert "query_parameter_limit_or_parse_error" in {
        item.code for item in limited_parameters.diagnostics
    }
    assert global_limit.status == "partial"
    assert global_limit.summary.parameter_occurrences == 1
    assert "parameter_evidence_limit" in {
        item.code for item in global_limit.diagnostics
    }


def test_failed_import_produces_failed_empty_inventory():
    result = import_artifact(
        ResearchCase(case="failed-import"),
        io.BytesIO(b"{"),
        ImportOptions(source="synthetic HAR"),
    )
    inventory = analyze_http_inventory(result)

    assert inventory.status == inventory.import_status == "failed"
    assert not inventory.endpoints
    assert inventory.diagnostics


def test_repeated_analysis_is_deterministic():
    result = imported(
        [
            entry("POST", "https://example.invalid/items?b=2&a=1"),
            entry("GET", "https://example.invalid/items?a=2"),
        ]
    )
    first = analyze_http_inventory(result)
    second = analyze_http_inventory(result)

    assert first == second
    assert first.model_dump_json() == second.model_dump_json()


def test_cli_inventory_outputs_json_without_network(tmp_path, monkeypatch, capsys):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    source = tmp_path / "synthetic.json"
    source.write_bytes(
        raw_har([entry("GET", "https://example.invalid/items?id=CLI_QUERY_SECRET")])
    )

    exit_code = main(["http", "inventory", str(source), "--case-id", "cli-test"])
    output = capsys.readouterr().out
    payload = json.loads(output)

    assert exit_code == 0
    assert payload["status"] == "complete"
    assert payload["case"] == "cli-test"
    assert payload["endpoints"][0]["path"] == "/items"
    assert "id" in output and "CLI_QUERY_SECRET" not in output


def test_cli_partial_and_input_failure_exit_codes(tmp_path, capsys):
    partial_path = tmp_path / "partial.json"
    doc = {"log": {"version": "1.2", "entries": [None]}}
    partial_path.write_text(json.dumps(doc), encoding="utf-8")
    assert main(["http", "inventory", str(partial_path)]) == 1
    partial = json.loads(capsys.readouterr().out)
    assert partial["status"] == "partial"

    missing_path = tmp_path / "missing.json"
    assert main(["http", "inventory", str(missing_path)]) == 2
    failure = json.loads(capsys.readouterr().out)
    assert failure["diagnostics"] == [{"code": "input_read_failed"}]
    assert str(missing_path) not in json.dumps(failure)

    assert main(["http", "inventory", r"\\server\share\capture.har"]) == 2
    network_failure = json.loads(capsys.readouterr().out)
    assert network_failure["diagnostics"] == [{"code": "network_path_not_allowed"}]
