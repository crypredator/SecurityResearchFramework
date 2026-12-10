"""Independent acceptance of closed field-pair classification."""

import json
import socket

import pytest
from pydantic import ValidationError
from test_business_data_context import setup
from test_resource_shape_context import capture_entry

from srf.analyzers import business_data_classification as bc
from srf.analyzers.business_data_models import BusinessDataReport


def classify(*bodies):
    source, args = setup([capture_entry(body=json.dumps(body)) for body in bodies])
    return bc.analyze_business_data(source, **args)


@pytest.mark.parametrize(
    "body,category",
    [
        ({"amount": 0, "currency": "USD"}, "monetary"),
        ({"total_amount": 2.5, "currency": "EUR"}, "monetary"),
        ({"quantity": 0, "unit": "kg"}, "quantity"),
        ({"count": 3, "unit": "items"}, "quantity"),
        ({"state": "new", "revision": 0}, "lifecycle"),
        ({"status": "closed", "version": 1}, "lifecycle"),
        ({"start_date": "x", "end_date": "y"}, "temporal"),
        ({"starts_at": "x", "ends_at": "y"}, "temporal"),
    ],
)
def test_compatible_pairs_only(body, category):
    report = classify(body)
    (obs,) = report.observations
    assert obs.category == category
    assert obs.field_ordinals == (0, 1)
    assert obs.state == "REVIEW_ONLY"
    assert obs.basis == "compatible_named_field_pair_only"
    assert not report.sensitivity_verified
    assert not report.authorization_verified
    assert not report.evidence_provenance_verified
    assert not report.finding_created and not report.dispatch_enabled
    assert report.matched_rows == report.assessed_rows == 1
    assert not report.incomplete


@pytest.mark.parametrize(
    "body",
    [
        {"amount": 1},
        {"amount": True, "currency": "USD"},
        {"amount": "1", "currency": "USD"},
        {"amount": 1, "currency": ""},
        {"amount": 1, "currency": None},
        {"amount": 1, "currency": ["USD"]},
        {"Amount": 1, "currency": "USD"},
        {"net_amount": 1, "currency": "USD"},
        {"data": {"amount": 1, "currency": "USD"}},
        {"status": "ok", "version": "1"},
        {"count": 1.5, "unit": "x"},
    ],
)
def test_missing_or_incompatible_fields_do_not_match(body):
    report = classify(body)
    assert not report.observations
    assert report.no_match_rows == 1


def test_same_category_pairs_merge_ordinals():
    report = classify({"amount": 1, "currency": "USD", "total_amount": 2})
    assert report.observations[0].field_ordinals == (0, 1, 2)


def test_multiple_categories_abstain():
    report = classify({"amount": 1, "currency": "USD", "quantity": 1, "unit": "kg"})
    assert not report.observations
    assert report.ambiguous_rows == 1 and report.incomplete


def test_rows_not_joined_across_exchanges():
    report = classify({"amount": 1}, {"currency": "USD"})
    assert report.no_match_rows == 2 and not report.observations


def test_bound_preserves_accounting(monkeypatch):
    monkeypatch.setattr(bc, "MAX_OBSERVATIONS", 1)
    report = classify(
        {"amount": 1, "currency": "USD"}, {"amount": 2, "currency": "USD"}
    )
    assert len(report.observations) == report.omitted_observations == 1
    assert report.matched_rows == 2 and report.incomplete


def test_report_validation():
    report = classify({"amount": 1, "currency": "USD"})
    for changes in (
        {"matched_rows": 0},
        {"incomplete": True},
        {"sensitivity_verified": True},
        {"dispatch_enabled": 0},
        {"observations": ()},
    ):
        with pytest.raises(ValidationError):
            BusinessDataReport(**(dict(report) | changes))


def test_exact_provenance_and_private_output(monkeypatch):
    source, args = setup(
        [
            capture_entry(
                body='{"amount":987654321,"currency":"PRIVATE_CURRENCY_MARKER"}'
            )
        ]
    )
    before = source.case.model_dump()

    def forbidden(*a, **kw):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    report = bc.analyze_business_data(source, **args)
    assert report == bc.analyze_business_data(source, **args)
    obs = report.observations[0]
    assert obs.occurrence_id == source.exchanges[0].occurrence_id
    assert (obs.request_message_id, obs.response_message_id) == tuple(
        m.core.id for m in source.exchanges[0].messages
    )
    assert source.case.model_dump() == before
    output = report.model_dump_json() + repr(report)
    for private in ('"amount"', '"currency"', "PRIVATE_CURRENCY_MARKER"):
        assert private not in output
