import hashlib
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from srf.core.models import (
    AnalystAssessment,
    ArtifactBlob,
    Availability,
    Claim,
    Consistency,
    Datum,
    Evidence,
    Finding,
    IdentityAttribute,
    IdentityContext,
    JwtClaim,
    Knowledge,
    Observation,
    ProtocolMessage,
    ReceiptOccurrenceLink,
    SourceRecordOccurrence,
    Timing,
    diagnostic,
    diagnostic_json,
)
from srf.core.validation import ResearchCase


def extend(case, **fields):
    return ResearchCase(**(dict(case) | fields))


@pytest.fixture
def material():
    case, receipt = ResearchCase(case="demo").register(
        b"synthetic exchange", "fixture", "first"
    )
    case, row = case.record_occurrence(receipt.id, "entry-v1", 0)
    msg = ProtocolMessage(
        occurrence_ids=(row.id,),
        protocol="HTTP",
        direction="response",
        exchange="x",
        position=0,
    )
    evidence = Evidence(
        occurrence_id=row.id, selector="entry/response", representation="raw"
    )
    return extend(case, messages=(msg,), evidence=(evidence,))


def observed(value):
    return Datum(knowledge=Knowledge.OBSERVED, value=value)


def observation(case, aspect, datum, subject="response"):
    return Observation(
        subject=subject,
        aspect=aspect,
        datum=datum,
        message_ids=(case.messages[0].id,),
        evidence_ids=(case.evidence[0].id,),
    )


@pytest.mark.parametrize(
    ("status", "aspect", "value", "unknown_aspect"),
    [
        (200, "form", "login", "authentication"),
        (403, "json:/profile/display", "synthetic", "disclosure_policy"),
        (200, "json:/success", False, "committed"),
        (403, "page_marker", "edge challenge", "origin_decision"),
        (302, "Location", "/login", "followed"),
    ],
)
def test_independent_http_results(material, status, aspect, value, unknown_aspect):
    facts = (
        observation(material, "http.status", observed(status)),
        observation(material, aspect, observed(value)),
        observation(material, unknown_aspect, Datum()),
    )
    case = extend(material, observations=facts)
    assert case.observations[1].datum.value == value
    assert type(case.observations[1].datum.value) is type(value)
    assert case.observations[2].datum.knowledge == Knowledge.UNKNOWN
    assert case.observations[2].datum.value is None
    assert not case.findings


def test_body_availability(material):
    for state in (
        Availability.ABSENT,
        Availability.UNAVAILABLE,
        Availability.PARSE_ERROR,
    ):
        fact = observation(material, "body.result", Datum(availability=state))
        assert (
            extend(material, observations=(fact,)).observations[0].datum.value is None
        )
    partial = Datum(
        knowledge=Knowledge.OBSERVED, value=False, availability=Availability.TRUNCATED
    )
    facts = (
        observation(material, "visible", partial),
        observation(material, "effect", Datum()),
    )
    assert extend(material, observations=facts).observations[0].datum.value is False


def test_event_identity():
    original = ResearchCase(case="demo")
    case, first = original.register(b"same", "fixture", "A")
    replay, same = case.register(b"same", "fixture", "A")
    assert replay is case and same is first
    assert first.blob_id == hashlib.sha256(b"same").hexdigest()

    def occurrence(receipt, position):
        return SourceRecordOccurrence(
            case=receipt.case,
            blob_id=receipt.blob_id,
            locator_profile="entry-v1",
            position=position,
        )

    assert occurrence(first, 0).id == occurrence(same, 0).id
    assert occurrence(first, 0).id != occurrence(first, 1).id
    independent, other = case.register(b"same", "fixture")
    assert len(independent.blobs) == 1 and len(independent.receipts) == 2
    assert occurrence(other, 0).id == occurrence(first, 0).id
    with pytest.raises(ValueError):
        case.register(b"different", "fixture", "A")


def test_graphql_partial_results(material):
    facts = (
        observation(material, "data", observed("visible"), "batch/0/user/name"),
        observation(material, "error", observed("denied"), "batch/1/order"),
    )
    case = extend(material, observations=facts)
    assert len({f.subject for f in case.observations}) == 2
    assert facts[0].message_ids == facts[1].message_ids


@pytest.mark.parametrize("protocol", ["WebSocket", "gRPC"])
def test_stream_messages(material, protocol):
    messages = tuple(
        ProtocolMessage(
            protocol=protocol,
            exchange="x",
            stream="s",
            direction="inbound",
            position=i,
            occurrence_ids=(material.occurrences[0].id,),
        )
        for i in range(2)
    )
    case = extend(material, messages=messages)
    assert messages[0].id != messages[1].id
    assert [msg.position for msg in case.messages] == [0, 1]


def test_multiple_identity_contexts(material):
    evidence_ids = (material.evidence[0].id,)
    actor = IdentityAttribute(datum=observed("alice"), evidence_ids=evidence_ids)
    service = IdentityAttribute(datum=observed("worker"), evidence_ids=evidence_ids)
    jwt = JwtClaim(name="role", datum=observed("admin"), evidence_ids=evidence_ids)
    a = IdentityContext(
        initiating_subject=actor, effective_subject=service, jwt_claims=(jwt,)
    )
    b = IdentityContext(service_account=service)
    obs = observation(material, "action", observed("read"))
    obs = Observation(**(dict(obs) | {"context_ids": (a.id, b.id)}))
    case = extend(material, contexts=(a, b), observations=(obs,))
    assert case.contexts[0].role.datum.knowledge == Knowledge.UNKNOWN
    assert a.initiating_subject != a.effective_subject


def test_unknown_role_and_owner():
    context = IdentityContext()
    for attr in (context.role, context.resource_owner):
        assert attr.datum.knowledge == Knowledge.UNKNOWN and attr.datum.value is None
    with pytest.raises(ValidationError):
        Datum(value=False)
    with pytest.raises(ValidationError):
        Datum(knowledge=Knowledge.OBSERVED)


def test_validation_and_safe_display(material):
    for identifier in ("", "xyz", "a" * 63):
        with pytest.raises(ValidationError):
            ArtifactBlob(id=identifier, size=0)
    with pytest.raises(ValidationError):
        Datum(unexpected=True)
    with pytest.raises(ValidationError):
        material.receipts[0].case = "other"
    secret = observed("synthetic-private-value")
    assert "synthetic-private-value" not in str(secret) + repr(secret)
    with pytest.raises(ValidationError):
        extend(material, occurrences=())
    with pytest.raises(ValidationError):
        observation(material, " ", secret)


def test_temporal_constraints():
    now = datetime.now(UTC)
    with pytest.raises(ValidationError):
        Timing(
            request_started_at=now,
            request_completed_at=now - timedelta(seconds=1),
            timestamp_source="clock",
            timestamp_precision="ms",
        )
    with pytest.raises(ValidationError):
        IdentityAttribute(valid_from=now, valid_until=now - timedelta(seconds=1))


def test_conflicting_evidence_and_analyst_decision(material):
    primary = material.evidence[0]
    other = Evidence(
        occurrence_id=primary.occurrence_id, selector="/other", representation="raw"
    )
    fact = observation(material, "status", observed(403))
    claim = Claim(
        subject="operation",
        statement="access outcome is disputed",
        result=Datum(consistency=Consistency.CONFLICTING),
        evidence_ids=(primary.id,),
        opposing_evidence_ids=(other.id,),
        observation_ids=(fact.id,),
    )
    case = extend(
        material, observations=(fact,), evidence=(primary, other), claims=(claim,)
    )
    with pytest.raises(ValidationError):
        extend(case, evidence=(primary,))
    with pytest.raises(ValidationError):
        Finding(status="Confirmed Vulnerability", claim_ids=(claim.id,))
    assessment = AnalystAssessment(
        analyst="reviewer",
        at=datetime.now(UTC),
        claim_ids=(claim.id,),
        rationale="review",
        policy="fixture ACL",
        impact="disclosure",
        decision="inconclusive",
    )
    finding = Finding(
        status="Confirmed Vulnerability",
        assessment_id=assessment.id,
        claim_ids=(claim.id,),
    )
    with pytest.raises(ValidationError):
        extend(case, assessments=(assessment,), findings=(finding,))
    confirmed = AnalystAssessment(
        **(
            dict(assessment)
            | {
                "decision": "confirmed",
                "rationale": "reviewer resolved conflicting sources",
            }
        )
    )
    assert extend(case, assessments=(confirmed,), findings=(finding,)).findings == (
        finding,
    )


def test_core_starts_offline():
    program = """
import sys
def deny_external(event, args):
    if event.startswith(('socket.', 'subprocess.', 'sqlite3.')) or event == 'os.system':
        raise RuntimeError(event)
sys.addaudithook(deny_external)
from srf.core.validation import ResearchCase
case, receipt = ResearchCase(case='offline').register(b'synthetic', 'fixture', 'one')
assert case.blobs[0].id == receipt.blob_id
"""
    subprocess.run([sys.executable, "-I", "-B", "-c", program], check=True)


def test_provenance_boundaries(material):
    case, receipt = material.register(b"second source", "fixture")
    case, row = case.record_occurrence(receipt.id, "entry-v1", 0)
    item = Evidence(occurrence_id=row.id, selector="/policy", representation="raw")
    msg = ProtocolMessage(
        **(dict(material.messages[0]) | {"occurrence_ids": (row.id,)})
    )
    case = extend(
        case,
        messages=(*case.messages, msg),
        evidence=(*case.evidence, item),
    )
    fact = observation(case, "status", observed(403))
    mixed = dict(fact) | {"evidence_ids": (*fact.evidence_ids, item.id)}
    with pytest.raises(ValidationError, match="undeclared source"):
        extend(case, observations=(Observation(**mixed),))
    with pytest.raises(ValidationError, match="lacks evidence"):
        extend(
            case,
            observations=(Observation(**(dict(fact) | {"evidence_ids": (item.id,)})),),
        )
    for link in (
        {"additional_occurrence_ids": (row.id,)},
        {"message_ids": (*fact.message_ids, msg.id)},
    ):
        linked = Observation(**(mixed | link))
        assert extend(case, observations=(linked,)).observations == (linked,)
    claim = Claim(
        statement="policy",
        subject="request",
        result=Datum(),
        observation_ids=(fact.id,),
        evidence_ids=(item.id,),
    )
    with pytest.raises(ValidationError, match="outside observation provenance"):
        extend(case, observations=(fact,), claims=(claim,))


@pytest.mark.parametrize(
    ("position", "expected"),
    [
        (0, "7d88148e400656c6f60d85c79eaad07d5a2bea81695a5549b7eca8c666f89c8f"),
        (1, "5740f32871d2e47177062821ad76d1960f1014c07a51abafb28d9244a3e120cd"),
    ],
)
def test_message_identity_vector(position, expected):
    args = dict(
        occurrence_ids=("a" * 64,),
        protocol="HTTP",
        direction="unknown",
        exchange="x",
        position=position,
    )
    assert ProtocolMessage(**args).id == expected
    assert (
        ProtocolMessage(**(args | {"direction": "response", "exchange": "new"})).id
        == expected
    )


def test_registration_key_contract():
    case, receipt = ResearchCase(case="demo").register(b"x", "fixture", "key")
    assert case.register(b"x", " fixture ", "key")[1] is receipt
    for raw, source in ((b"y", "fixture"), (b"x", "different")):
        with pytest.raises(ValueError, match="already bound"):
            case.register(raw, source, "key")
    keys = [receipt.id]
    for key in ("other", None, None):
        case, independent = case.register(b"x", "fixture", key)
        keys.append(independent.id)
    assert len(set(keys)) == 4 and len(case.blobs) == 1


def test_shared_occurrence_history(material):
    case, second = material.register(b"synthetic exchange", "fixture", "second")
    case, row = case.record_occurrence(second.id, "entry-v1", 0)
    assert case.record_occurrence(second.id, "entry-v1", 0)[0] is case
    assert case.occurrences == (row,)
    links = case.receipt_occurrence_links
    assert len({link.id for link in links}) == 2
    assert {link.receipt_id for link in links} == {r.id for r in case.receipts}
    assert all(
        link.occurrence_id == case.evidence[0].occurrence_id == row.id for link in links
    )
    msg = ProtocolMessage(**(dict(case.messages[0]) | {"occurrence_ids": (row.id,)}))
    assert msg.id == material.messages[0].id


def test_occurrence_v2_vector():
    fields = dict(case="demo", blob_id="a" * 64, locator_profile="entry-v1", position=0)
    row = SourceRecordOccurrence(**fields)
    assert row.id == "a7255e77ff83dd26f65dcb87919724625af1de5ef6bab16c8213438657189d60"
    for update in (
        {"case": "other"},
        {"blob_id": "b" * 64},
        {"position": 1},
        {"locator_profile": "entry-v2"},
    ):
        assert SourceRecordOccurrence(**(fields | update)).id != row.id


def test_invalid_receipt_links(material):
    row = material.occurrences[0]
    case, receipt = material.register(b"unrelated", "fixture")
    mismatch = ReceiptOccurrenceLink(receipt_id=receipt.id, occurrence_id=row.id)
    with pytest.raises(ValidationError, match="different blobs"):
        extend(
            case, receipt_occurrence_links=(*case.receipt_occurrence_links, mismatch)
        )
    foreign = SourceRecordOccurrence(**(dict(row) | {"case": "foreign"}))
    foreign_link = ReceiptOccurrenceLink(
        receipt_id=material.receipts[0].id, occurrence_id=foreign.id
    )
    with pytest.raises(ValidationError, match="another case"):
        extend(
            case,
            occurrences=(*case.occurrences, foreign),
            receipt_occurrence_links=(*case.receipt_occurrence_links, foreign_link),
        )
    with pytest.raises(ValidationError, match="lacks receipt"):
        extend(case, receipt_occurrence_links=())
    with pytest.raises(ValidationError, match="duplicate identity"):
        extend(case, receipt_occurrence_links=case.receipt_occurrence_links * 2)


def test_independent_datum_defaults():
    assert Datum().availability == Availability.UNASSESSED
    assert Datum(availability=Availability.PRESENT).knowledge == Knowledge.UNKNOWN
    datum = Datum(
        knowledge=Knowledge.OBSERVED,
        value=False,
        availability=Availability.TRUNCATED,
        consistency=Consistency.CONFLICTING,
    )
    assert datum.value is False and datum.consistency == Consistency.CONFLICTING


@pytest.mark.parametrize(
    "marker", ["jwt.example.sig", "Cookie=demo", "api-key-demo", "pii@demo"]
)
def test_diagnostic_boundary(marker):
    datum = observed(marker)
    assert marker in datum.model_dump_json() and datum.model_dump()["value"] == marker
    assert marker not in repr(datum) + str(datum) + diagnostic_json(datum)
    with pytest.raises(ValidationError) as error:
        Datum(**{marker: marker})
    assert diagnostic(error.value) == {"kind": "validation_error", "count": 1}
    assert marker not in diagnostic_json(error.value)


@pytest.mark.parametrize("invalid", [-1.0, float("nan"), float("inf")])
def test_uncertainty_seconds(invalid):
    with pytest.raises(ValidationError):
        Timing(
            timestamp_source="clock",
            timestamp_precision="ms",
            uncertainty_seconds=invalid,
        )
