"""Independent checks for the provenance input/output boundary."""

import pytest
from pydantic import ValidationError

from srf.knowledge.provenance_models import (
    MAX_EVIDENCE_IDS,
    EvidenceProvenanceItem,
    ProvenanceQuery,
    ProvenanceReport,
)

D = "a" * 64


def test_query_frozen_and_explicit():
    query = ProvenanceQuery(receipt_id=D, evidence_ids=(D,))
    with pytest.raises(ValidationError):
        query.receipt_id = "b" * 64


@pytest.mark.parametrize("ids", [(), (D, D), ("bad",), [D], (True,)])
def test_bad_query(ids):
    with pytest.raises(ValidationError):
        ProvenanceQuery(receipt_id=D, evidence_ids=ids)


def test_query_bound():
    with pytest.raises(ValidationError):
        ProvenanceQuery(
            receipt_id=D,
            evidence_ids=tuple(f"{i:064x}" for i in range(MAX_EVIDENCE_IDS + 1)),
        )


def test_report_has_no_semantic_or_execution_authority():
    item = EvidenceProvenanceItem(
        evidence_id=D, status="UNRESOLVED", diagnostic="EVIDENCE_NOT_FOUND"
    )
    report = ProvenanceReport(
        case_digest=D,
        receipt_id=D,
        blob_id=D,
        items=(item,),
        blob_integrity_verified=True,
    )
    assert report.blob_integrity_verified is True
    for field in (
        "assertion_truth_verified",
        "authorization_verified",
        "context_verified",
        "finding_created",
        "dispatch_enabled",
    ):
        assert getattr(report, field) is False
        with pytest.raises(ValidationError):
            ProvenanceReport(
                case_digest=D,
                receipt_id=D,
                blob_id=D,
                items=(item,),
                blob_integrity_verified=True,
                **{field: True},
            )


@pytest.mark.parametrize(
    "status,diagnostic,linked",
    [
        ("RAW_LOCATOR_RESOLVED", "RAW_LOCATOR_RESOLVED", False),
        ("SOURCE_BOUND_ONLY", "DERIVED_EVIDENCE", False),
        ("RAW_LOCATOR_RESOLVED", "DERIVED_EVIDENCE", True),
        ("UNRESOLVED", "EVIDENCE_NOT_FOUND", True),
        ("UNRESOLVED", "SELECTOR_NOT_FOUND", False),
    ],
)
def test_inconsistent_item_rejected(status, diagnostic, linked):
    with pytest.raises(ValidationError):
        EvidenceProvenanceItem(
            evidence_id=D,
            occurrence_id=D if linked else None,
            descriptor_digest=D if linked else None,
            status=status,
            diagnostic=diagnostic,
        )


def test_blob_integrity_is_an_explicit_boolean():
    item = EvidenceProvenanceItem(
        evidence_id=D, status="UNRESOLVED", diagnostic="EVIDENCE_NOT_FOUND"
    )
    fields = dict(case_digest=D, receipt_id=D, blob_id=D, items=(item,))
    with pytest.raises(ValidationError):
        ProvenanceReport(**fields)
    for invalid in (False, 1, "true"):
        with pytest.raises(ValidationError):
            ProvenanceReport(**fields, blob_integrity_verified=invalid)


def test_reports_reject_duplicate_and_unordered_ids():
    first = EvidenceProvenanceItem(
        evidence_id="a" * 64, status="UNRESOLVED", diagnostic="EVIDENCE_NOT_FOUND"
    )
    second = first.model_copy(update={"evidence_id": "b" * 64})
    for items in ((first, first), (second, first)):
        with pytest.raises(ValidationError):
            ProvenanceReport(
                case_digest=D,
                receipt_id=D,
                blob_id=D,
                items=items,
                blob_integrity_verified=True,
            )
