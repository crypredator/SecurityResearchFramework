"""Review lead model checks independent of algorithm implementation."""

import pytest
from pydantic import ValidationError

from srf.analyzers.review_lead_models import ReviewLead, questions_for

D = "a" * 64


def valid():
    return dict(
        id=D,
        kind="response_consistency_review",
        detail="not_available",
        occurrence_ids=(D,),
        anchor_signal_ids=(D,),
        omitted_related=0,
        open_questions=questions_for("response_consistency_review"),
    )


@pytest.mark.parametrize(
    "updates",
    [
        {"kind": "state_response_review"},
        {"detail": "credential"},
        {"related_signal_ids": (D,)},
        {"anchor_signal_ids": (D, D)},
        {"open_questions": questions_for("sensitive_delivery_review")},
        {"assessment": "CONFIRMED"},
        {"rule_applicability": "APPLICABLE"},
    ],
)
def test_review_only_and_consistent_fields(updates):
    with pytest.raises(ValidationError):
        ReviewLead(**(valid() | updates))


def test_review_lead_carries_questions_not_findings():
    lead = ReviewLead(**valid())
    assert lead.assessment == "UNASSESSED"
    assert lead.rule_applicability == "UNKNOWN"
    assert "counterevidence_and_capture_coverage" in lead.open_questions
