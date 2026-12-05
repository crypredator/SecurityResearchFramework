"""Synthetic, closed-vocabulary invariant configuration cases."""

import pytest

from srf.analyzers import _invariant_profiles as ip
from srf.analyzers.source_coverage import PrivacyPolicyV1, SourceMapping
from srf.analyzers.workflow_correlation import WorkflowCorrelationProfile


def transition(**changes):
    data = dict(
        rule_id=1,
        collection="orders",
        operation="update_candidate",
        before_ref=0,
        after_ref=1,
        tenant_independent=True,
        pairs=(("pending", "approved"),),
    )
    return ip.AllowedTransition(**(data | changes))


def configs(*names):
    return WorkflowCorrelationProfile(), PrivacyPolicyV1(
        mappings=tuple(
            SourceMapping(
                name=n,
                kind="response_json_member",
                operand="string",
                usage="state_comparison",
            )
            for n in names
        )
    )


def test_rule_configuration_changes_identity_with_same_rule_id_and_version():
    workflow, policy = configs("state", "status")
    one = ip.InvariantProfile(rules=(transition(),))
    two = ip.InvariantProfile(rules=(transition(pairs=(("approved", "pending"),)),))
    assert ip.semantic_id(one, workflow, policy) != ip.semantic_id(
        two, workflow, policy
    )
    assert ip.semantic_id(one, workflow, policy) != ip.semantic_id(
        one, *configs("status", "state")
    )


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError):
        ip.InvariantProfile(rules=(transition(), transition()))


@pytest.mark.parametrize(
    "names", [("state", "private-synthetic-marker"), ("state", "state")]
)
def test_unsafe_or_ambiguous_mappings_rejected_without_echo(names):
    with pytest.raises(ValueError) as err:
        ip.semantic_id(ip.InvariantProfile(rules=(transition(),)), *configs(*names))
    assert "private-synthetic-marker" not in repr(err.value)


@pytest.mark.parametrize(
    "extra",
    [
        {"after_ref": 0},
        {"before_ref": True},
        {"rule_id": 0.5},
        {"pairs": (("private-synthetic-marker", "approved"),)},
        {"execute": "code"},
    ],
)
def test_rejects_malformed_transition(extra):
    with pytest.raises(ValueError):
        transition(**extra)
