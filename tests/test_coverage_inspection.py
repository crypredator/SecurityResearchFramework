"""Synthetic detector completion, applicability, and budget boundaries."""

from collections import Counter

import pytest

from srf.analyzers.sensitive_data import inspect_integer, inspect_name, inspect_text


class Budget:
    def __init__(self, **limits):
        self.used = Counter()
        self.limits = limits

    def charge(self, counter, amount):
        if (
            counter in self.limits
            and self.used[counter] + amount > self.limits[counter]
        ):
            raise ValueError(counter)
        self.used[counter] += amount


@pytest.mark.parametrize(
    "counter",
    [
        "candidate_bytes",
        "detector_invocations",
        "match_enumerations",
        "match_validations",
    ],
)
def test_complete_at_exact_budget_and_interrupt_one_unit_earlier(counter):
    # A card-shaped value that fails Luhn requires validation and final exhaustion.
    value = "4000000000000001"
    observed = Budget()
    assert inspect_text(value, None, observed.charge) is False
    total = observed.used[counter]
    assert total > 0
    assert inspect_text(value, None, Budget(**{counter: total}).charge) is False
    limited = Budget(**{counter: total - 1})
    with pytest.raises(ValueError, match=f"^{counter}$"):
        inspect_text(value, None, limited.charge)
    assert limited.used[counter] < total


def test_last_empty_search_is_charged():
    budget = Budget()
    assert inspect_text("pending", None, budget.charge) is False
    assert budget.used["match_enumerations"] == budget.used["detector_invocations"]
    assert budget.used["candidate_bytes"] == 7 * budget.used["detector_invocations"]


def test_only_first_positive_requires_work():
    value = "user@synthetic.invalid user2@synthetic.invalid"
    budget = Budget()
    assert inspect_text(value, None, budget.charge)
    assert inspect_text(value, None, Budget(**budget.used).charge)


def test_partial_local_inspection_cannot_erase_an_independent_positive():
    marker = "-----BEGIN " + "PRIVATE KEY-----"
    with pytest.raises(ValueError, match="^inspection_incomplete$"):
        inspect_text(marker, None, Budget().charge)
    assert inspect_text(marker + " user@synthetic.invalid", None, Budget().charge)


@pytest.mark.parametrize("name", ["apiKey", "ipAddress", "x.user@synthetic.invalid"])
def test_name_examined_with_empty_value(name):
    assert inspect_name(name, Budget().charge)
    assert inspect_text("", name, Budget().charge)


def test_malformed_unicode_exposes_only_fixed_reason():
    with pytest.raises(ValueError, match="^inspection_incomplete$") as exc:
        inspect_text("synthetic\udfff", None, Budget().charge)
    assert exc.value.__context__ is None


@pytest.mark.parametrize("value", [True, False, 2**63, -(2**63) - 1])
def test_integer_projection_requires_exact_signed_int64(value):
    with pytest.raises(ValueError, match="^integer_range$"):
        inspect_integer(value, Budget().charge)


@pytest.mark.parametrize("value", [-(2**63), 0, 17, 2**63 - 1])
def test_signed_integer_plan_runs_only_applicable_card_rule(value):
    budget = Budget()
    assert inspect_integer(value, budget.charge) is False
    assert budget.used["detector_invocations"] == 1
    assert budget.used["candidate_bytes"] >= 20 + len(str(value))


def test_integer_card_match_precedes_repeat_or_final_search():
    budget = Budget(match_enumerations=1, match_validations=1)
    assert inspect_integer(-4111111111111111, budget.charge)
    assert budget.used["match_enumerations"] == budget.used["match_validations"] == 1


def test_no_projection_can_begin_without_int64_scratch_reservation():
    budget = Budget(candidate_bytes=19)
    with pytest.raises(ValueError, match="^candidate_bytes$"):
        inspect_integer(0, budget.charge)
    assert not budget.used
