"""Synthetic tests for explicit local TOML declaration comparisons."""

import json

import pytest

from srf.integrations import config_contract_review as review
from srf.integrations.artifact_integrity import ArtifactKind


def contract(*items):
    return json.dumps(
        [{"path": path, "equals": expected} for path, expected in items]
    ).encode()


def test_statuses_and_exact_receipts():
    config = b'[project]\nname="example"\ncount=3\nready=true\n'
    expected = contract(
        (["project", "name"], "example"),
        (["project", "count"], 4),
        (["project", "ready"], 1),
        (["project", "absent"], False),
        (["project", "name", "nested"], "x"),
    )
    result = review.review_config_contract(config, expected)
    assert result.config_receipt.kind is ArtifactKind.CONFIGURATION
    assert result.config_receipt.matches(config)
    assert result.contract_receipt.matches(expected)
    assert [entry.status for entry in result.entries] == list(review.ConfigStatus)
    assert [entry.requirement_index for entry in result.entries] == list(range(5))


@pytest.mark.parametrize(
    ("text", "expected", "status"),
    [
        ("v=true", True, review.ConfigStatus.MATCH),
        ("v=1", True, review.ConfigStatus.TYPE_MISMATCH),
        ("v=true", 1, review.ConfigStatus.TYPE_MISMATCH),
        ("v=1.0", 1, review.ConfigStatus.TYPE_MISMATCH),
        ("v=1", 1, review.ConfigStatus.MATCH),
        ("v=false", True, review.ConfigStatus.VALUE_MISMATCH),
        ('v="1"', 1, review.ConfigStatus.TYPE_MISMATCH),
        ('v=""', "", review.ConfigStatus.MATCH),
        ("v=[]", "", review.ConfigStatus.TYPE_MISMATCH),
        ("v=2026-01-01", "2026-01-01", review.ConfigStatus.TYPE_MISMATCH),
    ],
)
def test_exact_scalar_types(text, expected, status):
    result = review.review_config_contract(text.encode(), contract((["v"], expected)))
    assert result.entries[0].status is status


def test_literal_dotted_key_is_not_nested_key():
    result = review.review_config_contract(
        b'"a.b" = "x"\n[a]\nb="y"',
        contract((["a.b"], "x"), (["a", "b"], "y")),
    )
    assert all(entry.status is review.ConfigStatus.MATCH for entry in result.entries)


def test_no_array_index_traversal():
    result = review.review_config_contract(
        b"[[items]]\nvalue=1", contract((["items", "0", "value"], 1))
    )
    assert result.entries[0].status is review.ConfigStatus.PATH_BLOCKED


def test_projection_excludes_values_paths_and_digests():
    config = b'synthetic_private_key="synthetic-private-value"'
    result = review.review_config_contract(
        config, contract((["synthetic_private_key"], "synthetic-private-value"))
    )
    encoded = json.dumps(review.config_result(result))
    for value in (
        "synthetic_private_key",
        "synthetic-private-value",
        result.config_receipt.sha256_hex,
        result.contract_receipt.sha256_hex,
    ):
        assert value not in encoded
        assert value not in repr(result)
    assert review.config_result(result)["counts"]["match"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b"[",
        b"{}",
        b"[null]",
        b"[{}]",
        b'[{"path":["a"],"equals":1,"extra":2}]',
        b'[{"path":["a"],"equals":1,"equals":2}]',
        contract(([], 1)),
        contract(("a", 1)),
        contract(([1], 1)),
        contract(([""], 1)),
        contract((["a\n"], 1)),
        contract((["a" * 129], 1)),
        contract((["é"], 1)),
        contract((["a"] * 9, 1)),
        contract((["a"], 1), (["a"], 2)),
        contract((["a"], None)),
        contract((["a"], 1.0)),
        contract((["a"], [])),
        contract((["a"], 2**63)),
        contract((["a"], -(2**63) - 1)),
        contract((["a"], "x" * 1025)),
        b'[{"path":["a"],"equals":"\\ud800"}]',
        b"[" * 1500 + b"]" * 1500,
    ],
)
def test_invalid_contract(payload):
    with pytest.raises(review.ConfigReviewError) as caught:
        review.review_config_contract(b"v=1", payload)
    assert caught.value.__context__ is None


@pytest.mark.parametrize("payload", [b"", b"\xff", b"[", b"v=1\nv=2", None, "v=1"])
def test_invalid_config(payload):
    with pytest.raises(review.ConfigReviewError) as caught:
        review.review_config_contract(payload, contract())
    assert caught.value.__context__ is None


def test_budgets(monkeypatch):
    with pytest.raises(review.ConfigReviewError):
        review.review_config_contract(b" " * (review.MAX_CONFIG_BYTES + 1), contract())
    with pytest.raises(review.ConfigReviewError):
        review.review_config_contract(b"v=1", b" " * (review.MAX_CONTRACT_BYTES + 1))
    monkeypatch.setattr(review, "MAX_REQUIREMENTS", 1)
    with pytest.raises(review.ConfigReviewError):
        review.review_config_contract(b"v=1", contract((["a"], 1), (["b"], 1)))


def test_empty_contract_and_wrong_projection():
    result = review.review_config_contract(b"# comment", contract())
    assert result.entries == ()
    assert all(count == 0 for count in review.config_result(result)["counts"].values())
    with pytest.raises(review.ConfigReviewError):
        review.config_result({})
