"""Synthetic tests for explicit local declaration contracts."""

import json

import pytest

from srf.integrations import python_contract_review as review
from srf.integrations.artifact_integrity import ArtifactKind


def requirement(name="example", kind="function", docstring=False, annotation=False):
    return {
        "name": name,
        "kind": kind,
        "docstring": docstring,
        "return_annotation": annotation,
    }


def contract(*items):
    return json.dumps(items).encode()


def test_match_and_receipts():
    source = b'def example() -> int:\n    """Documentation."""\n    return 1\n'
    expected = contract(requirement(docstring=True, annotation=True))
    result = review.review_source_contract(source, expected)
    assert result.source_receipt.kind is ArtifactKind.SOURCE
    assert result.source_receipt.matches(source)
    assert result.contract_receipt.kind is ArtifactKind.CONFIGURATION
    assert result.contract_receipt.matches(expected)
    assert result.entries[0].status is review.ContractStatus.MATCH
    assert result.entries[0].reasons == ()


def test_multiple_mismatch_reasons():
    result = review.review_source_contract(
        b"async def example(): pass",
        contract(requirement(docstring=True, annotation=True)),
    )
    assert result.entries[0].status is review.ContractStatus.MISMATCH
    assert result.entries[0].reasons == (
        "kind_mismatch",
        "docstring_missing",
        "return_annotation_missing",
    )


@pytest.mark.parametrize(
    "source",
    [
        b"if True:\n    def example(): pass",
        b"class Wrapper:\n    def example(self): pass",
        b"def wrapper():\n    def example(): pass",
        b"from another_module import example",
        b"example = lambda: None",
    ],
)
def test_not_directly_declared(source):
    result = review.review_source_contract(source, contract(requirement()))
    assert result.entries[0].status is review.ContractStatus.NOT_DECLARED


def test_duplicate_declarations_ambiguous():
    result = review.review_source_contract(
        b"def example(): pass\nclass example: pass",
        contract(requirement()),
    )
    assert result.entries[0].status is review.ContractStatus.AMBIGUOUS


def test_async_and_class():
    result = review.review_source_contract(
        b'async def task(): pass\nclass Item:\n    """Doc."""',
        contract(
            requirement("task", "async_function"), requirement("Item", "class", True)
        ),
    )
    assert all(entry.status is review.ContractStatus.MATCH for entry in result.entries)


def test_projection_and_no_execution():
    source = b'raise RuntimeError("private-value")\ndef private_name(): pass'
    result = review.review_source_contract(
        source, contract(requirement("private_name"))
    )
    encoded = json.dumps(review.contract_result(result))
    assert "private_name" not in encoded
    assert "private-value" not in encoded
    assert result.source_receipt.sha256_hex not in encoded
    assert result.contract_receipt.sha256_hex not in encoded
    assert review.contract_result(result)["counts"]["match"] == 1


def test_later_rebinding_not_runtime_claim():
    result = review.review_source_contract(
        b"def example(): pass\nexample = None", contract(requirement())
    )
    assert result.entries[0].status is review.ContractStatus.MATCH
    assert "not a runtime API" in review.contract_result(result)["limitations"]


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b"[] trailing",
        b"{}",
        b"[null]",
        b"[{}]",
        contract(requirement("class")),
        contract(requirement("bad-name")),
        contract(requirement("a" * 129)),
        contract(requirement(kind="unknown")),
        contract(requirement(docstring=1)),
        contract(requirement(annotation="yes")),
        contract(requirement(kind="class", annotation=True)),
        contract(requirement(), requirement()),
        b'[{"name":"a","name":"b","kind":"function","docstring":false,"return_annotation":false}]',
    ],
)
def test_invalid_contract(payload):
    with pytest.raises(review.ContractError) as caught:
        review.review_source_contract(b"pass", payload)
    assert caught.value.__context__ is None


@pytest.mark.parametrize("source", [b"", b"\xff", b"def broken(", None])
def test_invalid_source(source):
    with pytest.raises(review.ContractError) as caught:
        review.review_source_contract(source, contract())
    assert caught.value.__context__ is None


def test_limits(monkeypatch):
    monkeypatch.setattr(review, "MAX_REQUIREMENTS", 1)
    with pytest.raises(review.ContractError):
        review.review_source_contract(
            b"pass", contract(requirement("a"), requirement("b"))
        )
    with pytest.raises(review.ContractError):
        review.review_source_contract(b" " * (review.MAX_SOURCE_BYTES + 1), contract())
    with pytest.raises(review.ContractError):
        review.review_source_contract(b"pass", b" " * (review.MAX_CONTRACT_BYTES + 1))
    monkeypatch.setattr(review, "MAX_NODES", 1)
    with pytest.raises(review.ContractError, match="node budget"):
        review.review_source_contract(b"pass", contract())


def test_empty_contract_and_wrong_projection():
    result = review.review_source_contract(b"pass", contract())
    assert review.contract_result(result)["requirement_count"] == 0
    assert all(
        value == 0 for value in review.contract_result(result)["counts"].values()
    )
    with pytest.raises(review.ContractError):
        review.contract_result({})
