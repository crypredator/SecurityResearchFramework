"""Synthetic tests of local Python source structure, without execution."""

import json

import pytest

from srf.integrations import python_source_summary as source
from srf.integrations.artifact_integrity import ArtifactKind


def test_nested_declarations_and_annotations():
    payload = b'''
class Example:
    """Example class."""
    def method(self) -> int:
        """Example method."""
        return 1
async def worker():
    def inner() -> None:
        pass
    return inner
'''
    result = source.summarize_python_source(payload)
    assert result.receipt.kind is ArtifactKind.SOURCE
    assert result.receipt.matches(payload)
    assert result.function_count == 3
    assert result.async_function_count == 1
    assert result.class_count == 1
    assert result.documented_functions == 1
    assert result.annotated_returns == 2
    assert result.documented_classes == 1


def test_never_executes_module():
    payload = b'raise RuntimeError("synthetic-private-value")'
    result = source.summarize_python_source(payload)
    assert result.function_count == 0
    assert "synthetic-private" not in json.dumps(source.summary_result(result))


def test_projection_has_no_source_names_or_digest():
    result = source.summarize_python_source(b"def private_example(): pass")
    encoded = json.dumps(source.summary_result(result))
    assert "private_example" not in encoded
    assert result.receipt.sha256_hex not in encoded
    assert "receipt" not in source.summary_result(result)


@pytest.mark.parametrize(
    "payload", [b"", b"\xff", b"def broken(", b"\x00", None, "pass"]
)
def test_invalid_input(payload):
    with pytest.raises(source.SourceSummaryError) as caught:
        source.summarize_python_source(payload)
    assert caught.value.__context__ is None


def test_input_size_budget():
    with pytest.raises(source.SourceSummaryError):
        source.summarize_python_source(b" " * (source.MAX_SOURCE_BYTES + 1))


def test_node_budget(monkeypatch):
    monkeypatch.setattr(source, "MAX_NODES", 2)
    with pytest.raises(source.SourceSummaryError, match="node budget"):
        source.summarize_python_source(b"a = 1")


def test_comment_only_source():
    result = source.summarize_python_source(b"# Example")
    assert result.ast_nodes == 1
    assert result.function_count == result.class_count == 0


def test_wrong_summary_type():
    with pytest.raises(source.SourceSummaryError):
        source.summary_result({})
