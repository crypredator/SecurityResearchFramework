"""Offline structural review of explicitly supplied own-project Python source."""

import ast
from dataclasses import dataclass

from .artifact_integrity import ArtifactKind, ArtifactReceipt, record_artifact

MAX_SOURCE_BYTES = 256 * 1024
MAX_NODES = 30_000


class SourceSummaryError(ValueError):
    """Fixed-message source input error."""


@dataclass(frozen=True, slots=True, repr=False)
class SourceSummary:
    receipt: ArtifactReceipt
    ast_nodes: int
    function_count: int
    async_function_count: int
    class_count: int
    documented_functions: int
    annotated_returns: int
    documented_classes: int


def summarize_python_source(payload: bytes) -> SourceSummary:
    """Parse UTF-8 Python syntax without importing or executing the source."""
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_SOURCE_BYTES:
        raise SourceSummaryError("invalid source payload")
    try:
        tree = ast.parse(payload.decode("utf-8"), filename="<local-source>")
    except (ValueError, SyntaxError, RecursionError):
        pass
    else:
        count = functions = async_functions = classes = 0
        documented = returns = documented_classes = 0
        for node in ast.walk(tree):
            count += 1
            if count > MAX_NODES:
                raise SourceSummaryError("source node budget exceeded")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions += 1
                async_functions += isinstance(node, ast.AsyncFunctionDef)
                documented += ast.get_docstring(node, clean=False) is not None
                returns += node.returns is not None
            elif isinstance(node, ast.ClassDef):
                classes += 1
                documented_classes += ast.get_docstring(node, clean=False) is not None
        return SourceSummary(
            record_artifact(
                payload, kind=ArtifactKind.SOURCE, max_bytes=MAX_SOURCE_BYTES
            ),
            count,
            functions,
            async_functions,
            classes,
            documented,
            returns,
            documented_classes,
        )
    raise SourceSummaryError("invalid Python source syntax") from None


def summary_result(summary: SourceSummary) -> dict:
    """Return local counts only, without names, source text or receipt digest."""
    if type(summary) is not SourceSummary:
        raise SourceSummaryError("invalid source summary")
    return {
        "schema_version": 1,
        "scope": "caller_supplied_local_python_source",
        "ast_nodes": summary.ast_nodes,
        "function_count": summary.function_count,
        "async_function_count": summary.async_function_count,
        "class_count": summary.class_count,
        "documented_functions": summary.documented_functions,
        "annotated_returns": summary.annotated_returns,
        "documented_classes": summary.documented_classes,
        "limitations": "Syntax only; not runtime behavior or security verdict.",
    }
