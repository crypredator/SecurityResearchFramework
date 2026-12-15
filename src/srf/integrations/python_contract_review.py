"""Review explicit top-level declaration contracts in own-project Python source."""

import ast
import json
import keyword
from dataclasses import dataclass
from enum import StrEnum

from .artifact_integrity import ArtifactKind, ArtifactReceipt, record_artifact
from .python_source_summary import MAX_NODES, MAX_SOURCE_BYTES

MAX_CONTRACT_BYTES = 64 * 1024
MAX_REQUIREMENTS = 256


class ContractError(ValueError):
    """Fixed-message local input error."""


class DeclarationKind(StrEnum):
    FUNCTION = "function"
    ASYNC_FUNCTION = "async_function"
    CLASS = "class"


class ContractStatus(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    NOT_DECLARED = "not_declared"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True, slots=True, repr=False)
class Requirement:
    name: str
    kind: DeclarationKind
    docstring: bool
    return_annotation: bool


@dataclass(frozen=True, slots=True, repr=False)
class DeclarationReview:
    requirement: Requirement
    status: ContractStatus
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True, repr=False)
class ContractReview:
    source_receipt: ArtifactReceipt
    contract_receipt: ArtifactReceipt
    entries: tuple[DeclarationReview, ...]


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("duplicate contract field")
        result[key] = value
    return result


def _parse_contract(payload: bytes) -> tuple[Requirement, ...]:
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_CONTRACT_BYTES:
        raise ContractError("invalid contract payload")
    try:
        values = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if type(values) is not list or len(values) > MAX_REQUIREMENTS:
            raise ContractError("invalid contract list")
        requirements = []
        seen = set()
        for value in values:
            if type(value) is not dict or set(value) != {
                "name",
                "kind",
                "docstring",
                "return_annotation",
            }:
                raise ContractError("invalid declaration requirement")
            name = value["name"]
            if (
                type(name) is not str
                or not 1 <= len(name) <= 128
                or not name.isascii()
                or not name.isidentifier()
                or keyword.iskeyword(name)
                or name in seen
            ):
                raise ContractError("invalid or duplicate declaration name")
            kind = DeclarationKind(value["kind"])
            docstring = value["docstring"]
            annotation = value["return_annotation"]
            if type(docstring) is not bool or type(annotation) is not bool:
                raise ContractError("invalid declaration flags")
            if kind is DeclarationKind.CLASS and annotation:
                raise ContractError("class return annotation unsupported")
            seen.add(name)
            requirements.append(Requirement(name, kind, docstring, annotation))
        return tuple(requirements)
    except ContractError:
        raise
    except (ValueError, TypeError, RecursionError):
        pass
    raise ContractError("invalid contract JSON") from None


def _parse_source(payload: bytes) -> ast.Module:
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_SOURCE_BYTES:
        raise ContractError("invalid source payload")
    try:
        tree = ast.parse(payload.decode("utf-8"), filename="<local-source>")
    except (ValueError, SyntaxError, RecursionError):
        pass
    else:
        for index, _ in enumerate(ast.walk(tree), start=1):
            if index > MAX_NODES:
                raise ContractError("source node budget exceeded")
        return tree
    raise ContractError("invalid Python source syntax") from None


_KINDS = {
    ast.FunctionDef: DeclarationKind.FUNCTION,
    ast.AsyncFunctionDef: DeclarationKind.ASYNC_FUNCTION,
    ast.ClassDef: DeclarationKind.CLASS,
}


def review_source_contract(source: bytes, contract: bytes) -> ContractReview:
    """Compare direct module-body syntax, never runtime bindings or behavior."""
    requirements = _parse_contract(contract)
    tree = _parse_source(source)
    declarations = {}
    for node in tree.body:
        if type(node) in _KINDS:
            declarations.setdefault(node.name, []).append(node)

    entries = []
    for requirement in requirements:
        candidates = declarations.get(requirement.name, [])
        if not candidates:
            status = ContractStatus.NOT_DECLARED
            reasons = ("no_direct_declaration",)
        elif len(candidates) != 1:
            status = ContractStatus.AMBIGUOUS
            reasons = ("multiple_direct_declarations",)
        else:
            node = candidates[0]
            missing = []
            if _KINDS[type(node)] is not requirement.kind:
                missing.append("kind_mismatch")
            if requirement.docstring and ast.get_docstring(node, clean=False) is None:
                missing.append("docstring_missing")
            if requirement.return_annotation and getattr(node, "returns", None) is None:
                missing.append("return_annotation_missing")
            reasons = tuple(missing)
            status = ContractStatus.MISMATCH if reasons else ContractStatus.MATCH
        entries.append(DeclarationReview(requirement, status, reasons))
    return ContractReview(
        record_artifact(source, kind=ArtifactKind.SOURCE, max_bytes=MAX_SOURCE_BYTES),
        record_artifact(
            contract, kind=ArtifactKind.CONFIGURATION, max_bytes=MAX_CONTRACT_BYTES
        ),
        tuple(entries),
    )


def contract_result(review: ContractReview) -> dict:
    """Aggregate local results; no identifiers, source text or receipt digests."""
    if type(review) is not ContractReview:
        raise ContractError("invalid contract review")
    counts = dict.fromkeys((status.value for status in ContractStatus), 0)
    for entry in review.entries:
        counts[entry.status.value] += 1
    return {
        "schema_version": 1,
        "scope": "direct_module_body_declarations_only",
        "requirement_count": len(review.entries),
        "counts": counts,
        "limitations": "Syntax match only; not a runtime API or security verdict.",
    }
