"""Evaluate one normalized advisory statement. All indices are zero-based."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from .cpe_names import Attribute, CpeNameError, Relation, compare_names, parse_name


class Operator(StrEnum):
    AND = "AND"
    OR = "OR"


class Truth(StrEnum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


class Applicability(StrEnum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"


class Reason(StrEnum):
    MATCH = "SATISFYING_BRANCH"
    ABSENT = "ALL_CONFIGURATIONS_FALSE"
    NO_COMPONENT = "NO_VULNERABLE_COMPONENT"
    INCOMPLETE = "INCOMPLETE_INVENTORY"
    RELATION = "AMBIGUOUS_NAME_RELATION"
    VERSION = "UNSUPPORTED_VERSION_COMPARISON"
    RANGE = "INVALID_RANGE"
    OPERATOR = "MISSING_CONFIGURATION_OPERATOR"
    INPUT = "INVALID_INPUT"
    LIMIT = "RESOURCE_LIMIT"


class Scheme(StrEnum):
    SEMVER = "semver"
    PEP440 = "pep440"


type Comparator = Callable[[Scheme, str, str], int | None]
type Name = tuple[Attribute, ...]


def structured_compare(scheme: Scheme, left: str, right: str) -> int | None:
    """Trusted comparator adapter; None means an unsupported operand or scheme."""
    from . import structured

    if type(scheme) is not Scheme:
        return None
    try:
        a = structured._version(left, scheme.value)
        b = structured._version(right, scheme.value)
    except (structured._Uncertain, ValueError, OverflowError):
        return None
    return (a > b) - (a < b)


@dataclass(frozen=True, slots=True)
class Asset:
    name: str
    scheme: Scheme | None = None


@dataclass(frozen=True, slots=True)
class Inventory:
    assets: tuple[Asset, ...]
    complete: bool = False


@dataclass(frozen=True, slots=True)
class Bounds:
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None


@dataclass(frozen=True, slots=True)
class Match:
    criteria: str
    vulnerable: bool
    bounds: Bounds = Bounds()


@dataclass(frozen=True, slots=True)
class Node:
    operator: Operator
    matches: tuple[Match, ...]
    negate: bool = False


@dataclass(frozen=True, slots=True)
class Configuration:
    nodes: tuple[Node, ...]
    operator: Operator | None = None
    negate: bool = False


@dataclass(frozen=True, slots=True)
class Branch:
    """Leaf witness, or a satisfied negation at node/configuration level."""

    node_index: int | None
    match_index: int | None
    vulnerable: bool | None = None
    assets: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class Evaluation:
    status: Applicability
    reasons: tuple[Reason, ...]
    configuration_index: int | None = None
    branches: tuple[Branch, ...] = ()
    vulnerable_assets: tuple[int, ...] = ()
    environmental_assets: tuple[int, ...] = ()
    advisory_match_only: Literal[True] = True


@dataclass(frozen=True, slots=True)
class _Proof:
    truth: Truth
    reasons: tuple[Reason, ...] = ()
    branches: tuple[Branch, ...] = ()


class _Invalid(ValueError):
    def __init__(self, reason: Reason):
        self.reason = reason
        super().__init__(reason.value)


def _sequence(items: object, limit: int, *, empty: bool = False) -> None:
    if type(items) is not tuple or (not items and not empty):
        raise _Invalid(Reason.INPUT)
    if len(items) > limit:
        raise _Invalid(Reason.LIMIT)


def _shape(configurations: tuple[Configuration, ...], inventory: Inventory) -> None:
    if type(inventory) is not Inventory or type(inventory.complete) is not bool:
        raise _Invalid(Reason.INPUT)
    _sequence(inventory.assets, 256, empty=True)
    _sequence(configurations, 64)
    nodes = leaves = 0
    for config in configurations:
        if type(config) is not Configuration or type(config.negate) is not bool:
            raise _Invalid(Reason.INPUT)
        if config.operator is not None and type(config.operator) is not Operator:
            raise _Invalid(Reason.INPUT)
        _sequence(config.nodes, 256)
        nodes += len(config.nodes)
        if nodes > 256:
            raise _Invalid(Reason.LIMIT)
        for node in config.nodes:
            if (
                type(node) is not Node
                or type(node.operator) is not Operator
                or type(node.negate) is not bool
            ):
                raise _Invalid(Reason.INPUT)
            _sequence(node.matches, 128)
            leaves += len(node.matches)
            if leaves > 512:
                raise _Invalid(Reason.LIMIT)
            for match in node.matches:
                if (
                    type(match) is not Match
                    or type(match.vulnerable) is not bool
                    or type(match.criteria) is not str
                    or type(match.bounds) is not Bounds
                ):
                    raise _Invalid(Reason.INPUT)
                b = match.bounds
                for value in (
                    b.start_including,
                    b.start_excluding,
                    b.end_including,
                    b.end_excluding,
                ):
                    if value is not None:
                        if type(value) is not str:
                            raise _Invalid(Reason.INPUT)
                        if len(value) > 1024:
                            raise _Invalid(Reason.LIMIT)


def _order(compare: Comparator, scheme: Scheme, left: str, right: str) -> int:
    order = compare(scheme, left, right)
    if type(order) is not int or order not in (-1, 0, 1):
        raise _Invalid(Reason.VERSION)
    return order


def _in_range(
    bounds: Bounds, version: str, scheme: Scheme | None, compare: Comparator
) -> bool:
    if scheme is None:
        raise _Invalid(Reason.VERSION)
    lo = bounds.start_including or bounds.start_excluding
    hi = bounds.end_including or bounds.end_excluding
    if lo is not None and hi is not None:
        order = _order(compare, scheme, lo, hi)
        if order > 0:
            raise _Invalid(Reason.RANGE)
        if order == 0 and (
            bounds.start_excluding is not None or bounds.end_excluding is not None
        ):
            return False
    lower = _order(compare, scheme, version, lo) if lo is not None else 1
    upper = _order(compare, scheme, version, hi) if hi is not None else -1
    return (lower > 0 or (lower == 0 and bounds.start_including is not None)) and (
        upper < 0 or (upper == 0 and bounds.end_including is not None)
    )


def _leaf(
    match: Match,
    assets: tuple[tuple[Name, Scheme | None], ...],
    complete: bool,
    compare: Comparator,
    node_index: int,
    match_index: int,
) -> _Proof:
    name = parse_name(match.criteria)
    b = match.bounds
    ranged = b != Bounds()
    if ranged and (
        name[3].kind != "any"
        or name[4].kind != "any"
        or (b.start_including is not None and b.start_excluding is not None)
        or (b.end_including is not None and b.end_excluding is not None)
        or ""
        in (b.start_including, b.start_excluding, b.end_including, b.end_excluding)
    ):
        return _Proof(Truth.UNKNOWN, (Reason.RANGE,))

    hits: list[int] = []
    reasons: set[Reason] = set()
    has_candidate = False
    for index, (target, scheme) in enumerate(assets):
        relation = compare_names(name, target)
        if relation is Relation.DISJOINT:
            continue
        has_candidate = True
        if ranged:
            try:
                if not _in_range(b, target[3].value, scheme, compare):
                    continue
            except _Invalid as exc:
                reasons.add(exc.reason)
                continue
        if relation in (Relation.EQUAL, Relation.SUPERSET):
            hits.append(index)
        else:
            reasons.add(Reason.RELATION)
    if hits:
        witness = Branch(node_index, match_index, match.vulnerable, tuple(hits))
        return _Proof(Truth.TRUE, branches=(witness,))
    if ranged and not has_candidate:
        reasons.add(Reason.VERSION)
    if not complete:
        reasons.add(Reason.INCOMPLETE)
    if reasons:
        return _Proof(Truth.UNKNOWN, tuple(sorted(reasons)))
    return _Proof(Truth.FALSE)


def _combine(parts: tuple[_Proof, ...], operator: Operator) -> _Proof:
    if operator is Operator.AND and any(p.truth is Truth.FALSE for p in parts):
        return _Proof(Truth.FALSE)
    satisfied = tuple(p for p in parts if p.truth is Truth.TRUE)
    if len(satisfied) == len(parts) or (operator is Operator.OR and satisfied):
        return _Proof(
            Truth.TRUE, branches=tuple(b for p in satisfied for b in p.branches)
        )
    reasons = {r for p in parts if p.truth is Truth.UNKNOWN for r in p.reasons}
    if reasons:
        return _Proof(Truth.UNKNOWN, tuple(sorted(reasons)))
    return _Proof(Truth.FALSE)


def _negate(proof: _Proof, node: int | None) -> _Proof:
    if proof.truth is Truth.UNKNOWN:
        return proof
    if proof.truth is Truth.FALSE:
        return _Proof(Truth.TRUE, branches=(Branch(node, None),))
    return _Proof(Truth.FALSE)


def _evaluate(
    configurations: tuple[Configuration, ...], inventory: Inventory, compare: Comparator
) -> Evaluation:
    _shape(configurations, inventory)
    if not callable(compare):
        raise _Invalid(Reason.INPUT)
    parsed = []
    for asset in inventory.assets:
        if type(asset) is not Asset or type(asset.name) is not str:
            raise _Invalid(Reason.INPUT)
        if asset.scheme is not None and type(asset.scheme) is not Scheme:
            raise _Invalid(Reason.VERSION)
        parsed.append((parse_name(asset.name, inventory=True), asset.scheme))
    assets = tuple(parsed)
    best: Evaluation | None = None
    reasons: set[Reason] = set()
    for ci, config in enumerate(configurations):
        nodes = []
        for ni, node in enumerate(config.nodes):
            children = tuple(
                _leaf(match, assets, inventory.complete, compare, ni, mi)
                for mi, match in enumerate(node.matches)
            )
            proof = _combine(children, node.operator)
            nodes.append(_negate(proof, ni) if node.negate else proof)
        if config.operator is None and len(nodes) != 1:
            reasons.add(Reason.OPERATOR)
            continue
        proof = _combine(tuple(nodes), config.operator or Operator.OR)
        if config.negate:
            proof = _negate(proof, None)
        reasons.update(proof.reasons)
        if proof.truth is Truth.TRUE:
            vulnerable = {
                i for b in proof.branches if b.vulnerable is True for i in b.assets
            }
            environment = {
                i for b in proof.branches if b.vulnerable is False for i in b.assets
            }
            if not vulnerable:
                reasons.add(Reason.NO_COMPONENT)
            if best is None or (vulnerable and best.status is Applicability.UNKNOWN):
                best = Evaluation(
                    Applicability.APPLICABLE if vulnerable else Applicability.UNKNOWN,
                    (Reason.MATCH,) if vulnerable else (Reason.NO_COMPONENT,),
                    ci,
                    proof.branches,
                    tuple(sorted(vulnerable)),
                    tuple(sorted(environment)),
                )
    if best is not None:
        if best.status is Applicability.APPLICABLE:
            return best
        return Evaluation(
            best.status,
            tuple(sorted(reasons)),
            best.configuration_index,
            best.branches,
            best.vulnerable_assets,
            best.environmental_assets,
        )
    if not inventory.complete:
        reasons.add(Reason.INCOMPLETE)
    if reasons:
        return Evaluation(Applicability.UNKNOWN, tuple(sorted(reasons)))
    return Evaluation(Applicability.NOT_APPLICABLE, (Reason.ABSENT,))


def evaluate_cpe_source(
    configurations: tuple[Configuration, ...],
    inventory: Inventory,
    *,
    compare: Comparator,
) -> Evaluation:
    """Evaluate one source with a pure comparator that returns None on abstention.

    Branch indices refer only to the selected configuration. The first applicable
    configuration wins; otherwise the first true environmental-only proof is retained.
    """
    try:
        return _evaluate(configurations, inventory, compare)
    except _Invalid as exc:
        return Evaluation(Applicability.UNKNOWN, (exc.reason,))
    except CpeNameError:
        return Evaluation(Applicability.UNKNOWN, (Reason.INPUT,))
