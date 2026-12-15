"""Conservative structural object projection from already bounded parsed JSON.

Paths are insertion-order object member ordinals, never guessed JSON aliases.
No raw values are retained in portable question models.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from pydantic import Field

MAX_DEPTH = 16
Ordinal = Annotated[int, Field(strict=True, ge=0, lt=2048)]
ObjectPath = Annotated[tuple[Ordinal, ...], Field(max_length=MAX_DEPTH)]
_ENVELOPES = frozenset(("data", "result", "payload"))
_FLAGS = frozenset(("ok", "success", "error", "errors"))


@dataclass(frozen=True, repr=False)
class SemanticObject:
    root: dict
    path: tuple[int, ...]


def resolve_object(root, path):
    """Resolve an exact object-only ordinal path; no array flattening."""
    if type(path) is not tuple or len(path) > MAX_DEPTH:
        return None
    for ordinal in path:
        if (
            type(root) is not dict
            or type(ordinal) is not int
            or not 0 <= ordinal < min(len(root), 2048)
        ):
            return None
        root = tuple(root.values())[ordinal]
    return root if type(root) is dict else None


def project_object(
    root: dict, eligible: Callable[[dict], bool]
) -> SemanticObject | None:
    """Follow a single explicit envelope chain, retaining exact location.

    Input is a fresh strict JSON object. Mixed/ambiguous objects are not
    flattened. A failure at any traversed layer invalidates the projection.
    The eligibility callback uses the existing application-status semantics.
    """
    if type(root) is not dict:
        return None
    path = []
    current = root
    while True:
        if not eligible(current):
            return None
        payload = tuple(k for k in current if k not in _FLAGS)
        if len(payload) != 1 or payload[0] not in _ENVELOPES:
            return SemanticObject(current, tuple(path))
        field = payload[0]
        child = current[field]
        if type(child) is not dict:
            # No array element or primitive is interpreted as an object.
            return SemanticObject(current, tuple(path))
        if len(path) >= MAX_DEPTH:
            return None
        ordinal = tuple(current).index(field)
        if ordinal >= 2048:
            return None
        path.append(ordinal)
        current = child
