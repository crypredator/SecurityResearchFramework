"""Explicit public JSON projection of a local integrity receipt."""

import json

from .artifact_integrity import ArtifactKind, ArtifactReceipt


def export_public_metadata(receipt: ArtifactReceipt) -> str:
    """Return only closed, non-identifying declared metadata.

    The caller must decide whether the declared kind is safe to share.
    This output is not proof of authenticity or an integrity reference.
    """
    if type(receipt) is not ArtifactReceipt:
        raise TypeError("invalid artifact receipt")
    kind = receipt.kind
    if type(kind) is not ArtifactKind:
        raise ValueError("invalid artifact kind")
    return json.dumps(
        {
            "schema_version": 1,
            "declared_kind": kind.value,
            "origin": "caller_supplied",
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )
