"""Reproduce a clean, complete HAR import from caller-owned original bytes.

Replay checks the current importer projection, not wire authenticity,
independent policy truth, or historical execution of the recorded limits.
"""

import io
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import ArtifactBlob, ArtifactReceipt, Digest, DomainModel, identity
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import (
    ImportLimits,
    ImportOptions,
    ImportResult,
    ImportRun,
    ImportSummary,
)

from .provenance_models import MAX_SOURCE_BYTES

MAX_REPLAY_EXCHANGES = 2048
MAX_REGISTRATION_TEXT = 8192


class SourceReplayError(ValueError):
    """Fixed diagnostic only."""


class SourceReplayReport(DomainModel):
    schema_version: Literal["source-replay.v1"] = "source-replay.v1"
    case_digest: Digest
    receipt_id: Digest
    blob_id: Digest
    exchange_count: Annotated[int, Field(ge=1, le=MAX_REPLAY_EXCHANGES)]
    message_count: Annotated[int, Field(ge=1, le=2 * MAX_REPLAY_EXCHANGES)]
    blob_integrity_verified: Literal[True] = True
    normalized_projection_matched: Literal[True] = True
    wire_authenticity_verified: Literal[False] = False
    assertion_truth_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    context_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @model_validator(mode="after")
    def complete_pair_count(self):
        if self.message_count != 2 * self.exchange_count:
            raise ValueError("invalid_replay_count")
        return self

    @field_validator(
        "blob_integrity_verified",
        "normalized_projection_matched",
        "wire_authenticity_verified",
        "assertion_truth_verified",
        "authorization_verified",
        "context_verified",
        "finding_created",
        "dispatch_enabled",
        mode="before",
    )
    @classmethod
    def exact_flags(cls, value):
        if type(value) is not bool:
            raise ValueError("invalid_replay_flag")
        return value


def _fields(value, cls):
    if (
        type(value) is not cls
        or value.__dict__.keys() != cls.model_fields.keys()
        or value.__pydantic_extra__ is not None
    ):
        raise SourceReplayError("invalid_input")
    return value.__dict__


def _same(actual, expected):
    """Walk only the bounded trusted replay tree; never serialize caller models."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, DomainModel):
        af = actual.__dict__
        ef = expected.__dict__
        if af.keys() != ef.keys() or actual.__pydantic_extra__ is not None:
            return False
        return all(
            _same(af[name], value)
            for name, value in ef.items()
            # Run start time is operational metadata, not imported evidence.
            if not (type(expected) is ImportRun and name == "timestamp")
        )
    if type(expected) is tuple:
        return len(actual) == len(expected) and all(
            _same(a, b) for a, b in zip(actual, expected, strict=True)
        )
    if type(expected) in (str, bytes):
        return len(actual) == len(expected) and actual == expected
    if type(expected) is float:
        return actual.hex() == expected.hex()
    return type(expected) in (int, bool, type(None)) and actual == expected


def _registration(source, raw):
    _fields(source, ImportResult)
    case, receipt = source.case, source.receipt
    _fields(case, ResearchCase)
    fields = _fields(receipt, ArtifactReceipt)
    for name in ("case", "source", "registration_key"):
        value = fields[name]
        if type(value) is not str or not 0 < len(value) <= MAX_REGISTRATION_TEXT:
            raise SourceReplayError("invalid_input")
    if type(fields["blob_id"]) is not str or len(fields["blob_id"]) != 64:
        raise SourceReplayError("invalid_input")
    clean = ArtifactReceipt(**fields)
    if (
        not _same(receipt, clean)
        or type(case.case) is not str
        or case.case != clean.case
    ):
        raise SourceReplayError("invalid_input")
    if type(case.receipts) is not tuple or len(case.receipts) != 1:
        raise SourceReplayError("unsupported_import")
    if not _same(case.receipts[0], clean):
        raise SourceReplayError("invalid_input")
    if type(case.blobs) is not tuple or len(case.blobs) != 1:
        raise SourceReplayError("unsupported_import")
    blob = ArtifactBlob.from_bytes(raw)
    if clean.blob_id != blob.id or not _same(case.blobs[0], blob):
        raise SourceReplayError("source_mismatch")
    return clean


def _limits(source):
    _fields(source.run, ImportRun)
    _fields(source.summary, ImportSummary)
    if (
        type(source.status) is not str
        or source.status != "complete"
        or type(source.run.status) is not str
        or source.run.status != "complete"
    ):
        raise SourceReplayError("incomplete_import")
    if type(source.exchanges) is not tuple:
        raise SourceReplayError("invalid_input")
    if not source.exchanges:
        raise SourceReplayError("unsupported_import")
    if len(source.exchanges) > MAX_REPLAY_EXCHANGES:
        raise SourceReplayError("resource_limit")
    fields = _fields(source.run.options, ImportLimits)
    if any(
        type(value) is not (float if name == "max_seconds" else int)
        for name, value in fields.items()
    ):
        raise SourceReplayError("invalid_input")
    limits = ImportLimits(**fields)
    return limits


def _replay_verified(
    source: ImportResult, *, raw: bytes
) -> tuple[ImportResult, SourceReplayReport]:
    """Check original bytes and reproduce the normalized single-receipt import.

    Only complete, nonempty imports are supported. Replay uses recorded limits
    with a tighter processing entry cap. All source graph and normalized
    fields must match a fresh import; run start time is deliberately ignored.
    The fresh import is returned only to internal local callers.
    """
    if type(raw) is not bytes:
        raise SourceReplayError("invalid_input")
    if len(raw) > MAX_SOURCE_BYTES:
        raise SourceReplayError("resource_limit")
    error = None
    try:
        receipt = _registration(source, raw)
        limits = _limits(source)
        options = ImportOptions(
            **(
                dict(limits)
                | {"max_entries": min(limits.max_entries, MAX_REPLAY_EXCHANGES)}
            ),
            source=receipt.source,
            registration_key=receipt.registration_key,
        )
        replay = import_artifact(
            ResearchCase(case=receipt.case), io.BytesIO(raw), options
        )
        if replay.status != "complete":
            raise SourceReplayError("replay_incomplete")
        # A complete result is unaffected by tightening the processing cap.
        # Compare recorded limits as metadata, not an authenticated history.
        replay = replay.model_copy(
            update={"run": replay.run.model_copy(update={"options": limits})}
        )
        if not _same(source, replay):
            raise SourceReplayError("normalized_mismatch")
        report = SourceReplayReport(
            case_digest=identity("scope-case", receipt.case),
            receipt_id=receipt.id,
            blob_id=receipt.blob_id,
            exchange_count=len(replay.exchanges),
            message_count=replay.summary.extracted_messages,
        )
        return replay, report
    except SourceReplayError as exc:
        error = str(exc)
    except MemoryError:
        error = "resource_limit"
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
    ):
        error = "invalid_input"
    raise SourceReplayError(error)


def verify_import_replay(source: ImportResult, *, raw: bytes) -> SourceReplayReport:
    """Return a fixed metadata report; do not export normalized values."""
    _, report = _replay_verified(source, raw=raw)
    return report
