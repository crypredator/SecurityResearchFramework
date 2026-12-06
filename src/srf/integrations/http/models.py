from typing import Annotated, Literal

from pydantic import AwareDatetime, Field

from srf.core.models import ArtifactReceipt, DomainModel, ProtocolMessage, Text
from srf.core.validation import ResearchCase

DEFAULT_HAR_MIB = 32
MAX_HAR_MIB = 64


class ImportLimits(DomainModel):
    """max_entries caps normalized records; discovered provenance has a hard ceiling."""

    max_bytes: Annotated[int, Field(gt=0, le=MAX_HAR_MIB << 20)] = DEFAULT_HAR_MIB << 20
    max_entries: Annotated[int, Field(gt=0, le=100000)] = 10000
    max_body: Annotated[int, Field(gt=0, le=16 << 20)] = 1 << 20
    max_encoded_body: Annotated[int, Field(gt=0, le=32 << 20)] = 2 << 20
    max_depth: Annotated[int, Field(gt=0, le=128)] = 64
    max_seconds: Annotated[float, Field(gt=0, le=120)] = 15


class ImportOptions(ImportLimits):
    source: Text = "local HAR"
    registration_key: Text | None = None


class ImportDiagnostic(DomainModel):
    code: str
    stage: str
    position: int | None = None
    slot: int | None = None
    severity: str = "error"


class Header(DomainModel):
    ordinal: int
    name: str
    value: str


class Body(DomainModel):
    state: Literal[
        "present", "empty", "omitted", "unavailable", "truncated", "parse_error"
    ]
    text: str | None = None
    decoded: bytes | None = None
    encoding: str | None = None
    mime_type: str | None = None
    declared_size: int | None = None
    exported_text_bytes: int | None = None
    decoded_size: int | None = None
    limit_reason: Literal["text_limit", "encoded_limit", "decoded_limit"] | None = None
    compression: int | float | None = None
    transformations: tuple[Literal["base64_decode"], ...] = ()
    fidelity: Literal["exporter_normalized"] = "exporter_normalized"


class FormParam(DomainModel):
    ordinal: int
    name: str
    value: str | None = None
    file_name: str | None = None
    content_type: str | None = None
    comment: str | None = None


class HarCookie(DomainModel):
    ordinal: int
    name: str
    value: str
    path: str | None = None
    domain: str | None = None
    expires: str | None = None
    http_only: bool | None = None
    secure: bool | None = None
    comment: str | None = None


class NormalizedMessage(DomainModel):
    core: ProtocolMessage
    selector: str
    fidelity: Literal["exporter_normalized"] = "exporter_normalized"
    method: str | None
    url: str | None
    status: int | None
    reason: str | None
    version: str | None
    redirect_url: str | None
    body_size: int | None
    headers: tuple[Header, ...]
    post_data_params: tuple[FormParam, ...] = ()
    cookies: tuple[HarCookie, ...] = ()
    body: Body


class NormalizedExchange(DomainModel):
    occurrence_id: str
    position: int
    started: str | None
    duration_ms: int | float | None
    timings_ms: tuple[tuple[str, int | float], ...]
    messages: tuple[NormalizedMessage, ...]


Status = Literal["complete", "partial", "failed"]


class ImportRun(DomainModel):
    adapter: str = "har"
    adapter_version: str = "1"
    format_profile: str = "HAR 1.2"
    parser_schema_version: str = "2"
    timestamp: AwareDatetime
    options: ImportLimits
    status: Status


class ImportSummary(DomainModel):
    """Processed counts attempted entries, including partial and failed entries."""

    discovered_records: int = 0
    processed_records: int = 0
    partial_records: int = 0
    failed_records: int = 0
    unsupported_records: int = 0
    skipped_records: int = 0
    extracted_messages: int = 0


class ImportResult(DomainModel):
    run: ImportRun
    summary: ImportSummary
    case: ResearchCase
    receipt: ArtifactReceipt | None
    status: Literal["complete", "partial", "failed"]
    exchanges: tuple[NormalizedExchange, ...] = ()
    diagnostics: tuple[ImportDiagnostic, ...] = ()
    adapter: str = "har-1.2.v1"
