"""Bounded offline source normalization; separate advisory-only CPE statements."""

from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, StringConstraints

from srf.core.models import Digest, DomainModel

from .cpe_names import parse_name
from .cpe_tree_engine import (
    Applicability,
    Bounds,
    Configuration,
    Evaluation,
    Inventory,
    Match,
    Node,
    Operator,
    evaluate_cpe_source,
    structured_compare,
)

CveId = Annotated[str, StringConstraints(pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")]
UuidText = Annotated[str, StringConstraints(min_length=36, max_length=36)]
MAX_RECORDS = 256
MAX_SOURCES = 257


class SourceKind(StrEnum):
    CNA = "CNA"
    ADP = "ADP"
    NVD = "NVD"


class SourceIssue(StrEnum):
    SOURCE_STATE = "SOURCE_STATE"
    NO_CONFIGURATION = "NO_CONFIGURATION"
    INVALID_TREE = "INVALID_SOURCE_TREE"
    UNKNOWN_FIELDS = "UNKNOWN_SOURCE_FIELDS"
    AFFECTED_NOT_EVALUATED = "NVD_AFFECTED_NOT_EVALUATED"


class CpeSource(DomainModel):
    kind: SourceKind
    cve_id: CveId
    digest: Digest
    source_index: Annotated[int, Field(ge=0, le=255)] = 0
    provider_org_id: UuidText | None = None
    issue: SourceIssue | None = None
    additional_affected_present: bool = False
    configurations: Annotated[tuple[Configuration, ...], Field(max_length=64)] = ()
    source_authenticated: Literal[False] = False


class CpeSourceSet(DomainModel):
    cve_id: CveId
    digest: Digest
    sources: Annotated[tuple[CpeSource, ...], Field(max_length=MAX_SOURCES)]
    source_authenticated: Literal[False] = False


class CpeEvaluation(DomainModel):
    kind: SourceKind
    cve_id: CveId
    digest: Digest
    source_index: int
    provider_org_id: UuidText | None
    status: Applicability
    reasons: tuple[str, ...]
    proof: Evaluation | None = None
    additional_affected_present: bool = False
    proof_scope: Literal["CPE_STATEMENT_ONLY"] = "CPE_STATEMENT_ONLY"
    advisory_match_only: Literal[True] = True
    source_authenticated: Literal[False] = False


class _InvalidTree(ValueError):
    pass


def _require(condition):
    if not condition:
        raise _InvalidTree("invalid_source_tree")


def _object(value, allowed=None):
    _require(type(value) is dict)
    if allowed is not None:
        _require(not (set(value) - allowed))
    return value


def _items(value, limit):
    _require(type(value) is list and 0 < len(value) <= limit)
    return value


def _uuid(value):
    _require(type(value) is str and len(value) == 36)
    try:
        normalized = str(UUID(value))
    except ValueError:
        raise _InvalidTree("invalid_source_tree") from None
    _require(value.lower() == normalized)
    return normalized


def _operator(value):
    _require(type(value) is str and value in ("AND", "OR"))
    return Operator(value)


def _negate(obj):
    value = obj.get("negate", False)
    _require(type(value) is bool)
    return value


_BOUND_KEYS = {
    "versionStartIncluding": "start_including",
    "versionStartExcluding": "start_excluding",
    "versionEndIncluding": "end_including",
    "versionEndExcluding": "end_excluding",
}


def _match(value):
    obj = _object(value, {"criteria", "vulnerable", "matchCriteriaId", *_BOUND_KEYS})
    criteria = obj.get("criteria")
    parse_name(criteria)
    vulnerable = obj.get("vulnerable")
    _require(type(vulnerable) is bool)
    if "matchCriteriaId" in obj:
        _uuid(obj["matchCriteriaId"])
    bounds = {}
    for key, field in _BOUND_KEYS.items():
        if key in obj:
            bound = obj[key]
            _require(
                type(bound) is str
                and 0 < len(bound) <= 1024
                and all("!" <= char <= "~" for char in bound)
            )
            bounds[field] = bound
    return Match(criteria, vulnerable, Bounds(**bounds))


def _normalize_tree(raw):
    configurations = []
    node_count = match_count = 0
    for value in _items(raw, 64):
        obj = _object(value, {"operator", "negate", "nodes"})
        nodes = []
        for value in _items(obj.get("nodes"), 256):
            node = _object(value, {"operator", "negate", "cpeMatch"})
            node_count += 1
            _require(node_count <= 256)
            matches = _items(node.get("cpeMatch"), 128)
            match_count += len(matches)
            _require(match_count <= 512)
            nodes.append(
                Node(
                    _operator(node.get("operator")),
                    tuple(_match(value) for value in matches),
                    _negate(node),
                )
            )
        operator = _operator(obj["operator"]) if "operator" in obj else None
        configurations.append(Configuration(tuple(nodes), operator, _negate(obj)))
    return tuple(configurations)


def _source(kind, cve_id, digest, index, container, key, *, eligible, unknown=False):
    provider = None
    try:
        if kind is not SourceKind.NVD and "providerMetadata" in container:
            metadata = _object(container["providerMetadata"])
            if "orgId" in metadata:
                provider = _uuid(metadata["orgId"])
        configurations = ()
        if not eligible:
            issue = SourceIssue.SOURCE_STATE
        elif unknown:
            issue = SourceIssue.UNKNOWN_FIELDS
        elif key not in container:
            issue = SourceIssue.NO_CONFIGURATION
        else:
            issue = None
            configurations = _normalize_tree(container[key])
    except ValueError:
        issue = SourceIssue.INVALID_TREE
        configurations = ()
    return CpeSource(
        kind=kind,
        cve_id=cve_id,
        digest=digest,
        source_index=index,
        provider_org_id=provider,
        issue=issue,
        configurations=configurations,
    )


def normalize_cve_sources(obj, digest):
    """Project already-decoded CVE JSON without merging provider statements."""
    from . import structured as s

    s._check(obj["dataType"] == "CVE_RECORD")
    version = s._identifier(
        obj["dataVersion"],
        s.re.compile(r"5\.(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?"),
    )
    parts = tuple(int(part) for part in version.split("."))
    if len(parts) == 2:
        parts += (0,)
    meta = s._mapping(obj["cveMetadata"])
    cve_id = s._identifier(meta["cveId"], s._CVE)
    containers = s._mapping(obj["containers"])
    cna = s._mapping(containers["cna"])
    adps = s._array(containers.get("adp", []), 256)
    eligible = meta.get("state") == "PUBLISHED" and parts >= (5, 1, 1)
    unknown = bool(
        set(obj) - s._CVE_ROOT_KEYS
        or set(meta) - s._CVE_META_KEYS
        or set(containers) - s._CVE_CONTAINER_KEYS
    )
    sources = []
    if "cpeApplicability" in cna:
        sources.append(
            _source(
                SourceKind.CNA,
                cve_id,
                digest,
                0,
                cna,
                "cpeApplicability",
                eligible=eligible,
                unknown=unknown or bool(set(cna) - s._CNA_KEYS),
            )
        )
    for index, value in enumerate(adps):
        adp = s._mapping(value)
        if "cpeApplicability" in adp:
            sources.append(
                _source(
                    SourceKind.ADP,
                    cve_id,
                    digest,
                    index,
                    adp,
                    "cpeApplicability",
                    eligible=eligible,
                    unknown=unknown or bool(set(adp) - s._ADP_KEYS),
                )
            )
    return CpeSourceSet(cve_id=cve_id, digest=digest, sources=tuple(sources))


def parse_cve_cpe_sources(
    raw: bytes, *, expected_digest: str | None = None
) -> CpeSourceSet:
    """Parse public CVE record bytes using the established bounded decoder."""
    from . import structured as s

    return s._parse(normalize_cve_sources, raw, expected_digest)


def parse_nvd_cpe_sources(
    raw: bytes,
    cve_id: str,
    *,
    expected_digest: str | None = None,
) -> CpeSourceSet:
    """Select one exact CVE in a bounded NVD API 2.0 response."""
    from . import structured as s

    def normalize(obj, digest):
        s._identifier(cve_id, s._CVE)
        s._check(obj.get("format") == "NVD_CVE" and obj.get("version") == "2.0")
        entries = s._array(obj["vulnerabilities"], MAX_RECORDS)
        selected = []
        for entry in entries:
            cve = s._mapping(s._mapping(entry)["cve"])
            identifier = s._identifier(cve["id"], s._CVE)
            if identifier == cve_id:
                selected.append(cve)
        s._check(len(selected) == 1, "cve_selection_failed")
        known_root = {
            "resultsPerPage",
            "startIndex",
            "totalResults",
            "format",
            "version",
            "timestamp",
            "vulnerabilities",
        }
        known_record = {
            "id",
            "sourceIdentifier",
            "published",
            "lastModified",
            "vulnStatus",
            "descriptions",
            "references",
            "metrics",
            "weaknesses",
            "configurations",
            "affected",
            "vendorComments",
            "cveTags",
            "cisaExploitAdd",
            "cisaActionDue",
            "cisaRequiredAction",
            "cisaVulnerabilityName",
        }
        # The NVD API documents affected as separate provider product data.
        # Do not interpret it as part of the CPE Boolean expression.
        affected_present = "affected" in selected[0]
        if affected_present:
            entries = s._array(selected[0]["affected"], MAX_RECORDS)
            for entry in entries:
                s._check(type(entry) is dict)
                s._check(type(entry.get("source")) is str)
                s._array(entry.get("affectedData"), MAX_RECORDS)
        source = _source(
            SourceKind.NVD,
            cve_id,
            digest,
            0,
            selected[0],
            "configurations",
            eligible=selected[0].get("vulnStatus") == "Analyzed",
            unknown=bool(set(obj) - known_root or set(selected[0]) - known_record),
        )
        source = source.model_copy(
            update={
                "additional_affected_present": affected_present,
            }
        )
        return CpeSourceSet(cve_id=cve_id, digest=digest, sources=(source,))

    return s._parse(normalize, raw, expected_digest)


def evaluate_advisory_cpe(source: CpeSource, inventory: Inventory) -> CpeEvaluation:
    """Evaluate only one normalized source; never confirm a target finding."""
    if source.issue is not None:
        proof = None
        status = Applicability.UNKNOWN
        reasons = (source.issue.value,)
    else:
        proof = evaluate_cpe_source(
            source.configurations, inventory, compare=structured_compare
        )
        status = proof.status
        reasons = tuple(reason.value for reason in proof.reasons)
    if source.additional_affected_present:
        # Retain a diagnostic CPE-only proof, not an overall applicability claim.
        status = Applicability.UNKNOWN
        reasons = (SourceIssue.AFFECTED_NOT_EVALUATED.value, *reasons)
    return CpeEvaluation(
        kind=source.kind,
        cve_id=source.cve_id,
        digest=source.digest,
        source_index=source.source_index,
        provider_org_id=source.provider_org_id,
        status=status,
        reasons=reasons,
        proof=proof,
        additional_affected_present=source.additional_affected_present,
    )
