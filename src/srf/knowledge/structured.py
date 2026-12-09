"""Offline structured advisory correlation for supplied software identities."""

import hashlib
import json
import math
import re
import unicodedata
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from urllib.parse import urlsplit

from packaging.version import InvalidVersion, Version
from pydantic import Field, StringConstraints

from srf.core.models import Digest, DomainModel

from .cpe_sources import CpeSourceSet, normalize_cve_sources

MAX_BYTES = 8 << 20
MAX_ENTRIES = MAX_RULES = 256
MAX_CWES = 128
Label = Annotated[str, StringConstraints(min_length=1, max_length=512)]
Platform = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
LongLabel = Annotated[str, StringConstraints(min_length=1, max_length=2048)]
VersionText = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
VersionType = Annotated[str, StringConstraints(min_length=1, max_length=128)]
Ecosystem = Annotated[str, StringConstraints(min_length=1, max_length=128)]
Token = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Status = Literal["affected", "unaffected", "unknown"]
Source = Literal["cve", "ghsa"]
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,4}")
_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_CLAUSE = re.compile(r"(<=|>=|=|<) ?([A-Za-z0-9.!+_-]+)")
_PIP = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_NPM = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
_CVE_ROOT_KEYS = {"dataType", "dataVersion", "cveMetadata", "containers"}
_CVE_META_KEYS = {
    "cveId",
    "assignerOrgId",
    "assignerShortName",
    "requesterUserId",
    "serial",
    "dateReserved",
    "dateUpdated",
    "datePublished",
    "dateRejected",
    "state",
}
_CVE_CONTAINER_KEYS = {"cna", "adp"}
_CNA_KEYS = {
    "providerMetadata",
    "dateAssigned",
    "datePublic",
    "title",
    "descriptions",
    "affected",
    "problemTypes",
    "references",
    "impacts",
    "metrics",
    "configurations",
    "workarounds",
    "solutions",
    "exploits",
    "timeline",
    "credits",
    "source",
    "tags",
    "taxonomyMappings",
    "cpeApplicability",
}
_ADP_KEYS = _CNA_KEYS - {"dateAssigned"}


class AdvisoryError(ValueError):
    """Fixed diagnostic for an atomically rejected source object."""


class Outcome(StrEnum):
    AFFECTED = "AFFECTED"
    UNAFFECTED = "UNAFFECTED"
    UNKNOWN = "UNKNOWN"
    NO_MATCH = "NO_MATCH"
    WITHDRAWN = "WITHDRAWN"


class Reason(StrEnum):
    SOURCE_STATE = "SOURCE_STATE"
    NO_ADVISORY = "NO_ADVISORY"
    INSUFFICIENT_IDENTITY = "INSUFFICIENT_IDENTITY"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    PLATFORM_REQUIRED = "PLATFORM_REQUIRED"
    PLATFORM_MISMATCH = "PLATFORM_MISMATCH"
    MISSING_VERSION = "MISSING_VERSION"
    UNSUPPORTED_RULE = "UNSUPPORTED_RULE"
    AMBIGUOUS_RULES = "AMBIGUOUS_RULES"
    VERSION_RULE = "VERSION_RULE"
    DEFAULT_STATUS = "DEFAULT_STATUS"
    OUTSIDE_RANGE = "OUTSIDE_RANGE"
    CPE_CONTEXT_REQUIRED = "CPE_CONTEXT_REQUIRED"


class SoftwareIdentity(DomainModel):
    ecosystem: Ecosystem | None = None
    package_name: LongLabel | None = None
    collection_url: LongLabel | None = None
    vendor: Label | None = None
    product: LongLabel | None = None
    version: VersionText | None = None
    version_type: VersionType | None = None
    purl: LongLabel | None = None
    cpe: LongLabel | None = None
    platform: Platform | None = None


class Change(DomainModel):
    at: VersionText
    status: Status


class Rule(DomainModel):
    version: VersionText
    status: Status
    version_type: VersionType | None = None
    upper: VersionText | None = None
    inclusive: bool = False
    changes: Annotated[tuple[Change, ...], Field(max_length=256)] = ()


class Product(DomainModel):
    vendor: Label | None = None
    product: LongLabel | None = None
    ecosystem: Ecosystem | None = None
    package_name: LongLabel | None = None
    collection_url: LongLabel | None = None
    purl: LongLabel | None = None
    cpes: Annotated[tuple[LongLabel, ...], Field(max_length=256)] = ()
    platforms: Annotated[tuple[Platform, ...], Field(max_length=256)] = ()
    restricted: bool = False
    default_status: Status = "unknown"
    versions: Annotated[tuple[Rule, ...], Field(max_length=256)] = ()
    # Only validated comparator tokens survive GHSA normalization.
    clauses: Annotated[
        tuple[tuple[Literal["=", "<", "<=", ">="], Token], ...], Field(max_length=2)
    ] = ()
    first_patched_version: VersionText | None = None


class Advisory(DomainModel):
    source: Source
    record_id: Token
    cve_id: Token | None = None
    ghsa_id: Token | None = None
    published_at: Token | None = None
    updated_at: Token | None = None
    state: Literal[
        "published",
        "rejected",
        "reviewed",
        "unreviewed",
        "malware",
        "withdrawn",
        "unknown",
    ]
    digest: Digest
    source_authenticated: Literal[False] = False
    cwes: Annotated[tuple[Token, ...], Field(max_length=128)]
    products: Annotated[tuple[Product, ...], Field(max_length=256)]
    cpe_sources: CpeSourceSet | None = None


class Applicability(DomainModel):
    outcome: Outcome
    reason: Reason
    advisory_match_only: Literal[True] = True
    digest: Digest | None
    product_index: int | None = None
    rule_index: int | None = None
    change_index: int | None = None


def _check(condition, code="invalid_record"):
    if not condition:
        raise AdvisoryError(code)


def _mapping(value):
    _check(type(value) is dict)
    return value


def _array(value, limit):
    _check(type(value) is list and len(value) <= limit)
    return value


def _label(value, limit=512):
    _check(type(value) is str and 0 < len(value) <= limit)
    _check(
        value.strip() == value
        and all(c.isprintable() or unicodedata.category(c) == "Zs" for c in value)
    )
    return value


def _version_text(value):
    return _label(value, 1024)


def _identifier(value, pattern):
    _check(type(value) is str and pattern.fullmatch(value))
    return value


def _timestamp(value):
    _identifier(value, _TIME)
    datetime.fromisoformat(value)
    return value


def _optional(obj, key, validator):
    return validator(obj[key]) if key in obj else None


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _check(key not in obj, "duplicate_key")
        obj[key] = value
    return obj


def _invalid(_):
    raise AdvisoryError("invalid_json")


def _number(value):
    _check(len(value) <= 128, "input_limit")
    try:
        if "." in value or "e" in value.lower():
            number = float(value)
            _check(math.isfinite(number), "invalid_json")
            return number
        return int(value)
    except (ValueError, OverflowError):
        raise AdvisoryError("invalid_json") from None


def _load(raw, expected_digest):
    _check(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "input_limit")
    digest = hashlib.sha256(raw).hexdigest()
    _check(
        expected_digest is None
        or (type(expected_digest) is str and digest == expected_digest),
        "digest_mismatch",
    )
    text = raw.decode("utf-8")
    # Bound nesting and allocations before invoking the recursive JSON decoder.
    quoted = escaped = False
    depth = separators = 0
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            _check(depth <= 64, "input_limit")
        elif char in "]}":
            depth -= 1
            _check(depth >= 0)
        elif char in ",:":
            separators += 1
            _check(separators <= 1_000_000, "input_limit")
    obj = json.loads(
        text,
        object_pairs_hook=_unique,
        parse_constant=_invalid,
        parse_int=_number,
        parse_float=_number,
    )
    return _mapping(obj), digest


def _rule(obj):
    _mapping(obj)
    keys = {
        "version",
        "versionType",
        "lessThan",
        "lessThanOrEqual",
        "changes",
        "status",
    }
    _check(obj.keys() <= keys)
    _check(not ("lessThan" in obj and "lessThanOrEqual" in obj))
    inclusive = "lessThanOrEqual" in obj
    changes = []
    for item in _array(obj.get("changes", []), MAX_RULES):
        _mapping(item)
        _check(item.keys() == {"at", "status"})
        changes.append(Change(at=_version_text(item["at"]), status=item["status"]))
    return Rule(
        version=_version_text(obj["version"]),
        status=obj["status"],
        version_type=_optional(obj, "versionType", lambda v: _label(v, 128)),
        upper=_optional(
            obj,
            "lessThanOrEqual" if inclusive else "lessThan",
            _version_text,
        ),
        inclusive=inclusive,
        changes=tuple(changes),
    )


def _reference(value, prefix):
    value = _label(value, 2048)
    _check(value.isascii())
    prefixes = (prefix,) if isinstance(prefix, str) else prefix
    _check(any(value.startswith(p) and len(value) > len(p) for p in prefixes))
    _check(re.fullmatch(r"[A-Za-z0-9._~%:/@+\\*-]+", value))
    return value


def _collection_url(value):
    value = _label(value, 2048)
    _check(
        value.isascii()
        and not any(c.isspace() for c in value)
        and "\\" not in value
        and "?" not in value
        and "#" not in value
    )
    parsed = urlsplit(value)
    _check(
        parsed.scheme.lower() in {"http", "https"}
        and parsed.hostname is not None
        and parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment
    )
    _ = parsed.port
    return value


def _purl(value):
    value = _label(value, 2048)
    _check(
        value.isascii()
        and re.fullmatch(r"pkg:[a-z][a-z0-9.+-]*/[A-Za-z0-9._~%:/@+?&=#-]+", value)
    )
    package_part = value[4:].split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]
    _check("@" not in package_part)
    return value


def _product(obj, data_version):
    _mapping(obj)
    allowed = {
        "vendor",
        "product",
        "collectionURL",
        "packageName",
        "cpes",
        "modules",
        "programFiles",
        "programRoutines",
        "platforms",
        "repo",
        "defaultStatus",
        "versions",
        "packageURL",
    }
    unknown_keys = set(obj) - allowed
    if data_version >= (5, 2, 0):
        _check(not unknown_keys)
    vendor = _optional(obj, "vendor", _label)
    product = _optional(obj, "product", lambda v: _label(v, 2048))
    collection_url = _optional(obj, "collectionURL", _collection_url)
    package_name = _optional(obj, "packageName", lambda v: _label(v, 2048))
    _check((vendor is None) == (product is None))
    _check((collection_url is None) == (package_name is None))
    _check(
        (vendor is not None and product is not None)
        or (collection_url is not None and package_name is not None)
    )
    if "packageURL" in obj:
        _check(data_version >= (5, 2, 0))
        purl = _purl(obj["packageURL"])
    else:
        purl = None
    platforms = tuple(_label(x, 1024) for x in _array(obj.get("platforms", []), 256))
    cpes = tuple(
        _reference(x, ("cpe:2.3:", "cpe:/")) for x in _array(obj.get("cpes", []), 256)
    )
    versions = tuple(_rule(x) for x in _array(obj.get("versions", []), MAX_RULES))
    _check(bool(versions) or "defaultStatus" in obj)
    restricted = bool(unknown_keys) or any(
        key in obj for key in ("modules", "programFiles", "programRoutines")
    )
    return Product(
        vendor=vendor,
        product=product,
        package_name=package_name,
        collection_url=collection_url,
        purl=purl,
        cpes=cpes,
        platforms=platforms,
        restricted=restricted,
        default_status=obj.get("defaultStatus", "unknown"),
        versions=versions,
    )


def _cve(obj, digest):
    _check(obj["dataType"] == "CVE_RECORD")
    version_text = _identifier(
        obj["dataVersion"],
        re.compile(r"5\.(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?"),
    )
    data_version = tuple(int(part) for part in version_text.split("."))
    if len(data_version) == 2:
        data_version += (0,)
    meta = _mapping(obj["cveMetadata"])
    cve = _identifier(meta["cveId"], _CVE)
    state = {"PUBLISHED": "published", "REJECTED": "rejected"}.get(
        _label(meta["state"]), "unknown"
    )
    containers = _mapping(obj["containers"])
    cna = _mapping(containers["cna"])
    adp_containers = _array(containers.get("adp", []), MAX_ENTRIES)
    unknown_metadata = (
        bool(set(obj) - _CVE_ROOT_KEYS)
        or bool(set(meta) - _CVE_META_KEYS)
        or bool(set(containers) - _CVE_CONTAINER_KEYS)
    )
    unknown_cna = bool(set(cna) - _CNA_KEYS)
    unknown_adp = any(set(_mapping(adp)) - _ADP_KEYS for adp in adp_containers)
    has_external_applicability = (
        unknown_metadata
        or unknown_cna
        or unknown_adp
        or "configurations" in cna
        or "cpeApplicability" in cna
        or any(
            {"affected", "configurations", "cpeApplicability"} & set(_mapping(adp))
            for adp in adp_containers
        )
    )
    cwes = []
    for group in _array(cna.get("problemTypes", []), MAX_CWES):
        for desc in _array(_mapping(group)["descriptions"], MAX_CWES):
            cwe_id = _mapping(desc).get("cweId")
            if type(cwe_id) is str and _CWE.fullmatch(cwe_id):
                cwes.append(cwe_id)
                _check(len(cwes) <= MAX_CWES, "input_limit")
    entries = _array(cna.get("affected", []), MAX_ENTRIES)
    _check(state != "published" or entries)
    cpe_sources = normalize_cve_sources(obj, digest)
    return Advisory(
        source="cve",
        record_id=cve,
        cve_id=cve,
        state=state,
        published_at=_optional(meta, "datePublished", _timestamp),
        updated_at=_optional(meta, "dateUpdated", _timestamp),
        digest=digest,
        cwes=tuple(sorted(set(cwes))),
        cpe_sources=cpe_sources if cpe_sources.sources else None,
        products=tuple(
            product.model_copy(update={"restricted": True})
            if has_external_applicability
            else product
            for product in (_product(entry, data_version) for entry in entries)
        ),
    )


def _clauses(value):
    if type(value) is not str or len(value) > 520:
        return ()
    parts = value.split(",")
    if len(parts) > 2:
        return ()
    if len(parts) == 2:
        if not parts[1].startswith(" ") or parts[1].startswith("  "):
            return ()
        parts[1] = parts[1][1:]
    clauses = []
    for part in parts:
        match = _CLAUSE.fullmatch(part)
        if not match or len(match[2]) > 256:
            return ()
        clauses.append(match.groups())
    if len(clauses) == 1:
        return tuple(clauses)
    if clauses[0][0] == ">=" and clauses[1][0] in ("<", "<="):
        return tuple(clauses)
    return ()


def _ghsa(obj, digest):
    ghsa = _identifier(obj["ghsa_id"], _GHSA)
    cve = obj.get("cve_id")
    if cve is not None:
        _identifier(cve, _CVE)
    kind = _label(obj["type"])
    state = kind if kind in ("reviewed", "unreviewed", "malware") else "unknown"
    if "withdrawn_at" not in obj:
        state = "unknown"
    elif obj["withdrawn_at"] is not None:
        _timestamp(obj["withdrawn_at"])
        state = "withdrawn"
    products = []
    for entry in _array(obj["vulnerabilities"], MAX_ENTRIES):
        entry = _mapping(entry)
        package = _mapping(entry["package"])
        patched = entry.get("first_patched_version")
        vulnerable_functions = tuple(
            _label(value, 2048)
            for value in _array(entry.get("vulnerable_functions", []), 512)
        )
        restricted = bool(
            set(entry)
            - {
                "package",
                "vulnerable_version_range",
                "first_patched_version",
                "vulnerable_functions",
            }
            or set(package) - {"ecosystem", "name"}
            or vulnerable_functions
        )
        products.append(
            Product(
                ecosystem=_label(package["ecosystem"], 128),
                package_name=_label(package["name"], 2048),
                restricted=restricted,
                clauses=_clauses(entry.get("vulnerable_version_range")),
                first_patched_version=None
                if patched is None
                else _version_text(patched),
            )
        )
    cwes = set()
    for item in _array(obj.get("cwes", []), MAX_CWES):
        cwe_id = _mapping(item).get("cwe_id")
        if type(cwe_id) is str and _CWE.fullmatch(cwe_id):
            cwes.add(cwe_id)
    return Advisory(
        source="ghsa",
        record_id=ghsa,
        ghsa_id=ghsa,
        cve_id=cve,
        state=state,
        published_at=_optional(obj, "published_at", _timestamp),
        updated_at=_optional(obj, "updated_at", _timestamp),
        digest=digest,
        cwes=tuple(sorted(cwes)),
        products=tuple(products),
    )


def _parse(parser, raw, expected_digest):
    try:
        return parser(*_load(raw, expected_digest))
    except AdvisoryError:
        raise
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        pass
    raise AdvisoryError("invalid_record")


def parse_cve(raw: bytes, *, expected_digest: str | None = None) -> Advisory:
    return _parse(_cve, raw, expected_digest)


def parse_ghsa(raw: bytes, *, expected_digest: str | None = None) -> Advisory:
    return _parse(_ghsa, raw, expected_digest)


def _package_name(ecosystem, name):
    """PEP 503 for pip, lowercase npm syntax, literal names elsewhere."""
    if ecosystem == "pip":
        return re.sub(r"[-_.]+", "-", name).lower() if _PIP.fullmatch(name) else None
    if ecosystem == "npm" and not _NPM.fullmatch(name):
        return None
    return name


def _identity(product, identity):
    votes = []
    if product.ecosystem is not None and identity.ecosystem is not None:
        if product.package_name is None or identity.package_name is None:
            return None
        left = _package_name(product.ecosystem, product.package_name)
        right = _package_name(identity.ecosystem, identity.package_name)
        if left is None or right is None:
            return None
        votes.append((product.ecosystem, left) == (identity.ecosystem, right))
    if (
        product.collection_url is not None
        and product.package_name is not None
        and identity.collection_url is not None
        and identity.package_name is not None
    ):
        votes.append(
            (product.collection_url, product.package_name)
            == (identity.collection_url, identity.package_name)
        )
    if product.vendor and product.product and identity.vendor is not None:
        values = (product.vendor, product.product, identity.vendor, identity.product)
        if not any(v.lower() in {"*", "n/a", "unknown", "unspecified"} for v in values):
            votes.append(values[:2] == values[2:])
    if product.purl and identity.purl:
        votes.append(product.purl == identity.purl)
    if product.cpes and identity.cpe:
        votes.append(identity.cpe in product.cpes)
    return votes[0] if votes and len(set(votes)) == 1 else None


class _Uncertain(Exception):
    def __init__(self, reason=Reason.UNSUPPORTED_RULE):
        self.reason = reason


def _scheme(value):
    if value in ("pep440", "pep-440", "python", "pip"):
        return "pep440"
    if value == "semver":
        return "semver"
    raise _Uncertain()


def _version(value, scheme):
    if scheme == "literal":
        if "*" in value or not value.isprintable() or value != value.strip():
            raise _Uncertain()
        return value
    if scheme == "pep440":
        if not value.isascii() or any(c.isspace() for c in value):
            raise _Uncertain()
        try:
            return Version(value)
        except InvalidVersion:
            pass
        raise _Uncertain()
    match = _SEMVER.fullmatch(value)
    if not match:
        raise _Uncertain()
    pre = []
    if match[4]:
        for part in match[4].split("."):
            if part.isdigit():
                if part.startswith("0") and len(part) > 1:
                    raise _Uncertain()
                pre.append((0, int(part)))
            else:
                pre.append((1, part))
    return (int(match[1]), int(match[2]), int(match[3]), not pre, tuple(pre))


def _cve_status(product, identity):
    schemes = {
        _scheme(r.version_type) if r.version_type else "literal"
        for r in product.versions
    }
    if len(schemes) > 1:
        raise _Uncertain(Reason.AMBIGUOUS_RULES)
    scheme = next(iter(schemes), "literal")
    if (
        scheme != "literal"
        and identity.version_type
        and _scheme(identity.version_type) != scheme
    ):
        raise _Uncertain()
    # With defaultStatus alone a supplied version type still constrains validity.
    validation_scheme = (
        _scheme(identity.version_type) if identity.version_type else scheme
    )
    _version(identity.version, validation_scheme)
    target = _version(identity.version, scheme)
    intervals = []
    result = product.default_status, Reason.DEFAULT_STATUS, None, None
    for index, rule in enumerate(product.versions):
        lower = rule.version
        if rule.upper is not None and lower == "0" and scheme != "literal":
            lower = "0.0.0-0" if scheme == "semver" else "0.dev0"
        low = _version(lower, scheme)
        high = low
        closed = True
        if rule.upper is not None:
            if scheme == "literal" or (rule.inclusive and "*" in rule.upper):
                raise _Uncertain()
            if rule.upper == "*":
                high = None
            elif scheme == "semver" and re.fullmatch(
                r"(?:0|[1-9][0-9]*)\.\*", rule.upper
            ):
                next_major = int(rule.upper[:-2]) + 1
                high = _version(f"{next_major}.0.0-0", scheme)
            else:
                high = _version(rule.upper, scheme)
            closed = rule.inclusive
        elif rule.changes:
            raise _Uncertain()
        if high is not None and (low > high or (low == high and not closed)):
            raise _Uncertain()
        intervals.append((low, index, high, closed))
        status = rule.status
        selected = previous = None
        changes = sorted(
            (_version(change.at, scheme), pos, change)
            for pos, change in enumerate(rule.changes)
        )
        for at, pos, change in changes:
            if (
                at < low
                or at == previous
                or (high is not None and (at > high or (at == high and not closed)))
            ):
                raise _Uncertain(Reason.AMBIGUOUS_RULES)
            if at <= target:
                status, selected = change.status, pos
            previous = at
        if low <= target and (
            high is None or target < high or (closed and target == high)
        ):
            result = status, Reason.VERSION_RULE, index, selected
    ordered = sorted(intervals)
    for (_, _, high, closed), (low, _, _, _) in zip(ordered, ordered[1:]):
        if high is None or high > low or (closed and high == low):
            raise _Uncertain(Reason.AMBIGUOUS_RULES)
    return result


def _ghsa_status(product, identity):
    if product.ecosystem not in ("npm", "pip") or not product.clauses:
        raise _Uncertain()
    scheme = "semver" if product.ecosystem == "npm" else "pep440"
    if identity.version_type and _scheme(identity.version_type) != scheme:
        raise _Uncertain()
    target = _version(identity.version, scheme)
    low = high = None
    lower_closed = upper_closed = False
    for op, value in product.clauses:
        bound = _version(value, scheme)
        if op in ("=", ">="):
            low, lower_closed = bound, True
        if op in ("=", "<", "<="):
            high, upper_closed = bound, op != "<"
    if low is not None and high is not None:
        if low > high or (low == high and not (lower_closed and upper_closed)):
            raise _Uncertain(Reason.AMBIGUOUS_RULES)
    if product.first_patched_version is not None:
        patched = _version(product.first_patched_version, scheme)
        if high is None or high > patched or (upper_closed and high == patched):
            raise _Uncertain(Reason.AMBIGUOUS_RULES)
    if low is not None and (target < low or (target == low and not lower_closed)):
        return "unaffected", Reason.OUTSIDE_RANGE, 0, None
    if high is not None and (target > high or (target == high and not upper_closed)):
        return "unaffected", Reason.OUTSIDE_RANGE, 0, None
    return "affected", Reason.VERSION_RULE, 0, None


def evaluate(
    advisory: Advisory | None, identity: SoftwareIdentity | None
) -> Applicability:
    digest = advisory.digest if isinstance(advisory, Advisory) else None

    def answer(outcome, reason, product=None, rule=None, change=None):
        return Applicability(
            outcome=outcome,
            reason=reason,
            digest=digest,
            product_index=product,
            rule_index=rule,
            change_index=change,
        )

    if not isinstance(advisory, Advisory):
        return answer(Outcome.UNKNOWN, Reason.NO_ADVISORY)
    if advisory.state in ("withdrawn", "rejected"):
        return answer(Outcome.WITHDRAWN, Reason.SOURCE_STATE)
    eligible = "published" if advisory.source == "cve" else "reviewed"
    if advisory.state != eligible:
        return answer(Outcome.UNKNOWN, Reason.SOURCE_STATE)
    if advisory.cpe_sources is not None and advisory.cpe_sources.sources:
        return answer(Outcome.UNKNOWN, Reason.CPE_CONTEXT_REQUIRED)
    if not isinstance(identity, SoftwareIdentity):
        return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY)
    if identity.cpe is not None:
        try:
            _reference(identity.cpe, ("cpe:2.3:", "cpe:/"))
            if "*" in identity.cpe or "?" in identity.cpe:
                raise AdvisoryError("invalid_record")
        except AdvisoryError:
            return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY)
    if identity.purl is not None:
        try:
            _purl(identity.purl)
        except AdvisoryError:
            return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY)
    if identity.collection_url is not None:
        try:
            _collection_url(identity.collection_url)
        except (AdvisoryError, ValueError):
            return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY)
    if (
        (identity.vendor is None) != (identity.product is None)
        or (identity.ecosystem is not None and identity.package_name is None)
        or (identity.collection_url is not None and identity.package_name is None)
        or (
            identity.package_name is not None
            and identity.ecosystem is None
            and identity.collection_url is None
        )
    ):
        return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY)
    matches = []
    excluded_platform = False
    for index, product in enumerate(advisory.products):
        match = _identity(product, identity)
        if match is False:
            continue
        if match is None:
            return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY, index)
        if product.platforms:
            if identity.platform is None or any(
                p.lower() in {"all", "any", "unknown", "n/a"} or "*" in p
                for p in (*product.platforms, identity.platform)
            ):
                return answer(Outcome.UNKNOWN, Reason.PLATFORM_REQUIRED, index)
            if identity.platform not in product.platforms:
                excluded_platform = True
                continue
        if product.restricted:
            return answer(Outcome.UNKNOWN, Reason.UNSUPPORTED_RULE, index)
        matches.append((index, product))
    if not advisory.products:
        return answer(Outcome.UNKNOWN, Reason.INSUFFICIENT_IDENTITY)
    if not matches:
        reason = (
            Reason.PLATFORM_MISMATCH if excluded_platform else Reason.IDENTITY_MISMATCH
        )
        return answer(Outcome.NO_MATCH, reason)
    if identity.version is None:
        return answer(Outcome.UNKNOWN, Reason.MISSING_VERSION)
    if len(matches) != 1:
        return answer(Outcome.UNKNOWN, Reason.AMBIGUOUS_RULES)
    index, product = matches[0]
    comparator = _cve_status if advisory.source == "cve" else _ghsa_status
    try:
        status, reason, rule, change = comparator(product, identity)
    except _Uncertain as exc:
        return answer(Outcome.UNKNOWN, exc.reason, index)
    return answer(Outcome(status.upper()), reason, index, rule, change)
