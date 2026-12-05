"""Conservative offline detection of sensitive data in normalized HTTP traffic."""

import base64
import binascii
import ipaddress
import json
import re
from collections import Counter
from collections.abc import Callable
from typing import Annotated, Literal, NamedTuple
from urllib.parse import parse_qsl, unquote, urlsplit

from pydantic import Field

from srf.core.models import Digest, DomainModel, identity
from srf.integrations.http.models import (
    ImportResult,
    NormalizedExchange,
    NormalizedMessage,
)

_ANALYZER = "sensitive-data-analysis"
_ANALYZER_VERSION = "1"
_RULESET_VERSION = "1"
_REDACTION = "[REDACTED]"
_IMPORT_DIAGNOSTIC_CODES = frozenset(
    {
        "invalid_body",
        "invalid_compression",
        "text_limit",
        "encoded_limit",
        "unsupported_encoding",
        "invalid_base64",
        "decoded_limit",
        "invalid_post_data_params",
        "invalid_post_data_param",
        "invalid_cookies",
        "invalid_cookie",
        "invalid_field",
        "invalid_header",
        "time_limit",
        "invalid_stream",
        "read_failed",
        "artifact_limit",
        "registration_conflict",
        "invalid_container",
        "invalid_profile",
        "invalid_entries",
        "entry_hard_limit",
        "entry_limit",
        "invalid_entry",
        "message_conflict",
        "missing_or_invalid_message",
    }
)
_IMPORT_DIAGNOSTIC_STAGES = frozenset(
    {"read", "registration", "container", "record", "message"}
)

_SECRET_FIELDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "x_api_key",
        "api-key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "x_auth_token",
        "x_access_token",
        "x_refresh_token",
        "x_csrf_token",
        "x_xsrf_token",
        "token",
        "authorization",
        "proxy_authorization",
        "private_key",
        "secret_key",
        "aws_secret_access_key",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "cookie",
        "set_cookie",
        "session",
        "session_id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "connect_sid",
        "laravel_session",
        "connection_string",
        "database_url",
        "dsn",
    }
)
_PII_FIELDS = frozenset(
    {
        "email",
        "email_address",
        "phone",
        "phone_number",
        "mobile",
        "mobile_phone",
        "telephone",
        "first_name",
        "last_name",
        "full_name",
        "given_name",
        "family_name",
        "birth_date",
        "date_of_birth",
        "dob",
        "passport",
        "passport_number",
        "national_id",
        "ssn",
        "tax_id",
        "inn",
        "snils",
        "address",
        "postal_address",
        "postal_code",
        "zip_code",
        "ip_address",
    }
)
_FINANCIAL_FIELDS = frozenset(
    {
        "card_number",
        "credit_card",
        "pan",
        "iban",
        "bank_account",
        "bank_account_number",
        "cvv",
        "cvc",
    }
)
_TEXT_APPLICATION_TYPES = frozenset(
    {
        "application/graphql",
        "application/javascript",
        "application/x-javascript",
        "application/x-www-form-urlencoded",
        "application/xml",
        "application/yaml",
        "application/toml",
        "application/csv",
    }
)
_SAFE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9.!#$%&'*+/=?^_{|}~-])"
    r"[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
    r"(?![A-Za-z0-9_-])"
)
_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"([A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,})"
    r"(?![A-Za-z0-9_-])"
)
_PEM = re.compile(
    r"-----BEGIN PRIVATE KEY-----[\s\S]{1,16384}?-----END PRIVATE KEY-----"
    r"|-----BEGIN (?P<key_type>RSA |EC |OPENSSH |DSA |ENCRYPTED )PRIVATE KEY-----"
    r"[\s\S]{1,16384}?-----END (?P=key_type)PRIVATE KEY-----"
)
_PEM_BEGIN = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
)
_GITHUB = re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{30,255}(?![A-Za-z0-9])")
_SLACK = re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,240}(?![A-Za-z0-9])")
_GOOGLE = re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")
_AWS = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")
_STRIPE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}(?![A-Za-z0-9])"
)
_BEARER = re.compile(r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/-]{8,4096}={0,2})")
_BASIC = re.compile(r"(?i)\bBasic[ \t]+([A-Za-z0-9+/]{8,4096}={0,2})")
_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:password|passwd|pwd|secret|secret[_-]?key|"""
    r"""api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"""
    r"""authorization|private[_-]?key|session[_-]?token|token|"""
    r"""aws_secret_access_key|csrf[_-]?token|xsrf[_-]?token|"""
    r"""connection[_-]?string|database[_-]?url|dsn)\s*[:=]\s*["']?"""
    r"""([^\s,;"'&<>]{4,4096})"""
)
_PII_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:email(?:_address)?|phone(?:_number)?|"""
    r"""mobile(?:_phone)?|telephone|first_name|last_name|full_name|"""
    r"""given_name|family_name|birth_date|date_of_birth|dob|"""
    r"""passport(?:_number)?|national_id|ssn|tax_id|inn|snils|"""
    r"""address|postal_address|postal_code|zip_code)\s*[:=]\s*["']?"""
    r"""([^\s,;"'&<>]{1,4096})"""
)
_FINANCIAL_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:card_number|credit_card|pan|iban|"""
    r"""bank_account(?:_number)?|cvv|cvc)\s*[:=]\s*["']?"""
    r"""([^\s,;"'&<>]{1,4096})"""
)
_IP_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])ip_address\s*[:=]\s*["']?"""
    r"""([^\s,;"'&<>]{1,128})"""
)
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IBAN = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}(?![A-Za-z0-9])", re.I
)
_PHONE = re.compile(r"(?<!\w)(\+?\d[\d ().-]{8,}\d)(?!\w)")
_DATE_TIME = re.compile(
    r"\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?\Z"
)
_SSN = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")
_SNILS = re.compile(r"(?<!\d)\d{3}-\d{3}-\d{3}[ ]\d{2}(?!\d)")


class SensitiveOptions(DomainModel):
    max_exchanges: Annotated[int, Field(gt=0, le=100_000)] = 100_000
    max_diagnostics: Annotated[int, Field(gt=0, le=10_000)] = 10_000
    max_evidence_per_message: Annotated[int, Field(gt=0, le=256)] = 256
    max_total_evidence: Annotated[int, Field(gt=0, le=100_000)] = 100_000
    max_body_bytes: Annotated[int, Field(gt=0, le=1 << 20)] = 1 << 20
    max_total_body_bytes: Annotated[int, Field(gt=0, le=16 << 20)] = 16 << 20
    max_candidate_bytes: Annotated[int, Field(gt=0, le=64 << 10)] = 64 << 10
    max_total_candidate_bytes: Annotated[int, Field(gt=0, le=64 << 20)] = 64 << 20
    max_url_bytes: Annotated[int, Field(gt=0, le=1 << 20)] = 1 << 20
    max_path_segments: Annotated[int, Field(gt=0, le=512)] = 128
    max_json_depth: Annotated[int, Field(gt=0, le=32)] = 32
    max_json_nodes: Annotated[int, Field(gt=0, le=20_000)] = 20_000
    max_headers_per_message: Annotated[int, Field(gt=0, le=512)] = 512
    max_cookies_per_message: Annotated[int, Field(gt=0, le=256)] = 256
    max_parameters_per_message: Annotated[int, Field(gt=0, le=4096)] = 4096
    max_messages_per_exchange: Annotated[int, Field(gt=0, le=2)] = 2
    max_matches_per_value: Annotated[int, Field(gt=0, le=128)] = 128


class SensitiveDiagnostic(DomainModel):
    code: str
    stage: str
    position: int | None = None
    message_id: Digest | None = None
    severity: Literal["info", "warning", "error"] = "warning"


class SensitiveDataEvidence(DomainModel):
    id: Digest
    message_id: Digest
    occurrence_id: Digest
    selector: str
    direction: Literal["request", "response", "inbound", "outbound", "unknown"]
    source_field: Literal[
        "header",
        "cookie",
        "url.userinfo",
        "url.query",
        "url.fragment",
        "url.path",
        "form",
        "body",
    ]
    field_name: str | None = None
    ordinal: Annotated[int, Field(ge=0)]
    json_pointer: str | None = None
    start_offset: Annotated[int, Field(ge=0)] | None = None
    end_offset: Annotated[int, Field(ge=0)] | None = None
    detector_code: str
    data_class: Literal[
        "credential",
        "personal_data",
        "financial_data",
        "cryptographic_material",
    ]
    sensitive_kind: str
    confidence: Literal["high", "medium"]
    severity: Literal["high", "medium"]
    redaction: Literal["[REDACTED]"] = _REDACTION


class SensitiveSummary(DomainModel):
    discovered_exchanges: Annotated[int, Field(ge=0)] = 0
    processed_exchanges: Annotated[int, Field(ge=0)] = 0
    skipped_exchanges: Annotated[int, Field(ge=0)] = 0
    messages_scanned: Annotated[int, Field(ge=0)] = 0
    bodies_scanned: Annotated[int, Field(ge=0)] = 0
    bodies_skipped: Annotated[int, Field(ge=0)] = 0
    evidence_count: Annotated[int, Field(ge=0)] = 0
    credential_count: Annotated[int, Field(ge=0)] = 0
    personal_data_count: Annotated[int, Field(ge=0)] = 0
    financial_data_count: Annotated[int, Field(ge=0)] = 0
    cryptographic_material_count: Annotated[int, Field(ge=0)] = 0


class SensitiveDataAnalysis(DomainModel):
    analyzer: str = _ANALYZER
    analyzer_version: str = _ANALYZER_VERSION
    ruleset_version: str = _RULESET_VERSION
    case: str
    source_blob_id: Digest | None = None
    source_receipt_id: Digest | None = None
    import_status: Literal["complete", "partial", "failed"]
    status: Literal["complete", "partial", "failed"]
    summary: SensitiveSummary
    evidence: tuple[SensitiveDataEvidence, ...] = ()
    diagnostics: tuple[SensitiveDiagnostic, ...] = ()


class _JsonObject(list):
    pass


class _JsonLimit(ValueError):
    pass


class _UrlLimit(ValueError):
    pass


class _DiagnosticBuffer(list[SensitiveDiagnostic]):
    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit
        self.seen: set[tuple] = set()
        self.limit_reported = False

    def append(self, item: SensitiveDiagnostic):
        key = (item.code, item.stage, item.position, item.message_id)
        if key in self.seen or len(self) >= self.limit:
            return
        if len(self) == self.limit - 1 and item.code != "diagnostic_limit":
            if not self.limit_reported:
                super().append(
                    SensitiveDiagnostic(code="diagnostic_limit", stage="analysis")
                )
                self.seen.add(("diagnostic_limit", "analysis", None, None))
                self.limit_reported = True
            return
        super().append(item)
        self.seen.add(key)


def _json_object(pairs):
    return _JsonObject(pairs)


def _json_limits(root, options: SensitiveOptions):
    stack = [(root, 1)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > options.max_json_nodes or depth > options.max_json_depth:
            raise _JsonLimit
        if isinstance(value, _JsonObject):
            stack.extend((child, depth + 1) for _, child in value)
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


def _safe_name(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    if not _SAFE_NAME.fullmatch(value):
        return "field"
    if value.isdigit() and len(value) >= 8:
        return "field"
    if any(
        pattern.fullmatch(value)
        for pattern in (
            _JWT,
            _GITHUB,
            _SLACK,
            _GOOGLE,
            _AWS,
            _STRIPE,
            _SSN,
            _SNILS,
            _CARD,
            _IBAN,
            _PHONE,
        )
    ):
        return "field"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return "field"
    if _valid_iban(value) or _luhn(value):
        return "field"
    return value


def _normalized_name(value: str | None) -> str:
    if not isinstance(value, str):
        return ""
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    return re.sub(r"[^a-zA-Z0-9]+", "_", value).strip("_").lower()


def _field_class(name: str | None):
    return _classified_name(_normalized_name(name))


def _classified_name(normalized: str):
    if normalized in _SECRET_FIELDS:
        if "private_key" in normalized:
            return "cryptographic_material", "private_key_field", "medium"
        return "credential", "named_secret_field", "medium"
    if normalized in _PII_FIELDS:
        if normalized == "ip_address":
            return None
        return "personal_data", "named_personal_data_field", "medium"
    if normalized in _FINANCIAL_FIELDS:
        return "financial_data", "named_financial_field", "medium"
    return None


def _luhn(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _valid_iban(value: str) -> bool:
    compact = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(compact) <= 34 or not re.fullmatch(
        r"[A-Z]{2}\d{2}[A-Z0-9]+", compact
    ):
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(
        str(ord(char) - 55) if char.isalpha() else char for char in rearranged
    )
    remainder = 0
    for start in range(0, len(digits), 7):
        remainder = int(str(remainder) + digits[start : start + 7]) % 97
    return remainder == 1


class _CandidateIncomplete(ValueError):
    pass


def _valid_jwt(value: str, require_complete: bool = False) -> bool:
    parts = value.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return False
    try:
        decoded = []
        for segment in parts[:2]:
            if not re.fullmatch(r"[A-Za-z0-9_-]+", segment) or len(segment) > 12_000:
                return False
            padded = segment + "=" * (-len(segment) % 4)
            decoded.append(
                base64.urlsafe_b64decode(padded.encode("ascii")).decode(
                    "utf-8", "strict"
                )
            )
        header, payload = (json.loads(item) for item in decoded)
    except (UnicodeError, binascii.Error, json.JSONDecodeError):
        return False
    except (RecursionError, ValueError):
        if require_complete:
            raise _CandidateIncomplete("inspection_incomplete") from None
        return False
    return (
        isinstance(header, dict)
        and isinstance(header.get("alg"), str)
        and isinstance(payload, dict)
    )


class _Rule(NamedTuple):
    pattern: re.Pattern
    code: str
    category: str
    kind: str
    confidence: str = "high"
    group: int = 0


_CARD_RULE = _Rule(_CARD, "payment_card_luhn", "financial_data", "payment_card")
_TEXT_RULES = (
    _Rule(_PEM, "pem_private_key", "cryptographic_material", "private_key"),
    _Rule(_PEM_BEGIN, "pem_candidate_limit", "", ""),
    _Rule(_JWT, "jwt_compact_shape", "credential", "jwt"),
    _Rule(_GITHUB, "github_token_prefix", "credential", "api_token"),
    _Rule(_SLACK, "slack_token_prefix", "credential", "api_token"),
    _Rule(_GOOGLE, "google_api_key_prefix", "credential", "api_key"),
    _Rule(
        _AWS, "aws_access_key_id_prefix", "credential", "cloud_access_key_id", "medium"
    ),
    _Rule(_STRIPE, "stripe_secret_key_prefix", "credential", "payment_api_key"),
    _Rule(_BEARER, "bearer_credential", "credential", "bearer_token", group=1),
    _Rule(_BASIC, "basic_credential", "credential", "basic_auth_credential", group=1),
    _Rule(_EMAIL, "email_format", "personal_data", "email"),
    _CARD_RULE,
    _Rule(_IBAN, "iban_mod97", "financial_data", "iban"),
    _Rule(_SSN, "ssn_shape", "personal_data", "government_identifier"),
    _Rule(_SNILS, "snils_shape", "personal_data", "government_identifier"),
    _Rule(_PHONE, "phone_shape", "personal_data", "phone", "medium", 1),
)
_ASSIGNMENT_RULES = (
    _Rule(
        _SECRET_ASSIGNMENT,
        "named_secret_assignment",
        "credential",
        "named_secret",
        group=1,
    ),
    _Rule(
        _PII_ASSIGNMENT,
        "named_personal_assignment",
        "personal_data",
        "named_personal_data_field",
        "medium",
        1,
    ),
    _Rule(
        _FINANCIAL_ASSIGNMENT,
        "named_financial_assignment",
        "financial_data",
        "financial_value_assignment",
        "medium",
        1,
    ),
    _Rule(
        _IP_ASSIGNMENT,
        "ip_address_assignment",
        "personal_data",
        "ip_address",
        "medium",
        1,
    ),
)
# The versioned coverage plan uses the exact shared rule registry. A
# completed list must match the applicable plan, not just be nonempty.
_COVERAGE_PATTERN_CHECKS = tuple(rule.code for rule in _TEXT_RULES + _ASSIGNMENT_RULES)
_COVERAGE_NAME_CHECKS = ("name_semantics", *_COVERAGE_PATTERN_CHECKS)
_COVERAGE_STRING_CHECKS = ("string_encoding", *_COVERAGE_PATTERN_CHECKS)
_COVERAGE_INTEGER_CHECKS = ("int64_type", _CARD_RULE.code, "numeric_domain")
_COVERAGE_BOOLEAN_CHECKS = ("boolean_type_domain",)

# These legacy scans cap raw candidates and flush verified evidence after enumeration.
_BUFFERED_PATTERNS = frozenset({_PEM, _PEM_BEGIN, _JWT, _PHONE, _IP_ASSIGNMENT})


def _phone_candidate(value, match, validate):
    candidate = match.group(1)
    digits = sum(char.isdigit() for char in candidate)
    context = value[max(0, match.start() - 8) : match.end() + 8]
    date_context = bool(
        validate(re.search, r"\d{4}[-/]\d{1,2}[-/]\d{1,2}", context)
        or validate(re.search, r"\d{1,2}:\d{2}", context)
    )
    stripped = candidate.strip()
    return (
        10 <= digits <= 15
        and not date_context
        and not validate(_DATE_TIME.fullmatch, stripped)
        and not validate(re.fullmatch, r"\d{1,3}(?:\.\d{1,3}){3}", stripped)
        and not validate(_luhn, candidate)
        and not validate(_SSN.fullmatch, stripped)
        and not validate(_SNILS.fullmatch, stripped)
        and (candidate.startswith("+") or any(char in candidate for char in " ().-"))
    )


def _ip_candidate(value):
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def _rule_matches(
    rule, value, *, pem_starts, interrupted, charge=None, size=0, raw_limit=None
):
    """Reserve each advance, including the final exhaustion check."""

    def validate(fn, *args):
        if charge is not None:
            charge("match_validations", 1)
            charge("candidate_bytes", size)
        return fn(*args)

    if charge is not None:
        charge("detector_invocations", 1)
        charge("candidate_bytes", size)
    matches = rule.pattern.finditer(value)
    count = 0
    while True:
        if charge is not None:
            charge("match_enumerations", 1)
        match = next(matches, None)
        if match is None:
            return
        if raw_limit is not None and count >= raw_limit:
            interrupted("value_match_limit")
            return
        count += 1
        pattern = rule.pattern
        if pattern is _PEM:
            pem_starts.add(match.start())
        elif pattern is _PEM_BEGIN:
            if match.start() not in pem_starts:
                interrupted("pem_candidate_limit")
            continue
        elif pattern is _JWT:
            if charge is not None:
                charge("match_validations", 1)
                charge("candidate_bytes", size)
            token = match.group(1)
            if any(len(part) > 12_000 for part in token.split(".")):
                interrupted("jwt_candidate_limit")
                continue
            try:
                valid = validate(_valid_jwt, token, charge is not None)
            except _CandidateIncomplete:
                interrupted("jwt_candidate_limit")
                continue
            if not valid:
                continue
        elif pattern is _CARD:
            if not validate(_luhn, match.group()):
                continue
        elif pattern is _IBAN:
            if not validate(_valid_iban, match.group()):
                continue
        elif pattern is _PHONE:
            if not validate(_phone_candidate, value, match, validate):
                continue
        elif pattern is _IP_ASSIGNMENT:
            if not validate(_ip_candidate, match.group(1)):
                continue
        yield match


_Charge = Callable[[str, int], None]


def _inspection_size(text: str, charge: _Charge) -> int:
    if type(text) is not str or len(text) > 65536:
        raise ValueError("inspection_incomplete")
    if text.isascii():
        return len(text)
    charge("candidate_bytes", 4 * len(text))
    try:
        return len(text.encode("utf-8", errors="strict"))
    except UnicodeError:
        pass
    raise ValueError("inspection_incomplete")


def _coverage_patterns(text, rules, size, charge, completed=None):
    incomplete = False
    rule_incomplete = False

    def interrupted(code):
        nonlocal incomplete, rule_incomplete
        incomplete = rule_incomplete = True

    pem_starts = set()
    for rule in rules:
        rule_incomplete = False
        matches = _rule_matches(
            rule,
            text,
            pem_starts=pem_starts,
            interrupted=interrupted,
            charge=charge,
            size=size,
        )
        if next(matches, None) is not None:
            return True
        if completed is not None and not rule_incomplete:
            completed.append(rule.code)
    if incomplete:
        raise ValueError("inspection_incomplete")
    return False


def inspect_name(name: str, charge: _Charge, *, completed=None) -> bool:
    """Check semantic field classification and embedded sensitive content."""
    size = _inspection_size(name, charge)
    if not name:
        raise ValueError("inspection_incomplete")
    charge("detector_invocations", 1)
    charge("candidate_bytes", size)
    normalized = _normalized_name(name)
    if _classified_name(normalized) or normalized == "ip_address":
        return True
    if completed is not None:
        completed.append("name_semantics")
    return _coverage_patterns(
        name, _TEXT_RULES + _ASSIGNMENT_RULES, size, charge, completed
    )


def inspect_text(
    text: str, field_name: str | None, charge: _Charge, *, completed=None
) -> bool:
    """Check all applicable rules, raising a closed error on incomplete work."""
    if field_name is not None:
        if inspect_name(field_name, charge, completed=completed):
            return True
    size = _inspection_size(text, charge)
    if not text:
        raise ValueError("empty_value")
    if completed is not None:
        completed.append("string_encoding")
    return _coverage_patterns(
        text, _TEXT_RULES + _ASSIGNMENT_RULES, size, charge, completed
    )


def inspect_integer(value: int, charge: _Charge, *, completed=None) -> bool:
    """Check decimal card shape and Luhn on a signed int64."""
    if type(value) is not int or not -(1 << 63) <= value < (1 << 63):
        raise ValueError("integer_range")
    charge("candidate_bytes", 20)
    text = str(value)
    if completed is not None:
        completed.append("int64_type")
    return _coverage_patterns(text, (_CARD_RULE,), len(text), charge, completed)


def _media_type(message: NormalizedMessage):
    declared = []
    charsets = []
    for header in message.headers:
        if header.name.lower() == "content-type":
            raw = header.value
            value = raw.split(";", 1)[0].strip().lower()
            if "/" not in value:
                return None, None, "content_type_invalid"
            declared.append(value)
            charsets.extend(
                match.group(1).lower()
                for match in re.finditer(r"(?i)\bcharset\s*=\s*[\"']?([^;\"'\s]+)", raw)
            )
    if message.body.mime_type:
        raw = message.body.mime_type
        value = raw.split(";", 1)[0].strip().lower()
        if "/" not in value:
            return None, None, "content_type_invalid"
        declared.append(value)
        charsets.extend(
            match.group(1).lower()
            for match in re.finditer(r"(?i)\bcharset\s*=\s*[\"']?([^;\"'\s]+)", raw)
        )
    unique = set(declared)
    if len(unique) > 1:
        return None, None, "content_type_conflict"
    unique_charsets = set(charsets)
    if len(unique_charsets) > 1:
        return None, None, "content_type_charset_conflict"
    return (
        next(iter(unique)) if unique else None,
        next(iter(unique_charsets)) if unique_charsets else None,
        None,
    )


def _is_text_media(media_type: str | None) -> bool:
    if not media_type:
        return False
    major, _, minor = media_type.partition("/")
    return (
        major == "text"
        or media_type in _TEXT_APPLICATION_TYPES
        or minor == "json"
        or minor.endswith("+json")
        or minor == "xml"
        or minor.endswith("+xml")
    )


def _decode_body(message: NormalizedMessage, options: SensitiveOptions):
    body = message.body
    if body.state == "empty":
        return None, "empty_body"
    if body.state == "omitted":
        return None, "body_omitted"
    if body.state == "truncated":
        return None, "body_truncated"
    if body.state == "unavailable":
        return None, "body_unavailable"
    if body.state == "parse_error":
        return None, "body_parse_error"
    if body.state != "present":
        return None, "body_unavailable"
    media_type, charset, media_error = _media_type(message)
    if media_error:
        return None, media_error
    if not _is_text_media(media_type):
        return None, "body_media_type_unsupported"

    codecs = {
        "utf8": "utf-8-sig",
        "utf-8": "utf-8-sig",
        "utf-8-sig": "utf-8-sig",
        "ascii": "ascii",
        "us-ascii": "ascii",
        "windows-1251": "cp1251",
        "cp1251": "cp1251",
        "iso-8859-1": "latin-1",
        "latin1": "latin-1",
        "latin-1": "latin-1",
    }
    codec = codecs.get(charset or "utf-8")
    if codec is None:
        return None, "body_charset_unsupported"

    if body.decoded is not None:
        raw = body.decoded
        if len(raw) > options.max_body_bytes:
            return None, "body_limit"
        try:
            text = raw.decode(codec, errors="strict")
        except UnicodeError:
            return None, "body_encoding_invalid"
    elif body.text is not None:
        if len(body.text) > options.max_body_bytes:
            return None, "body_limit"
        try:
            body.text.encode(codec, errors="strict")
            raw = body.text.encode("utf-8", errors="strict")
        except UnicodeError:
            return None, "body_encoding_invalid"
        if len(raw) > options.max_body_bytes:
            return None, "body_limit"
        text = body.text
    else:
        return None, "body_unavailable"
    return (text, len(raw)), None


def _json_pointer(parent: str, key: str | int) -> str:
    safe = _safe_name(str(key)) or "field"
    return parent + "/" + safe.replace("~", "~0").replace("/", "~1")


def analyze_sensitive_data(
    result: ImportResult, options: SensitiveOptions = SensitiveOptions()
) -> SensitiveDataAnalysis:
    """Find sensitive values without returning or persisting those values."""
    diagnostics = _DiagnosticBuffer(options.max_diagnostics)
    for item in result.diagnostics:
        diagnostics.append(
            SensitiveDiagnostic(
                code=(
                    item.code
                    if item.code in _IMPORT_DIAGNOSTIC_CODES
                    else "import_diagnostic"
                ),
                stage=(
                    f"import.{item.stage}"
                    if item.stage in _IMPORT_DIAGNOSTIC_STAGES
                    else "import"
                ),
                position=(
                    item.position
                    if item.position is None or item.position >= 0
                    else None
                ),
                severity=item.severity
                if item.severity in {"info", "warning", "error"}
                else "warning",
            )
        )

    source_blob_id = result.receipt.blob_id if result.receipt else None
    source_receipt_id = result.receipt.id if result.receipt else None
    empty_summary = SensitiveSummary()
    if result.status == "failed":
        return SensitiveDataAnalysis(
            case=result.case.case,
            source_blob_id=source_blob_id,
            source_receipt_id=source_receipt_id,
            import_status="failed",
            status="failed",
            summary=empty_summary,
            diagnostics=tuple(diagnostics),
        )

    receipts = {item.id: item for item in result.case.receipts}
    if result.receipt is None or receipts.get(result.receipt.id) != result.receipt:
        diagnostics.append(
            SensitiveDiagnostic(code="receipt_provenance_mismatch", stage="validation")
        )
        return SensitiveDataAnalysis(
            case=result.case.case,
            import_status=result.status,
            status="failed",
            summary=empty_summary,
            diagnostics=tuple(diagnostics),
        )

    linked_occurrences = {
        item.occurrence_id
        for item in result.case.receipt_occurrence_links
        if item.receipt_id == result.receipt.id
    }
    occurrences = {item.id: item for item in result.case.occurrences}
    canonical_messages = {item.id: item for item in result.case.messages}
    evidence = []
    evidence_keys = set()
    per_message_counts: Counter[tuple[str, str]] = Counter()
    category_counts: Counter[str] = Counter()
    seen_exchange_occurrences: set[str] = set()
    seen_exchange_references: set[str] = set()
    seen_message_ids: set[tuple[str, str]] = set()
    process_count = min(len(result.exchanges), options.max_exchanges)
    skipped_exchanges = len(result.exchanges) - process_count
    if skipped_exchanges:
        diagnostics.append(
            SensitiveDiagnostic(
                code="exchange_limit", stage="analysis", position=process_count
            )
        )

    bodies_scanned = 0
    bodies_skipped = 0
    total_body_bytes = 0
    total_candidate_bytes = 0
    messages_scanned = 0
    partial = result.status == "partial" or bool(skipped_exchanges)

    def add(
        message: NormalizedMessage,
        exchange: NormalizedExchange,
        *,
        source_field: str,
        field_name: str | None,
        ordinal: int,
        detector_code: str,
        data_class: str,
        sensitive_kind: str,
        confidence: str,
        json_pointer: str | None = None,
        start_offset: int | None = None,
        end_offset: int | None = None,
    ):
        nonlocal partial
        key = (
            exchange.occurrence_id,
            message.core.id,
            source_field,
            field_name,
            ordinal,
            json_pointer,
            detector_code,
            start_offset,
        )
        if key in evidence_keys:
            return
        message_key = (exchange.occurrence_id, message.core.id)
        if per_message_counts[message_key] >= options.max_evidence_per_message:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="message_evidence_limit",
                    stage="evidence",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        if len(evidence) >= options.max_total_evidence:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="total_evidence_limit",
                    stage="evidence",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        evidence_keys.add(key)
        per_message_counts[message_key] += 1
        category_counts[data_class] += 1
        evidence_id = identity(
            "sensitive-data-evidence",
            _ANALYZER_VERSION,
            exchange.occurrence_id,
            message.core.id,
            source_field,
            _safe_name(field_name) or "",
            ordinal,
            json_pointer or "",
            detector_code,
            version=1,
        )
        evidence.append(
            SensitiveDataEvidence(
                id=evidence_id,
                message_id=message.core.id,
                occurrence_id=exchange.occurrence_id,
                selector=f"/log/entries/{exchange.position}/{message.core.direction}",
                direction=message.core.direction,
                source_field=source_field,
                field_name=_safe_name(field_name),
                ordinal=ordinal,
                json_pointer=json_pointer,
                start_offset=start_offset,
                end_offset=end_offset,
                detector_code=detector_code,
                data_class=data_class,
                sensitive_kind=sensitive_kind,
                confidence=confidence,
                severity="high"
                if data_class in {"credential", "cryptographic_material"}
                else "medium",
            )
        )

    def scan_value(
        message: NormalizedMessage,
        exchange: NormalizedExchange,
        value,
        *,
        source_field: str,
        field_name: str | None,
        ordinal: int,
        json_pointer: str | None = None,
        offset_base: int | None = None,
        allow_phone: bool = True,
    ):
        nonlocal partial, total_candidate_bytes
        if value is None or value == "":
            return
        if not isinstance(value, str):
            field_class = _field_class(field_name)
            if field_class:
                data_class, kind, confidence = field_class
                add(
                    message,
                    exchange,
                    source_field=source_field,
                    field_name=field_name,
                    ordinal=ordinal,
                    detector_code="sensitive_field_name",
                    data_class=data_class,
                    sensitive_kind=kind,
                    confidence=confidence,
                    json_pointer=json_pointer,
                )
            return
        field_class = _field_class(field_name)
        if field_class:
            data_class, kind, confidence = field_class
            add(
                message,
                exchange,
                source_field=source_field,
                field_name=field_name,
                ordinal=ordinal,
                detector_code="sensitive_field_name",
                data_class=data_class,
                sensitive_kind=kind,
                confidence=confidence,
                json_pointer=json_pointer,
            )
        candidate_limit = (
            options.max_body_bytes
            if source_field == "body" and offset_base is not None
            else options.max_candidate_bytes
        )
        if len(value) > candidate_limit:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="candidate_value_limit",
                    stage="candidate",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        if total_candidate_bytes >= options.max_total_candidate_bytes:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="total_candidate_limit",
                    stage="candidate",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        try:
            byte_size = len(value.encode("utf-8", errors="strict"))
        except UnicodeError:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="candidate_encoding_invalid",
                    stage="candidate",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        if byte_size > candidate_limit:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="candidate_value_limit",
                    stage="candidate",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        if byte_size > options.max_total_candidate_bytes - total_candidate_bytes:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="total_candidate_limit",
                    stage="candidate",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True
            return
        total_candidate_bytes += byte_size

        def emit(
            matches, detector, data_class, kind, confidence="high", capture_group=0
        ):
            nonlocal partial
            for match_index, match in enumerate(matches):
                if match_index >= options.max_matches_per_value:
                    diagnostics.append(
                        SensitiveDiagnostic(
                            code="value_match_limit",
                            stage="patterns",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    partial = True
                    break
                start, end = match.span(capture_group)
                absolute_start = (
                    offset_base + start if offset_base is not None else None
                )
                absolute_end = offset_base + end if offset_base is not None else None
                add(
                    message,
                    exchange,
                    source_field=source_field,
                    field_name=field_name,
                    ordinal=ordinal * 1000 + match_index,
                    detector_code=detector,
                    data_class=data_class,
                    sensitive_kind=kind,
                    confidence=confidence,
                    json_pointer=json_pointer,
                    start_offset=absolute_start,
                    end_offset=absolute_end,
                )

        def interrupted(code):
            nonlocal partial
            diagnostics.append(
                SensitiveDiagnostic(
                    code=code,
                    stage="patterns",
                    position=exchange.position,
                    message_id=message.core.id,
                )
            )
            partial = True

        pem_starts = set()

        def apply_rules(rules):
            for rule in rules:
                if rule.pattern is _PHONE and not allow_phone:
                    continue
                buffered = rule.pattern in _BUFFERED_PATTERNS
                matches = _rule_matches(
                    rule,
                    value,
                    pem_starts=pem_starts,
                    interrupted=interrupted,
                    raw_limit=options.max_matches_per_value if buffered else None,
                )
                if buffered:
                    matches = list(matches)
                emit(
                    matches,
                    rule.code,
                    rule.category,
                    rule.kind,
                    rule.confidence,
                    rule.group,
                )

        apply_rules(_TEXT_RULES)
        if _normalized_name(field_name) == "ip_address" and _ip_candidate(value):
            add(
                message,
                exchange,
                source_field=source_field,
                field_name=field_name,
                ordinal=ordinal,
                detector_code="ip_address_field",
                data_class="personal_data",
                sensitive_kind="ip_address",
                confidence="medium",
                json_pointer=json_pointer,
            )
        if source_field in {"body", "form", "url.query", "url.path", "url.fragment"}:
            apply_rules(_ASSIGNMENT_RULES)

    def scan_json(message: NormalizedMessage, exchange: NormalizedExchange, root):
        nonlocal partial
        scalar_ordinal = 0
        stack = [(root, "", None)]
        while stack:
            value, pointer, field_name = stack.pop()
            if isinstance(value, _JsonObject):
                seen_keys = set()
                for key, child in reversed(value):
                    if key in seen_keys:
                        diagnostics.append(
                            SensitiveDiagnostic(
                                code="duplicate_json_key",
                                stage="body_json",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        partial = True
                    seen_keys.add(key)
                    stack.append((child, _json_pointer(pointer, key), key))
            elif isinstance(value, list):
                for index in range(len(value) - 1, -1, -1):
                    stack.append(
                        (value[index], _json_pointer(pointer, index), field_name)
                    )
            else:
                scalar_ordinal += 1
                scan_value(
                    message,
                    exchange,
                    value,
                    source_field="body",
                    field_name=field_name,
                    ordinal=scalar_ordinal,
                    json_pointer=pointer or "/",
                )

    for exchange in result.exchanges[:process_count]:
        occurrence = occurrences.get(exchange.occurrence_id)
        if (
            occurrence is None
            or occurrence.position != exchange.position
            or occurrence.blob_id != result.receipt.blob_id
            or occurrence.id not in linked_occurrences
            or occurrence.id in seen_exchange_references
        ):
            diagnostics.append(
                SensitiveDiagnostic(
                    code="exchange_provenance_mismatch",
                    stage="validation",
                    position=exchange.position,
                )
            )
            partial = True
            continue
        seen_exchange_references.add(occurrence.id)
        if not exchange.messages:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="exchange_no_messages",
                    stage="messages",
                    position=exchange.position,
                )
            )
            partial = True
            continue
        if len(exchange.messages) > options.max_messages_per_exchange:
            diagnostics.append(
                SensitiveDiagnostic(
                    code="exchange_message_limit",
                    stage="messages",
                    position=exchange.position,
                )
            )
            partial = True
            continue
        valid_messages = []
        exchange_message_keys = set()
        valid = True
        for message in exchange.messages:
            canonical = canonical_messages.get(message.core.id)
            message_key = (occurrence.id, message.core.id)
            expected_selector = (
                f"/log/entries/{exchange.position}/{message.core.direction}"
            )
            if (
                canonical != message.core
                or occurrence.id not in message.core.occurrence_ids
                or message.core.protocol != "HTTP"
                or message_key in seen_message_ids
                or message_key in exchange_message_keys
            ):
                valid = False
                diagnostics.append(
                    SensitiveDiagnostic(
                        code="message_provenance_mismatch",
                        stage="validation",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                continue
            expected_slot = (
                0
                if message.core.direction == "request"
                else 1
                if message.core.direction == "response"
                else None
            )
            if (
                expected_slot is None
                or message.core.position != expected_slot
                or message.selector != expected_selector
            ):
                valid = False
                diagnostics.append(
                    SensitiveDiagnostic(
                        code="message_selector_mismatch",
                        stage="validation",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                continue
            exchange_message_keys.add(message_key)
            valid_messages.append(message)
        if not valid:
            partial = True
            continue
        seen_message_ids.update(exchange_message_keys)
        seen_exchange_occurrences.add(occurrence.id)

        for message in valid_messages:
            messages_scanned += 1
            header_values = message.headers
            if len(header_values) > options.max_headers_per_message:
                diagnostics.append(
                    SensitiveDiagnostic(
                        code="header_limit",
                        stage="headers",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                partial = True
                header_values = header_values[: options.max_headers_per_message]

            cookie_count = 0
            for header in header_values:
                name = header.name.lower()
                scan_value(
                    message,
                    exchange,
                    header.value,
                    source_field="header",
                    field_name=name if _SAFE_NAME.fullmatch(name) else None,
                    ordinal=header.ordinal,
                )
                if name in {"cookie", "set-cookie"}:
                    if len(header.value) > options.max_candidate_bytes:
                        diagnostics.append(
                            SensitiveDiagnostic(
                                code="cookie_header_value_limit",
                                stage="cookies",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        partial = True
                        continue
                    remaining_cookies = max(
                        options.max_cookies_per_message - cookie_count, 0
                    )
                    if remaining_cookies == 0:
                        if header.value:
                            diagnostics.append(
                                SensitiveDiagnostic(
                                    code="cookie_limit",
                                    stage="cookies",
                                    position=exchange.position,
                                    message_id=message.core.id,
                                )
                            )
                            partial = True
                        continue
                    segments = header.value.split(";", remaining_cookies)
                    if len(segments) > remaining_cookies:
                        diagnostics.append(
                            SensitiveDiagnostic(
                                code="cookie_limit",
                                stage="cookies",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        partial = True
                        segments = segments[:remaining_cookies]
                    cookie_count += len(segments)
                    for cookie_index, segment in enumerate(segments):
                        name_value = segment.strip().split("=", 1)
                        if len(name_value) != 2:
                            continue
                        cookie_name, cookie_value = name_value
                        scan_value(
                            message,
                            exchange,
                            cookie_value.strip(),
                            source_field="cookie",
                            field_name=cookie_name,
                            ordinal=1_000_000 + header.ordinal * 1000 + cookie_index,
                        )

            cookies = message.cookies
            remaining_cookies = max(options.max_cookies_per_message - cookie_count, 0)
            if len(cookies) > remaining_cookies:
                diagnostics.append(
                    SensitiveDiagnostic(
                        code="cookie_limit",
                        stage="cookies",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                partial = True
                cookies = cookies[:remaining_cookies]
            cookie_count += len(cookies)
            for cookie in cookies:
                scan_value(
                    message,
                    exchange,
                    cookie.value,
                    source_field="cookie",
                    field_name=cookie.name,
                    ordinal=cookie.ordinal,
                )

            parameter_count = 0
            if message.url:
                if len(message.url) > options.max_url_bytes:
                    diagnostics.append(
                        SensitiveDiagnostic(
                            code="url_limit",
                            stage="url",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    parameter_count = options.max_parameters_per_message
                    partial = True
                else:
                    try:
                        url_size = len(message.url.encode("utf-8", errors="strict"))
                        if url_size > options.max_url_bytes:
                            raise _UrlLimit
                        parsed = urlsplit(message.url)
                        if parsed.username is not None or parsed.password is not None:
                            add(
                                message,
                                exchange,
                                source_field="url.userinfo",
                                field_name="userinfo",
                                ordinal=0,
                                detector_code="url_userinfo_credential",
                                data_class="credential",
                                sensitive_kind="url_credential",
                                confidence="high",
                            )
                        if parsed.query:
                            pairs = parse_qsl(
                                parsed.query,
                                keep_blank_values=True,
                                encoding="utf-8",
                                errors="strict",
                                max_num_fields=options.max_parameters_per_message,
                            )
                            parameter_count += len(pairs)
                            if "=" not in parsed.query:
                                decoded_query = unquote(
                                    parsed.query, encoding="utf-8", errors="strict"
                                )
                                scan_value(
                                    message,
                                    exchange,
                                    decoded_query,
                                    source_field="url.query",
                                    field_name=None,
                                    ordinal=0,
                                )
                            else:
                                for ordinal, (name, value) in enumerate(pairs):
                                    scan_value(
                                        message,
                                        exchange,
                                        value,
                                        source_field="url.query",
                                        field_name=name,
                                        ordinal=ordinal,
                                    )
                        if parsed.fragment and "=" in parsed.fragment:
                            pairs = parse_qsl(
                                parsed.fragment,
                                keep_blank_values=True,
                                encoding="utf-8",
                                errors="strict",
                                max_num_fields=max(
                                    options.max_parameters_per_message
                                    - parameter_count,
                                    0,
                                ),
                            )
                            parameter_count += len(pairs)
                            for ordinal, (name, value) in enumerate(pairs):
                                scan_value(
                                    message,
                                    exchange,
                                    value,
                                    source_field="url.fragment",
                                    field_name=name,
                                    ordinal=ordinal,
                                )
                        elif parsed.fragment:
                            if parameter_count >= options.max_parameters_per_message:
                                diagnostics.append(
                                    SensitiveDiagnostic(
                                        code="url_parameter_limit",
                                        stage="url",
                                        position=exchange.position,
                                        message_id=message.core.id,
                                    )
                                )
                                partial = True
                            else:
                                parameter_count += 1
                                decoded_fragment = unquote(
                                    parsed.fragment, encoding="utf-8", errors="strict"
                                )
                                scan_value(
                                    message,
                                    exchange,
                                    decoded_fragment,
                                    source_field="url.fragment",
                                    field_name=None,
                                    ordinal=0,
                                )
                        segments = parsed.path.split("/", options.max_path_segments)
                        if len(segments) > options.max_path_segments:
                            diagnostics.append(
                                SensitiveDiagnostic(
                                    code="url_path_segment_limit",
                                    stage="url",
                                    position=exchange.position,
                                    message_id=message.core.id,
                                )
                            )
                            partial = True
                            segments = segments[: options.max_path_segments]
                        for ordinal, segment in enumerate(segments):
                            decoded_segment = unquote(
                                segment, encoding="utf-8", errors="strict"
                            )
                            scan_value(
                                message,
                                exchange,
                                decoded_segment,
                                source_field="url.path",
                                field_name=None,
                                ordinal=ordinal,
                            )
                    except _UrlLimit:
                        diagnostics.append(
                            SensitiveDiagnostic(
                                code="url_limit",
                                stage="url",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        parameter_count = options.max_parameters_per_message
                        partial = True
                    except (ValueError, UnicodeError):
                        diagnostics.append(
                            SensitiveDiagnostic(
                                code="url_parse_or_limit",
                                stage="url",
                                position=exchange.position,
                                message_id=message.core.id,
                            )
                        )
                        parameter_count = options.max_parameters_per_message
                        partial = True

            params = message.post_data_params
            remaining_parameters = max(
                options.max_parameters_per_message - parameter_count, 0
            )
            if len(params) > remaining_parameters:
                diagnostics.append(
                    SensitiveDiagnostic(
                        code="form_parameter_limit",
                        stage="form",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                partial = True
                params = params[:remaining_parameters]
            parameter_count += len(params)
            for item in params:
                scan_value(
                    message,
                    exchange,
                    item.value,
                    source_field="form",
                    field_name=item.name,
                    ordinal=item.ordinal,
                )

            text_result, body_error = _decode_body(message, options)
            if body_error in {"body_omitted", "empty_body"}:
                bodies_skipped += 1
            elif body_error:
                bodies_skipped += 1
                diagnostics.append(
                    SensitiveDiagnostic(
                        code=body_error,
                        stage="body",
                        position=exchange.position,
                        message_id=message.core.id,
                    )
                )
                partial = True
            elif text_result is not None:
                body_text, body_size = text_result
                if body_size > options.max_total_body_bytes - total_body_bytes:
                    diagnostics.append(
                        SensitiveDiagnostic(
                            code="total_body_limit",
                            stage="body",
                            position=exchange.position,
                            message_id=message.core.id,
                        )
                    )
                    bodies_skipped += 1
                    partial = True
                else:
                    total_body_bytes += body_size
                    bodies_scanned += 1
                    media_type, _, _ = _media_type(message)
                    if media_type == "application/json" or (
                        media_type and media_type.endswith("+json")
                    ):
                        try:
                            root = json.loads(
                                body_text,
                                object_pairs_hook=_json_object,
                                parse_constant=lambda _value: (_ for _ in ()).throw(
                                    ValueError("invalid_json_constant")
                                ),
                            )
                            _json_limits(root, options)
                        except _JsonLimit:
                            diagnostics.append(
                                SensitiveDiagnostic(
                                    code="json_resource_limit",
                                    stage="body_json",
                                    position=exchange.position,
                                    message_id=message.core.id,
                                )
                            )
                            partial = True
                            scan_value(
                                message,
                                exchange,
                                body_text,
                                source_field="body",
                                field_name=None,
                                ordinal=0,
                                offset_base=0,
                            )
                        except (ValueError, RecursionError):
                            diagnostics.append(
                                SensitiveDiagnostic(
                                    code="json_parse_error",
                                    stage="body_json",
                                    position=exchange.position,
                                    message_id=message.core.id,
                                )
                            )
                            partial = True
                            scan_value(
                                message,
                                exchange,
                                body_text,
                                source_field="body",
                                field_name=None,
                                ordinal=0,
                                offset_base=0,
                            )
                        else:
                            scan_json(message, exchange, root)
                    elif media_type == "application/x-www-form-urlencoded":
                        try:
                            body_params = parse_qsl(
                                body_text,
                                keep_blank_values=True,
                                encoding="utf-8",
                                errors="strict",
                                max_num_fields=max(
                                    options.max_parameters_per_message
                                    - parameter_count,
                                    0,
                                ),
                            )
                        except (ValueError, UnicodeError):
                            diagnostics.append(
                                SensitiveDiagnostic(
                                    code="body_form_parse_error",
                                    stage="body_form",
                                    position=exchange.position,
                                    message_id=message.core.id,
                                )
                            )
                            partial = True
                            scan_value(
                                message,
                                exchange,
                                body_text,
                                source_field="body",
                                field_name=None,
                                ordinal=0,
                                offset_base=0,
                            )
                        else:
                            parameter_count += len(body_params)
                            for ordinal, (name, value) in enumerate(body_params):
                                scan_value(
                                    message,
                                    exchange,
                                    value,
                                    source_field="body",
                                    field_name=name,
                                    ordinal=ordinal,
                                )
                    else:
                        scan_value(
                            message,
                            exchange,
                            body_text,
                            source_field="body",
                            field_name=None,
                            ordinal=0,
                            offset_base=0,
                        )

    if len(result.exchanges) > process_count:
        partial = True
    if diagnostics:
        partial = True
    return SensitiveDataAnalysis(
        case=result.case.case,
        source_blob_id=source_blob_id,
        source_receipt_id=source_receipt_id,
        import_status=result.status,
        status="partial" if partial else "complete",
        summary=SensitiveSummary(
            discovered_exchanges=len(result.exchanges),
            processed_exchanges=len(seen_exchange_occurrences),
            skipped_exchanges=len(result.exchanges) - len(seen_exchange_occurrences),
            messages_scanned=messages_scanned,
            bodies_scanned=bodies_scanned,
            bodies_skipped=bodies_skipped,
            evidence_count=len(evidence),
            credential_count=category_counts["credential"],
            personal_data_count=category_counts["personal_data"],
            financial_data_count=category_counts["financial_data"],
            cryptographic_material_count=category_counts["cryptographic_material"],
        ),
        evidence=tuple(evidence),
        diagnostics=tuple(diagnostics),
    )
