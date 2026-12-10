"""Strict local scope manifest and result models; no network scope discovery."""

from typing import Annotated, Literal

from pydantic import Field, StringConstraints, field_validator

from srf.core.models import Digest, DomainModel

ScopeName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)
]
ScopeSource = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)
]
ScopeHost = Annotated[str, StringConstraints(min_length=1, max_length=253)]
ScopePath = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
ScopeMethod = Literal[
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"
]


class ScopeError(ValueError):
    """Fixed scope diagnostic; never interpolate URL or manifest values."""


class ScopeRule(DomainModel):
    """One explicit origin/path/method allowance or exclusion."""

    scheme: Literal["http", "https"]
    host: ScopeHost
    port: Annotated[int, Field(ge=1, le=65535)] | None = None
    path_prefix: ScopePath = "/"
    include_subdomains: bool = False
    methods: Annotated[tuple[ScopeMethod, ...], Field(min_length=1, max_length=9)]

    @field_validator("host")
    @classmethod
    def normalize_host_case(cls, value: str) -> str:
        # Do not apply Unicode casefold: it can turn a distinct host into
        # another DNS name before the strict IDNA matcher can reject it.
        normalized = value.lower() if value.isascii() else value
        dns_dots = ".\u3002\uff0e\uff61"
        if normalized.endswith("."):
            normalized = normalized[:-1]
        if (
            not normalized
            or normalized[-1] in dns_dots
            and value.endswith(".")
            or any(
                char.isspace()
                or not char.isprintable()
                or ord(char) < 0x21
                or ord(char) == 0x7F
                or char in "*/?#@[]\\%"
                for char in normalized
            )
            or "://" in normalized
        ):
            raise ValueError("invalid_scope_host")
        return normalized

    @field_validator("path_prefix")
    @classmethod
    def basic_path_shape(cls, value: str) -> str:
        if (
            not value.startswith("/")
            or "?" in value
            or "#" in value
            or "\\" in value
            or any(char.isspace() or not char.isprintable() for char in value)
        ):
            raise ValueError("invalid_scope_path")
        return value

    @field_validator("methods")
    @classmethod
    def canonical_methods(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate_scope_method")
        return tuple(sorted(value))


class ScopeManifest(DomainModel):
    """Locally curated allowlist. No entry is inferred from observed traffic."""

    schema_version: Literal["srf-scope-manifest.v1"] = "srf-scope-manifest.v1"
    program: ScopeName
    source_reference: ScopeSource
    includes: Annotated[tuple[ScopeRule, ...], Field(min_length=1, max_length=256)]
    excludes: Annotated[tuple[ScopeRule, ...], Field(max_length=256)] = ()

    @field_validator("includes", "excludes")
    @classmethod
    def canonical_rules(cls, value: tuple[ScopeRule, ...]) -> tuple[ScopeRule, ...]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate_scope_rule")
        return tuple(
            sorted(
                value,
                key=lambda item: (
                    item.scheme,
                    item.host,
                    item.port or 0,
                    item.path_prefix,
                    item.include_subdomains,
                    item.methods,
                ),
            )
        )


ScopeStatus = Literal["IN_SCOPE", "OUT_OF_SCOPE", "UNKNOWN"]
ScopeDiagnostic = Literal[
    "INCLUDED_SCOPE_MATCH",
    "EXCLUDED_SCOPE_MATCH",
    "NO_INCLUDED_SCOPE_MATCH",
    "METHOD_NOT_ALLOWED",
    "MISSING_URL",
    "MISSING_METHOD",
    "INVALID_URL",
    "UNSUPPORTED_SCHEME",
    "INVALID_METHOD",
]


class ScopeMatch(DomainModel):
    """Privacy-safe URL scope result; never returns raw URL or host."""

    status: ScopeStatus
    diagnostic: ScopeDiagnostic
    scope_digest: Digest
    target_digest: Digest | None = None
    matched_rule_digest: Digest | None = None
