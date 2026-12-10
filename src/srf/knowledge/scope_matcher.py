"""Passive matching against one explicitly supplied local scope manifest."""

import hashlib
import json
from codecs import lookup
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from string import ascii_letters, digits, hexdigits
from typing import get_args
from unicodedata import normalize

from .scope_models import ScopeError, ScopeManifest, ScopeMatch, ScopeMethod, ScopeRule

_METHODS = frozenset(get_args(ScopeMethod))
_UNRESERVED = frozenset(ascii_letters + digits + "-._~")
_PATH_CHARS = _UNRESERVED.union("/!$&'()*+,;=:@")
_DNS_DOTS = str.maketrans("。．｡", "...")
# Load the standard-library codecs at module import, including IDNA's dependency.
_PUNYCODE = lookup("punycode")
_IDNA = lookup("idna")


def _digest(value: dict) -> str:
    data = json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def _host(raw: str) -> str:
    if not raw or len(raw) > 253 or "%" in raw:
        raise ValueError
    if ":" in raw:
        return IPv6Address(raw).compressed

    labels = raw.translate(_DNS_DOTS).removesuffix(".").split(".")
    canonical = []
    for label in labels:
        if not label:
            raise ValueError
        label = normalize("NFC", label.lower())
        encoded = _IDNA.encode(label)[0].decode("ascii").lower()
        if (
            not 1 <= len(encoded) <= 63
            or encoded.startswith("-")
            or encoded.endswith("-")
            or any(c not in ascii_letters + digits + "-" for c in encoded)
        ):
            raise ValueError
        # Reject malformed A-labels and lossy compatibility mappings. Different
        # URL consumers can resolve a lossy spelling to a different DNS name.
        if encoded.startswith("xn--") or not label.isascii():
            decoded = _IDNA.decode(encoded.encode("ascii"))[0]
            if not label.isascii() and decoded != label:
                raise ValueError
            if _IDNA.encode(decoded)[0] != encoded.encode("ascii"):
                raise ValueError
        canonical.append(encoded)
    host = ".".join(canonical)
    if len(host) > 253:
        raise ValueError
    last = canonical[-1]
    if last.isdecimal() or (
        last.startswith("0x") and all(c in hexdigits for c in last[2:])
    ):
        # URL consumers can interpret numeric-ending names as IPv4 numbers.
        # Only the strict four-octet decimal spelling is unambiguous here.
        return str(IPv4Address(host))
    return host


def _path(raw: str) -> str:
    if not raw.startswith("/") or "//" in raw:
        raise ValueError
    parts = []
    octets = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == "%":
            pair = raw[i + 1 : i + 3]
            if len(pair) != 2 or any(d not in hexdigits for d in pair):
                raise ValueError
            byte = int(pair, 16)
            if byte < 128 and chr(byte) not in _UNRESERVED:
                raise ValueError
            octets.append(byte)
            parts.append(chr(byte) if chr(byte) in _UNRESERVED else "%" + pair.upper())
            i += 3
        else:
            if (
                c == ";"
                or not c.isprintable()
                or c.isspace()
                or (c.isascii() and c not in _PATH_CHARS)
            ):
                raise ValueError
            data = c.encode("utf-8")
            octets.extend(data)
            parts.append(c if c.isascii() else "".join(f"%{b:02X}" for b in data))
            i += 1
    # Inspect the decoded view for ambiguity, never use it for prefix matching.
    decoded = octets.decode("utf-8")
    if any(c.isspace() or not c.isprintable() for c in decoded):
        raise ValueError
    if any(
        c == "%"
        and i + 2 < len(decoded)
        and decoded[i + 1] in hexdigits
        and decoded[i + 2] in hexdigits
        for i, c in enumerate(decoded)
    ):
        raise ValueError
    path = "".join(parts)
    if any(segment in (".", "..") for segment in path.split("/")):
        raise ValueError
    return path


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


@dataclass(frozen=True, slots=True)
class _Location:
    scheme: str
    host: str
    port: int
    path: str


@dataclass(frozen=True, slots=True)
class _Rule:
    location: _Location
    descendants: bool
    methods: tuple[str, ...]
    digest: str

    def covers(self, target: _Location) -> bool:
        loc = self.location
        return (
            loc.scheme == target.scheme
            and loc.port == target.port
            and (
                loc.host == target.host
                or (self.descendants and target.host.endswith("." + loc.host))
            )
            and (
                target.path == loc.path
                or target.path.startswith(
                    loc.path if loc.path.endswith("/") else loc.path + "/"
                )
            )
        )


def _text(value: object, limit: int) -> None:
    if type(value) is not str or len(value) > limit:
        raise ValueError


def _fields(value, cls):
    if type(value) is not cls or value.__dict__.keys() != cls.model_fields.keys():
        raise ValueError
    return value.__dict__


def _rules(
    items: tuple[ScopeRule, ...],
) -> tuple[tuple[ScopeRule, ...], tuple[_Rule, ...]]:
    if type(items) is not tuple or len(items) > 256:
        raise ValueError
    validated = []
    compiled = []
    for item in items:
        fields = _fields(item, ScopeRule)
        _text(item.scheme, 5)
        _text(item.host, 253)
        _text(item.path_prefix, 1024)
        if (
            type(item.include_subdomains) is not bool
            or (item.port is not None and type(item.port) is not int)
            or type(item.methods) is not tuple
            or len(item.methods) > 9
        ):
            raise ValueError
        for method in item.methods:
            _text(method, 16)
        # Validate before Pydantic could strip controls from unchecked strings.
        host = _host(item.host)
        path = _path(item.path_prefix)
        rule = ScopeRule(**fields)
        validated.append(rule)
        port = rule.port or _default_port(rule.scheme)
        normalized = rule.model_dump()
        normalized.update(host=host, path_prefix=path, port=port)
        compiled.append(
            _Rule(
                _Location(rule.scheme, host, port, path),
                rule.include_subdomains,
                rule.methods,
                _digest(normalized),
            )
        )
    return tuple(validated), tuple(compiled)


def _prepare(
    manifest: ScopeManifest,
) -> tuple[str, tuple[_Rule, ...], tuple[_Rule, ...]]:
    try:
        fields = _fields(manifest, ScopeManifest)
        _text(manifest.schema_version, len("srf-scope-manifest.v1"))
        _text(manifest.program, 120)
        _text(manifest.source_reference, 2048)
        includes, allow = _rules(manifest.includes)
        excludes, deny = _rules(manifest.excludes)
        checked = ScopeManifest(
            **(fields | {"includes": includes, "excludes": excludes})
        )
        return _digest(checked.model_dump()), allow, deny
    except (ValueError, TypeError, AttributeError):
        pass
    raise ScopeError("invalid_scope")


def scope_manifest_digest(manifest: ScopeManifest) -> str:
    """Hash the canonical JSON of the fully revalidated manifest."""
    digest, _, _ = _prepare(manifest)
    return digest


class _UnsupportedScheme(ValueError):
    pass


def _target(url: str) -> _Location:
    if (
        len(url) > 4096
        or "\\" in url
        or any(c.isspace() or not c.isprintable() for c in url)
    ):
        raise ValueError
    scheme, colon, rest = url.partition(":")
    if (
        not colon
        or not scheme
        or scheme[0] not in ascii_letters
        or any(c not in ascii_letters + digits + ".+-" for c in scheme)
    ):
        raise ValueError
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        raise _UnsupportedScheme
    if not rest.startswith("//"):
        raise ValueError
    # Validate escape syntax even in discarded components. Only the authority
    # and path enter the target identity; no query or fragment is retained.
    for i, c in enumerate(rest):
        if c == "%" and (
            i + 2 >= len(rest)
            or rest[i + 1] not in hexdigits
            or rest[i + 2] not in hexdigits
        ):
            raise ValueError
    origin_path = rest[2:].partition("#")[0].partition("?")[0]
    authority, _, tail = origin_path.partition("/")
    if not authority or "@" in authority or "%" in authority:
        raise ValueError
    if authority.startswith("["):
        literal, bracket, suffix = authority[1:].partition("]")
        if not bracket or len(literal) > 253 or (suffix and not suffix.startswith(":")):
            raise ValueError
        host = IPv6Address(literal).compressed
    else:
        raw_host, sep, port_text = authority.partition(":")
        host = _host(raw_host)
        suffix = sep + port_text
    port = _default_port(scheme)
    if suffix:
        value = suffix[1:]
        if not 1 <= len(value) <= 5 or any(c not in digits for c in value):
            raise ValueError
        port = int(value)
        if not 1 <= port <= 65535:
            raise ValueError
    return _Location(scheme, host, port, _path("/" + tail))


def match_scope(
    manifest: ScopeManifest, *, url: str | None, method: str | None
) -> ScopeMatch:
    """Classify a single target and method without following redirects."""
    if (url is not None and type(url) is not str) or (
        method is not None and type(method) is not str
    ):
        raise ScopeError("invalid_input")
    digest, includes, excludes = _prepare(manifest)
    if url is None:
        return ScopeMatch(
            scope_digest=digest, status="UNKNOWN", diagnostic="MISSING_URL"
        )
    if method is None:
        return ScopeMatch(
            scope_digest=digest, status="UNKNOWN", diagnostic="MISSING_METHOD"
        )
    if len(method) > 16 or method not in _METHODS:
        return ScopeMatch(
            scope_digest=digest, status="UNKNOWN", diagnostic="INVALID_METHOD"
        )
    try:
        target = _target(url)
    except _UnsupportedScheme:
        return ScopeMatch(
            scope_digest=digest, status="UNKNOWN", diagnostic="UNSUPPORTED_SCHEME"
        )
    except ValueError:
        return ScopeMatch(
            scope_digest=digest, status="UNKNOWN", diagnostic="INVALID_URL"
        )

    identities = {
        "scope_digest": digest,
        "target_digest": _digest(
            {
                "scheme": target.scheme,
                "host": target.host,
                "port": target.port,
                "path": target.path,
            }
        ),
    }
    method_denied = False
    for rules, status, diagnostic in (
        (excludes, "OUT_OF_SCOPE", "EXCLUDED_SCOPE_MATCH"),
        (includes, "IN_SCOPE", "INCLUDED_SCOPE_MATCH"),
    ):
        matched = []
        for rule in rules:
            if rule.covers(target):
                if method in rule.methods:
                    matched.append(rule.digest)
                elif status == "IN_SCOPE":
                    method_denied = True
        if matched:
            return ScopeMatch(
                **identities,
                status=status,
                diagnostic=diagnostic,
                matched_rule_digest=min(matched),
            )
    return ScopeMatch(
        **identities,
        status="OUT_OF_SCOPE",
        diagnostic="METHOD_NOT_ALLOWED" if method_denied else "NO_INCLUDED_SCOPE_MATCH",
    )
