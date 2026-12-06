"""Fail-closed verification for detached SRF clock-attestation sidecars."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Mapping

_MAX_SIDECAR_BYTES = 2 << 20
_MAX_HAR_BYTES = 64 << 20
_MAX_ENTRIES = 3_000
_MAX_DEPTH = 16
_MAX_NODES = 100_000
_MAX_SAFE_INTEGER = (1 << 53) - 1
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SIGNED_DECIMAL = re.compile(r"^-?[0-9]{1,20}$")
_DECIMAL = re.compile(r"^[0-9]{1,20}$")
_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)

_TOP = {"schema", "producer", "capture", "artifact", "entries", "signature"}
_PRODUCER = {"id", "version", "api_version", "profile_id", "profile_version", "key_id"}
_CAPTURE = {
    "session_id",
    "clock_domain_id",
    "clock_kind",
    "clock_source",
    "clock_scope",
    "anchor_wall_time",
    "anchor_monotonic_ns",
    "anchor_uncertainty_ns",
    "start_monotonic_ns",
    "end_monotonic_ns",
    "status",
    "timing_semantics",
    "temporal_capability",
    "overlap_capability",
    "wall_mapping_status",
    "incomplete_count",
    "orphan_response_count",
    "overflow_count",
}
_ARTIFACT = {"format_profile", "sha256", "size_bytes", "entry_count"}
_ENTRY = {
    "index",
    "event_id",
    "source_message_id",
    "clock_domain_id",
    "start_monotonic_ns",
    "end_monotonic_ns",
    "duration_ns",
    "start_wall_time",
    "duration_ms",
    "complete",
    "timing_semantics",
}
_SIGNATURE = {"algorithm", "key_id", "value"}


@dataclass(frozen=True, slots=True)
class ClockEntryProvenance:
    position: int
    event_id: str
    source_message_id: int
    clock_domain_id: str
    start_monotonic_ns: int
    end_monotonic_ns: int
    duration_ns: int
    start_wall_time: str
    duration_ms: int
    complete: bool
    timing_semantics: str


@dataclass(frozen=True, slots=True)
class ClockAttestationVerification:
    status: str
    integrity_verified: bool
    producer_trusted: bool
    profile_accepted: bool
    temporal_capability: str
    profile_id: str | None
    clock_domain_id: str | None
    capture_session_id: str | None
    entry_count: int
    entries: tuple[ClockEntryProvenance, ...]
    diagnostics: tuple[str, ...]


def canonical_manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    """Canonicalize the restricted sidecar value set (ASCII keys, safe ints)."""
    _validate_canonical(manifest)
    try:
        return json.dumps(
            manifest,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8", "strict")
    except (TypeError, ValueError, UnicodeError):
        raise ValueError("unsupported canonical value") from None


def _validate_canonical(value: Any) -> None:
    if value is None or type(value) in (str, bool):
        if isinstance(value, str):
            value.encode("utf-8", "strict")
        return
    if type(value) is int:
        if abs(value) > _MAX_SAFE_INTEGER:
            raise ValueError("unsafe integer")
        return
    if isinstance(value, list):
        for item in value:
            _validate_canonical(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise ValueError("non-ASCII object key")
            _validate_canonical(item)
        return
    raise ValueError("unsupported canonical value")


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def _no_float(_: str) -> None:
    raise ValueError("float not allowed")


def _no_constant(_: str) -> None:
    raise ValueError("non-finite number")


def _safe_int(value: str) -> int:
    result = int(value)
    if abs(result) > _MAX_SAFE_INTEGER:
        raise ValueError("unsafe integer")
    return result


def _load_sidecar(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=_pairs_no_duplicates,
        parse_float=_no_float,
        parse_constant=_no_constant,
        parse_int=_safe_int,
    )


def _check_tree(root: Any) -> None:
    stack = [(root, 0)]
    count = 0
    while stack:
        value, depth = stack.pop()
        count += 1
        if count > _MAX_NODES or depth > _MAX_DEPTH:
            raise ValueError("tree limit")
        if isinstance(value, dict):
            stack.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            stack.extend((child, depth + 1) for child in value)


def _exact(value: Any, keys: set[str]) -> bool:
    return isinstance(value, dict) and set(value) == keys


def _text(value: Any, limit: int = 256) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit


def _decimal(value: Any, signed: bool = False) -> int | None:
    if not isinstance(value, str):
        return None
    if not (_SIGNED_DECIMAL if signed else _DECIMAL).fullmatch(value):
        return None
    return int(value)


def _epoch_ms(value: Any) -> int | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0) or dt.microsecond % 1000:
        return None
    delta = dt - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1000 + delta.microseconds // 1000


def _iso_ms(epoch_ms: int) -> str:
    dt = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=epoch_ms)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _invalid(code: str, status: str = "invalid") -> ClockAttestationVerification:
    return ClockAttestationVerification(
        status=status,
        integrity_verified=False,
        producer_trusted=False,
        profile_accepted=False,
        temporal_capability="unknown",
        profile_id=None,
        clock_domain_id=None,
        capture_session_id=None,
        entry_count=0,
        entries=(),
        diagnostics=(code,),
    )


def _validate(
    doc: Any, raw_har: bytes, max_entries: int
) -> tuple[dict, dict, dict, tuple[ClockEntryProvenance, ...]]:
    if not _exact(doc, _TOP):
        raise ValueError("top schema")
    if doc["schema"] != "srf.clock-attestation.v1":
        raise LookupError("unsupported_schema")
    producer, capture = doc["producer"], doc["capture"]
    artifact, signature, entries = doc["artifact"], doc["signature"], doc["entries"]
    if not (
        _exact(producer, _PRODUCER)
        and _exact(capture, _CAPTURE)
        and _exact(artifact, _ARTIFACT)
        and _exact(signature, _SIGNATURE)
        and isinstance(entries, list)
    ):
        raise ValueError("nested schema")
    if not all(
        _text(producer[k])
        for k in ("id", "version", "api_version", "profile_id", "key_id")
    ):
        raise ValueError("producer")
    if (
        producer["id"] != "srf-burp-clock-capture"
        or producer["version"] not in ("0.1.0", "0.1.1")
        or producer["api_version"] != "2026.7"
        or producer["profile_id"] != "srf.burp.proxy-callback-envelope.v1"
        or type(producer["profile_version"]) is not int
        or producer["profile_version"] != 1
    ):
        raise ValueError("unsupported producer profile")
    capture_text = (
        "session_id",
        "clock_domain_id",
        "clock_kind",
        "clock_source",
        "clock_scope",
        "anchor_wall_time",
        "anchor_monotonic_ns",
        "anchor_uncertainty_ns",
        "start_monotonic_ns",
        "end_monotonic_ns",
        "status",
        "timing_semantics",
        "temporal_capability",
        "overlap_capability",
        "wall_mapping_status",
    )
    if not all(_text(capture[k]) for k in capture_text):
        raise ValueError("capture")
    if (
        not _UUID.fullmatch(capture["session_id"])
        or not _UUID.fullmatch(capture["clock_domain_id"])
        or capture["clock_kind"] != "monotonic"
        or capture["clock_source"] != "java.lang.System.nanoTime"
        or capture["clock_scope"] != "jvm_instance"
        or capture["timing_semantics"]
        != "proxy_request_to_be_sent_to_response_received"
        or capture["temporal_capability"] != "strict_order_only"
        or capture["overlap_capability"] != "not_provable"
        or capture["status"] not in ("complete", "partial")
        or capture["wall_mapping_status"] not in ("stable", "unstable")
    ):
        raise ValueError("clock profile")

    anchor_mono = _decimal(capture["anchor_monotonic_ns"], signed=True)
    anchor_uncertainty = _decimal(capture["anchor_uncertainty_ns"])
    session_start = _decimal(capture["start_monotonic_ns"], signed=True)
    session_end = _decimal(capture["end_monotonic_ns"], signed=True)
    anchor_wall_ms = _epoch_ms(capture["anchor_wall_time"])
    if (
        anchor_mono is None
        or anchor_uncertainty is None
        or session_start is None
        or session_end is None
        or anchor_wall_ms is None
        or anchor_uncertainty > 10_000_000_000
        or session_end < session_start
    ):
        raise ValueError("clock anchors")
    for key in ("incomplete_count", "orphan_response_count", "overflow_count"):
        if type(capture[key]) is not int or capture[key] < 0:
            raise ValueError("capture counters")

    if (
        artifact["format_profile"] != "HAR 1.2"
        or not isinstance(artifact["sha256"], str)
        or not _SHA256.fullmatch(artifact["sha256"])
        or type(artifact["size_bytes"]) is not int
        or artifact["size_bytes"] != len(raw_har)
        or type(artifact["entry_count"]) is not int
        or not 0 <= artifact["entry_count"] <= max_entries
        or len(entries) != artifact["entry_count"]
        or hashlib.sha256(raw_har).hexdigest() != artifact["sha256"]
    ):
        raise LookupError("artifact_mismatch")

    try:
        har = json.loads(
            raw_har.decode("utf-8", "strict"),
            object_pairs_hook=_pairs_no_duplicates,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError):
        raise LookupError("artifact_mismatch") from None
    if (
        not isinstance(har, dict)
        or not isinstance(har.get("log"), dict)
        or har["log"].get("version") != "1.2"
        or not isinstance(har["log"].get("entries"), list)
        or len(har["log"]["entries"]) != len(entries)
    ):
        raise LookupError("artifact_mismatch")

    parsed: list[ClockEntryProvenance] = []
    event_ids: set[str] = set()
    message_ids: set[int] = set()
    for position, item in enumerate(entries):
        if not _exact(item, _ENTRY):
            raise ValueError("entry schema")
        if (
            type(item["index"]) is not int
            or item["index"] != position
            or not isinstance(item["event_id"], str)
            or not _UUID.fullmatch(item["event_id"])
            or item["event_id"] in event_ids
            or type(item["source_message_id"]) is not int
            or item["source_message_id"] < 0
            or item["source_message_id"] in message_ids
            or item["clock_domain_id"] != capture["clock_domain_id"]
            or item["timing_semantics"] != capture["timing_semantics"]
            or type(item["duration_ms"]) is not int
            or type(item["complete"]) is not bool
            or not item["complete"]
        ):
            raise ValueError("entry identity")
        start = _decimal(item["start_monotonic_ns"], signed=True)
        end = _decimal(item["end_monotonic_ns"], signed=True)
        duration = _decimal(item["duration_ns"])
        wall_ms = _epoch_ms(item["start_wall_time"])
        if (
            start is None
            or end is None
            or duration is None
            or wall_ms is None
            or end < start
            or duration != end - start
            or item["duration_ms"] != duration // 1_000_000
            or start < session_start
            or end > session_end
        ):
            raise ValueError("entry timing")
        expected_wall = anchor_wall_ms + (start - anchor_mono) // 1_000_000
        if wall_ms != expected_wall or item["start_wall_time"] != _iso_ms(
            expected_wall
        ):
            raise ValueError("wall mapping")
        har_entry = har["log"]["entries"][position]
        if (
            not isinstance(har_entry, dict)
            or har_entry.get("startedDateTime") != item["start_wall_time"]
            or type(har_entry.get("time")) is not int
            or har_entry["time"] != item["duration_ms"]
        ):
            raise LookupError("artifact_mismatch")
        event_ids.add(item["event_id"])
        message_ids.add(item["source_message_id"])
        parsed.append(
            ClockEntryProvenance(
                position,
                item["event_id"],
                item["source_message_id"],
                item["clock_domain_id"],
                start,
                end,
                duration,
                item["start_wall_time"],
                item["duration_ms"],
                item["complete"],
                item["timing_semantics"],
            )
        )

    if capture["status"] == "complete" and any(
        capture[k] != 0
        for k in ("incomplete_count", "orphan_response_count", "overflow_count")
    ):
        raise ValueError("capture completeness")
    return producer, capture, signature, tuple(parsed)


def verify_clock_attestation(
    raw_har: bytes,
    sidecar_bytes: bytes,
    trusted_public_keys: Mapping[str, bytes],
    *,
    accepted_profiles: Mapping[str, str] | None = None,
    max_sidecar_bytes: int = _MAX_SIDECAR_BYTES,
    max_entries: int = _MAX_ENTRIES,
) -> ClockAttestationVerification:
    """Verify exact HAR bytes and Ed25519 signature against pre-pinned DER keys.

    trusted_public_keys maps SHA-256 fingerprints to DER-encoded Ed25519 keys.
    Sidecar-supplied public keys are never trusted. Profiles are ineligible by
    default; accepted_profiles is an explicit local allowlist.
    """
    if not isinstance(raw_har, bytes) or not isinstance(sidecar_bytes, bytes):
        return _invalid("invalid_input")
    if not 0 < len(raw_har) <= _MAX_HAR_BYTES:
        return _invalid("invalid_har_size")
    if not 0 < len(sidecar_bytes) <= min(max_sidecar_bytes, _MAX_SIDECAR_BYTES):
        return _invalid("invalid_sidecar_size")
    if not 0 < max_entries <= _MAX_ENTRIES:
        return _invalid("invalid_limits")
    try:
        doc = _load_sidecar(sidecar_bytes)
        _check_tree(doc)
        producer, capture, signature, entries = _validate(doc, raw_har, max_entries)
        manifest = {key: value for key, value in doc.items() if key != "signature"}
        canonical = canonical_manifest_bytes(manifest)
    except LookupError as exc:
        code = str(exc)
        return _invalid(
            code
            if code in {"unsupported_schema", "artifact_mismatch"}
            else "invalid_schema"
        )
    except (UnicodeError, ValueError, TypeError, RecursionError, json.JSONDecodeError):
        return _invalid("invalid_schema")

    key_id = signature["key_id"]
    if (
        signature["algorithm"] != "Ed25519"
        or not isinstance(key_id, str)
        or not isinstance(signature["value"], str)
        or key_id != producer["key_id"]
        or not _SHA256.fullmatch(key_id)
    ):
        return _invalid("unsupported_signature")
    der = trusted_public_keys.get(key_id)
    if not isinstance(der, bytes) or hashlib.sha256(der).hexdigest() != key_id:
        return _invalid("untrusted_key", status="untrusted")

    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        public_key = serialization.load_der_public_key(der)
        if not isinstance(public_key, Ed25519PublicKey):
            return _invalid("invalid_public_key")
        signature_bytes = base64.b64decode(signature["value"], validate=True)
        if len(signature_bytes) != 64:
            return _invalid("invalid_signature")
        public_key.verify(signature_bytes, canonical)
    except ImportError:
        return _invalid("signature_backend_unavailable", status="unavailable")
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return _invalid("signature_invalid")

    profile_id = producer["profile_id"]
    declared = capture["temporal_capability"]
    profile_accepted = (accepted_profiles or {}).get(profile_id) == declared
    diagnostics: list[str] = []
    capability = "unknown"
    if not profile_accepted:
        diagnostics.append("profile_unapproved")
    elif capture["status"] != "complete":
        diagnostics.append("capture_partial")
    elif capture["wall_mapping_status"] != "stable":
        diagnostics.append("clock_mapping_unstable")
    elif not entries:
        diagnostics.append("no_entries")
    else:
        capability = declared

    return ClockAttestationVerification(
        "verified",
        True,
        True,
        profile_accepted,
        capability,
        profile_id,
        capture["clock_domain_id"],
        capture["session_id"],
        len(entries),
        entries,
        tuple(diagnostics),
    )
