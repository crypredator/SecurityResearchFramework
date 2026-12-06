from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from srf.integrations.http.clock_provenance import (
    canonical_manifest_bytes,
    verify_clock_attestation,
)

PROFILE = "srf.burp.proxy-callback-envelope.v1"
CAPABILITY = "strict_order_only"
SEMANTICS = "proxy_request_to_be_sent_to_response_received"


def iso_ms(value: int) -> str:
    dt = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=value)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def sign_manifest(manifest, private_key):
    signature = private_key.sign(canonical_manifest_bytes(manifest))
    document = dict(manifest)
    document["signature"] = {
        "algorithm": "Ed25519",
        "key_id": manifest["producer"]["key_id"],
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def fixture(*, status="complete", wall_status="stable"):
    private = Ed25519PrivateKey.generate()
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key_id = hashlib.sha256(public_der).hexdigest()
    anchor_wall_ms = 1_798_531_200_000
    anchor_mono = -10_000_000_000
    session_id, domain_id = str(uuid.uuid4()), str(uuid.uuid4())
    records = [
        {
            "index": 0,
            "event_id": str(uuid.uuid4()),
            "source_message_id": 41,
            "clock_domain_id": domain_id,
            "start_monotonic_ns": str(anchor_mono + 5_000_000),
            "end_monotonic_ns": str(anchor_mono + 25_000_000),
            "duration_ns": "20000000",
            "start_wall_time": iso_ms(anchor_wall_ms + 5),
            "duration_ms": 20,
            "complete": True,
            "timing_semantics": SEMANTICS,
        },
        {
            "index": 1,
            "event_id": str(uuid.uuid4()),
            "source_message_id": 42,
            "clock_domain_id": domain_id,
            "start_monotonic_ns": str(anchor_mono + 30_000_000),
            "end_monotonic_ns": str(anchor_mono + 60_000_000),
            "duration_ns": "30000000",
            "start_wall_time": iso_ms(anchor_wall_ms + 30),
            "duration_ms": 30,
            "complete": True,
            "timing_semantics": SEMANTICS,
        },
    ]
    har_entries = [
        {
            "startedDateTime": item["start_wall_time"],
            "time": item["duration_ms"],
            "request": {
                "method": "GET",
                "url": f"https://example.test/{i}",
                "httpVersion": "HTTP/1.1",
                "headers": [],
            },
            "response": {
                "status": 200,
                "statusText": "OK",
                "httpVersion": "HTTP/1.1",
                "headers": [],
                "content": {
                    "size": 0,
                    "mimeType": "application/octet-stream",
                    "text": "",
                    "encoding": "base64",
                },
            },
            "timings": {},
        }
        for i, item in enumerate(records)
    ]
    raw_har = json.dumps(
        {
            "log": {
                "version": "1.2",
                "creator": {"name": "synthetic", "version": "1"},
                "entries": har_entries,
            }
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    manifest = {
        "schema": "srf.clock-attestation.v1",
        "producer": {
            "id": "srf-burp-clock-capture",
            "version": "0.1.0",
            "api_version": "2026.7",
            "profile_id": PROFILE,
            "profile_version": 1,
            "key_id": key_id,
        },
        "capture": {
            "session_id": session_id,
            "clock_domain_id": domain_id,
            "clock_kind": "monotonic",
            "clock_source": "java.lang.System.nanoTime",
            "clock_scope": "jvm_instance",
            "anchor_wall_time": iso_ms(anchor_wall_ms),
            "anchor_monotonic_ns": str(anchor_mono),
            "anchor_uncertainty_ns": "1000",
            "start_monotonic_ns": str(anchor_mono + 1_000_000),
            "end_monotonic_ns": str(anchor_mono + 80_000_000),
            "status": status,
            "timing_semantics": SEMANTICS,
            "temporal_capability": CAPABILITY,
            "overlap_capability": "not_provable",
            "wall_mapping_status": wall_status,
            "incomplete_count": 1 if status == "partial" else 0,
            "orphan_response_count": 0,
            "overflow_count": 0,
        },
        "artifact": {
            "format_profile": "HAR 1.2",
            "sha256": hashlib.sha256(raw_har).hexdigest(),
            "size_bytes": len(raw_har),
            "entry_count": len(records),
        },
        "entries": records,
    }
    return raw_har, sign_manifest(manifest, private), public_der, private, manifest


def verify(raw, sidecar, public_der, **kwargs):
    key_id = hashlib.sha256(public_der).hexdigest()
    return verify_clock_attestation(
        raw,
        sidecar,
        {key_id: public_der},
        accepted_profiles={PROFILE: CAPABILITY},
        **kwargs,
    )


def test_valid_signature_exact_binding_and_strict_order():
    raw, sidecar, public, _, _ = fixture()
    result = verify(raw, sidecar, public)
    assert result.status == "verified"
    assert result.integrity_verified and result.producer_trusted
    assert result.profile_accepted and result.temporal_capability == CAPABILITY
    assert result.entry_count == 2
    assert result.entries[0].end_monotonic_ns < result.entries[1].start_monotonic_ns


def test_signature_does_not_auto_approve_profile():
    raw, sidecar, public, _, _ = fixture()
    result = verify_clock_attestation(
        raw, sidecar, {hashlib.sha256(public).hexdigest(): public}
    )
    assert result.integrity_verified and result.producer_trusted
    assert not result.profile_accepted and result.temporal_capability == "unknown"
    assert result.diagnostics == ("profile_unapproved",)


def test_one_byte_har_change_invalidates_sidecar():
    raw, sidecar, public, _, _ = fixture()
    result = verify(raw + b" ", sidecar, public)
    assert result.diagnostics == ("artifact_mismatch",)


def test_invalid_signature_and_unpinned_key_fail_closed():
    raw, sidecar, public, _, _ = fixture()
    doc = json.loads(sidecar)
    signature = bytearray(base64.b64decode(doc["signature"]["value"]))
    signature[0] ^= 1
    doc["signature"]["value"] = base64.b64encode(signature).decode()
    tampered = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    assert verify(raw, tampered, public).diagnostics == ("signature_invalid",)
    assert verify_clock_attestation(raw, sidecar, {}).diagnostics == ("untrusted_key",)


def test_duplicate_json_members_are_rejected():
    result = verify_clock_attestation(b"{}", b'{"schema":"x","schema":"y"}', {})
    assert result.diagnostics == ("invalid_schema",)


@pytest.mark.parametrize("mutation", ["duplicate_event", "reordered", "public_key"])
def test_signed_but_ambiguous_or_bootstrapped_mapping_is_rejected(mutation):
    raw, _, public, private, manifest = fixture()
    if mutation == "duplicate_event":
        manifest["entries"][1]["event_id"] = manifest["entries"][0]["event_id"]
    elif mutation == "reordered":
        manifest["entries"].reverse()
    else:
        manifest["public_key"] = base64.b64encode(public).decode()
    result = verify(raw, sign_manifest(manifest, private), public)
    assert not result.integrity_verified
    assert result.diagnostics == ("invalid_schema",)


def test_partial_or_unstable_capture_is_not_temporally_eligible():
    raw, _, public, private, manifest = fixture(status="partial")
    result = verify(raw, sign_manifest(manifest, private), public)
    assert result.integrity_verified and result.temporal_capability == "unknown"
    assert result.diagnostics == ("capture_partial",)

    raw, _, public, private, manifest = fixture(wall_status="unstable")
    result = verify(raw, sign_manifest(manifest, private), public)
    assert result.integrity_verified and result.temporal_capability == "unknown"
    assert result.diagnostics == ("clock_mapping_unstable",)


def test_profile_allowlist_cannot_upgrade_capability():
    raw, sidecar, public, _, _ = fixture()
    result = verify_clock_attestation(
        raw,
        sidecar,
        {hashlib.sha256(public).hexdigest(): public},
        accepted_profiles={PROFILE: "robust_overlap"},
    )
    assert result.integrity_verified and not result.profile_accepted
    assert result.temporal_capability == "unknown"


def test_limits_and_unknown_schema_fail_closed():
    raw, _, public, private, manifest = fixture()
    manifest["schema"] = "srf.clock-attestation.v99"
    assert verify(raw, sign_manifest(manifest, private), public).diagnostics == (
        "unsupported_schema",
    )
    _, sidecar, _, _, _ = fixture()
    assert verify_clock_attestation(
        raw, sidecar, {}, max_sidecar_bytes=16
    ).diagnostics == ("invalid_sidecar_size",)


def test_canonical_json_rejects_float_and_unsafe_integer():
    with pytest.raises(ValueError):
        canonical_manifest_bytes({"duration": 1.5})
    with pytest.raises(ValueError):
        canonical_manifest_bytes({"counter": 1 << 60})


def test_canonical_json_has_cross_language_stable_key_order_and_escaping():
    value = {"z": 1, "a": 'line\nquote"'}
    assert canonical_manifest_bytes(value) == b'{"a":"line\\nquote\\"","z":1}'


def test_invalid_pinned_der_key_material_is_rejected_without_exception():
    raw_har, _, _, private_key, manifest = fixture()
    invalid_der = b"not-a-valid-der-public-key"
    invalid_key_id = hashlib.sha256(invalid_der).hexdigest()
    manifest["producer"]["key_id"] = invalid_key_id
    sidecar = sign_manifest(manifest, private_key)
    result = verify_clock_attestation(
        raw_har,
        sidecar,
        {invalid_key_id: invalid_der},
        accepted_profiles={PROFILE: CAPABILITY},
    )
    assert not result.integrity_verified
    assert result.diagnostics == ("signature_invalid",)


def test_unsupported_producer_api_version_is_rejected_even_when_signed():
    raw_har, _, public_der, private_key, manifest = fixture()
    manifest["producer"]["api_version"] = "2026.8"
    sidecar = sign_manifest(manifest, private_key)
    result = verify(raw_har, sidecar, public_der)
    assert not result.integrity_verified
    assert result.diagnostics == ("invalid_schema",)


def test_caller_cannot_raise_global_entry_limit():
    raw_har, sidecar, public_der, _, _ = fixture()
    result = verify_clock_attestation(
        raw_har,
        sidecar,
        {hashlib.sha256(public_der).hexdigest(): public_der},
        max_entries=3_001,
    )
    assert result.diagnostics == ("invalid_limits",)


def test_revised_producer_integrity_does_not_auto_approve():
    raw_har, _, public_der, private_key, manifest = fixture()
    manifest["producer"]["version"] = "0.1.1"
    result = verify_clock_attestation(
        raw_har,
        sign_manifest(manifest, private_key),
        {hashlib.sha256(public_der).hexdigest(): public_der},
    )
    assert result.integrity_verified
    assert not result.profile_accepted
    assert result.temporal_capability == "unknown"
